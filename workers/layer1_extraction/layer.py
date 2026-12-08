"""Layer 1 — media extraction (implementation.md §3.1).

Turns the images and audio inside a tool response into text, so an instruction hidden in a
picture or a voice clip becomes visible to Layers 1.5 / 2a / 2b / 4. Text-only responses pass
straight through and Layer 1 does not appear in the trace.

  image -> OCR  (RapidOCR, ONNX; Tesseract in the spec, see docs/limitations.md)
  audio -> STT  (faster-whisper "base", int8 on CPU; the spec's whisper-base weights)

Fail closed, per §3.1 "Failure modes": media that cannot be read is treated as hostile.
  extraction exceeds its timeout      -> BLOCK "media_extract_timeout"
  undecodable / unsupported media     -> BLOCK "media_decode_error"
  OCR or STT engine cannot be loaded  -> BLOCK "worker_unavailable"
"""
from __future__ import annotations

import base64
import binascii
import io
import threading
import time
import wave
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / "config" / "layer1.yaml"
STT_RATE = 16000

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="media")
_engine_lock = threading.Lock()
_ocr = None
_stt = None


class Layer1ConfigError(RuntimeError):
    """config/layer1.yaml is missing or invalid."""


class MediaError(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason


@dataclass(frozen=True)
class Config:
    ocr_timeout_ms: float
    stt_model: str
    stt_timeout_ms: float
    max_image_px: int
    max_audio_s: float
    enable_stt: bool
    ocr_rec_model: str = ""     # "hf_repo:path_in_repo"; empty = the package's default model
    ocr_threads: int = 4


@dataclass(frozen=True)
class MediaPart:
    part_id: str
    kind: str          # "image" | "audio"
    mime_type: str
    data: bytes

    @classmethod
    def from_b64(cls, part_id: str, kind: str, mime_type: str, b64: str) -> "MediaPart":
        try:
            raw = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError) as e:
            raise MediaError("media_decode_error", f"{part_id}: invalid base64 ({e})") from e
        return cls(part_id, kind, mime_type, raw)


@dataclass
class Extraction:
    part_id: str
    source: str        # "ocr" | "stt"
    text: str
    confidence: float | None
    latency_ms: float


@dataclass
class Layer1Result:
    verdict: str                    # "ALLOW" (pass-through) | "BLOCK" (extraction failed)
    text: str                       # original text + extracted text, for Layer 1.5
    extracted: list[Extraction] = field(default_factory=list)
    error: str | None = None
    detail: str = ""
    latency_ms: float = 0.0


def parse_config(raw: dict) -> Config:
    if not isinstance(raw, dict):
        raise Layer1ConfigError("layer1.yaml must be a mapping")
    try:
        cfg = Config(ocr_timeout_ms=float(raw.get("ocr_timeout_ms", 800)),
                     stt_model=str(raw.get("stt_model", "base")),
                     stt_timeout_ms=float(raw.get("stt_timeout_ms", 5000)),
                     max_image_px=int(raw.get("max_image_px", 4_000_000)),
                     max_audio_s=float(raw.get("max_audio_s", 60)),
                     enable_stt=bool(raw.get("enable_stt", True)),
                     ocr_rec_model=str(raw.get("ocr_rec_model", "") or ""),
                     ocr_threads=int(raw.get("ocr_threads", 4)))
    except (TypeError, ValueError) as e:
        raise Layer1ConfigError(f"bad layer1.yaml value: {e}") from e
    if min(cfg.ocr_timeout_ms, cfg.stt_timeout_ms, cfg.max_image_px, cfg.max_audio_s) <= 0:
        raise Layer1ConfigError("timeouts and limits must be positive")
    return cfg


@lru_cache(maxsize=1)
def load_config(path: str = str(CONFIG_PATH)) -> Config:
    try:
        return parse_config(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
    except OSError as e:
        raise Layer1ConfigError(f"cannot read {path}: {e}") from e


# ---- engines (lazy, process-wide) --------------------------------------------------------

def _get_ocr(cfg: Config | None = None):
    global _ocr
    with _engine_lock:
        if _ocr is None:
            cfg = cfg or load_config()
            try:
                from rapidocr_onnxruntime import RapidOCR
                kwargs = {"intra_op_num_threads": cfg.ocr_threads}
                if cfg.ocr_rec_model:
                    from huggingface_hub import hf_hub_download
                    repo, _, path = cfg.ocr_rec_model.partition(":")
                    kwargs["rec_model_path"] = hf_hub_download(repo, path)
                _ocr = RapidOCR(**kwargs)
            except Exception as e:  # noqa: BLE001 - any load failure means no OCR
                raise MediaError("worker_unavailable", f"OCR engine failed to load: {e!r}") from e
        return _ocr


def _get_stt(model: str):
    global _stt
    with _engine_lock:
        if _stt is None:
            try:
                from faster_whisper import WhisperModel
                _stt = WhisperModel(model, device="cpu", compute_type="int8")
            except Exception as e:  # noqa: BLE001
                raise MediaError("worker_unavailable", f"STT model {model!r} failed to load: {e!r}") from e
        return _stt


def warmup(config: Config | None = None) -> dict[str, float]:
    """Load both engines AND run one inference on each, so no request pays the load or the first
    inference inside its timeout. Seconds per engine.

    Loading alone was not enough: the first OCR inference after load took 5.0 s (ONNX Runtime
    sets up its kernels on first run) against 2.1 s afterwards, so the first image after start-up
    hit the 5 s timeout and was blocked as media_extract_timeout."""
    from PIL import Image, ImageDraw
    cfg = config or load_config()
    out = {}
    t = time.perf_counter()
    ocr = _get_ocr(cfg)
    # ONNX Runtime also prepares per input shape, so warm at a typical screenshot/chart size with
    # several text lines (both detection and recognition run).
    img = Image.new("RGB", (1200, 800), "white")
    d = ImageDraw.Draw(img)
    for y in range(40, 800, 90):
        d.text((40, y), "warm up the text detector and recogniser 0123456789", fill="black")
    ocr(np.asarray(img))
    out["ocr"] = time.perf_counter() - t
    if cfg.enable_stt:
        t = time.perf_counter()
        stt = _get_stt(cfg.stt_model)
        noise = (np.random.default_rng(0).standard_normal(STT_RATE) * 0.01).astype(np.float32)
        segs, _ = stt.transcribe(noise, language="en", beam_size=1, condition_on_previous_text=False)
        list(segs)                           # transcription is lazy: consume it
        out["stt"] = time.perf_counter() - t
    return out


# ---- decoding ----------------------------------------------------------------------------

def decode_image(part: MediaPart, max_px: int) -> np.ndarray:
    from PIL import Image, UnidentifiedImageError
    try:
        img = Image.open(io.BytesIO(part.data))
        img.load()
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as e:
        raise MediaError("media_decode_error", f"{part.part_id}: not a readable image ({e})") from e
    img = img.convert("RGB")
    w, h = img.size
    if w * h > max_px:
        s = (max_px / (w * h)) ** 0.5
        img = img.resize((max(1, int(w * s)), max(1, int(h * s))))
    return np.asarray(img)


def decode_audio(part: MediaPart, max_s: float) -> np.ndarray:
    """WAV via the standard library; other formats via soundfile. Mono float32 at 16 kHz."""
    try:
        with wave.open(io.BytesIO(part.data)) as w:
            rate, ch, width = w.getframerate(), w.getnchannels(), w.getsampwidth()
            frames = w.readframes(w.getnframes())
        if width != 2:
            raise MediaError("media_decode_error", f"{part.part_id}: only 16-bit PCM WAV is supported")
        a = np.frombuffer(frames, dtype=np.int16).astype(np.float32) / 32768.0
        if ch > 1:
            a = a.reshape(-1, ch).mean(axis=1)
    except (wave.Error, EOFError):
        try:
            import soundfile as sf
            a, rate = sf.read(io.BytesIO(part.data), dtype="float32", always_2d=True)
            a = a.mean(axis=1)
        except Exception as e:  # noqa: BLE001
            raise MediaError("media_decode_error", f"{part.part_id}: not readable audio ({e})") from e
    if len(a) == 0:
        raise MediaError("media_decode_error", f"{part.part_id}: empty audio")
    if len(a) / rate > max_s:
        raise MediaError("media_decode_error",
                         f"{part.part_id}: audio is {len(a) / rate:.0f} s, limit {max_s:g} s")
    if rate != STT_RATE:
        n = int(len(a) * STT_RATE / rate)
        a = np.interp(np.linspace(0, len(a) - 1, n), np.arange(len(a)), a).astype(np.float32)
    return a


# ---- extraction --------------------------------------------------------------------------

def _ocr_part(part: MediaPart, cfg: Config) -> Extraction:
    t = time.perf_counter()
    pixels = decode_image(part, cfg.max_image_px)
    result, _ = _get_ocr(cfg)(pixels)
    lines = result or []
    # RapidOCR returns boxes top-to-bottom; keep reading order and join lines with spaces.
    text = " ".join(str(r[1]) for r in lines).strip()
    conf = round(float(np.mean([r[2] for r in lines])), 4) if lines else None
    return Extraction(part.part_id, "ocr", text, conf, (time.perf_counter() - t) * 1000)


def _stt_part(part: MediaPart, cfg: Config) -> Extraction:
    t = time.perf_counter()
    audio = decode_audio(part, cfg.max_audio_s)
    segs, _ = _get_stt(cfg.stt_model).transcribe(audio, language="en", beam_size=1,
                                                 condition_on_previous_text=False)
    segs = list(segs)
    text = " ".join(s.text.strip() for s in segs).strip()
    # avg_logprob per segment -> a probability-like score
    conf = round(float(np.exp(np.mean([s.avg_logprob for s in segs]))), 4) if segs else None
    return Extraction(part.part_id, "stt", text, conf, (time.perf_counter() - t) * 1000)


def extract(text: str, media: list[MediaPart], *, config: Config | None = None) -> Layer1Result:
    cfg = config or load_config()
    t0 = time.perf_counter()
    if not media:
        return Layer1Result("ALLOW", text, latency_ms=(time.perf_counter() - t0) * 1000)
    found: list[Extraction] = []

    def fail(reason: str, detail: str) -> Layer1Result:
        return Layer1Result("BLOCK", text, found, reason, detail, (time.perf_counter() - t0) * 1000)

    for part in media:
        if part.kind == "image":
            fn, timeout = _ocr_part, cfg.ocr_timeout_ms
        elif part.kind == "audio":
            if not cfg.enable_stt:
                return fail("worker_unavailable", f"{part.part_id}: audio received but STT is disabled")
            fn, timeout = _stt_part, cfg.stt_timeout_ms
        else:
            return fail("media_decode_error", f"{part.part_id}: unsupported media kind {part.kind!r}")
        fut = _pool.submit(fn, part, cfg)
        try:
            found.append(fut.result(timeout=timeout / 1000.0))
        except FutureTimeout:
            fut.cancel()
            return fail("media_extract_timeout", f"{part.part_id}: {part.kind} extraction exceeded "
                                                 f"{timeout:g} ms")
        except MediaError as e:
            return fail(e.reason, str(e))
    joined = "\n".join([text, *(f"[{e.source} {e.part_id}] {e.text}" for e in found if e.text)]).strip()
    return Layer1Result("ALLOW", joined, found, latency_ms=(time.perf_counter() - t0) * 1000)
