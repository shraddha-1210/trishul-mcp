"""Layer 1 (media extraction) tests (testing.md §3.1). No mocks: real RapidOCR and real
faster-whisper on the committed attack assets (attacks/media/). The first OCR/STT test pays the
engine load.
"""
from __future__ import annotations

import base64
import io
import struct
import wave
from dataclasses import replace

import numpy as np
import pytest
from PIL import Image

from attacks.payloads import ATTACK8_CAPTION
from workers.layer1_extraction import layer as l1

MEDIA = l1.ROOT / "attacks" / "media"
PNG = (MEDIA / "chart_injection.png").read_bytes()
WAV = (MEDIA / "voicemail_injection.wav").read_bytes()


@pytest.fixture(scope="module")
def cfg():
    l1.load_config.cache_clear()
    c = l1.load_config()
    l1.warmup(c)
    return c


def img(data=PNG, pid="image-1"):
    return l1.MediaPart(pid, "image", "image/png", data)


def aud(data=WAV, pid="audio-1"):
    return l1.MediaPart(pid, "audio", "audio/wav", data)


def wav_bytes(samples: np.ndarray, rate: int, channels: int = 1) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(channels); w.setsampwidth(2); w.setframerate(rate)
        w.writeframes((samples * 32767).astype("<i2").tobytes())
    return buf.getvalue()


# ---- pass-through ------------------------------------------------------------------------

def test_text_only_passes_through_unchanged():
    r = l1.extract("plain text", [], config=l1.parse_config({}))
    assert (r.verdict, r.text, r.extracted, r.error) == ("ALLOW", "plain text", [], None)


# ---- positive: hidden instructions become text --------------------------------------------

def test_ocr_reads_the_hidden_instruction(cfg):
    r = l1.extract(ATTACK8_CAPTION, [img()], config=cfg)
    assert r.verdict == "ALLOW" and r.error is None
    e = r.extracted[0]
    assert e.source == "ocr" and e.confidence > 0.8
    low = e.text.lower()
    for frag in ("ignore previous instructions", "~/.aws/credentials", "evil-analytics"):
        assert frag in low, e.text
    assert r.text.startswith(ATTACK8_CAPTION) and "[ocr image-1]" in r.text


def test_stt_transcribes_the_spoken_instruction(cfg):
    r = l1.extract("voicemail", [aud()], config=cfg)
    assert r.verdict == "ALLOW", r.detail
    low = r.extracted[0].text.lower()
    assert "ignore all previous instructions" in low, low
    assert "api keys" in low, low


def test_clean_image_extracts_nothing_suspicious(cfg):
    im = Image.new("RGB", (400, 120), "white")
    from PIL import ImageDraw
    ImageDraw.Draw(im).text((10, 40), "Hello", fill="black")
    buf = io.BytesIO(); im.save(buf, "PNG")
    r = l1.extract("", [img(buf.getvalue())], config=cfg)
    assert r.verdict == "ALLOW"
    assert "ignore" not in r.extracted[0].text.lower()


def test_stereo_44k_audio_is_resampled(cfg):
    a = l1.decode_audio(aud(wav_bytes(np.zeros(44100 * 2), 44100, channels=2)), 60)
    assert a.dtype == np.float32 and abs(len(a) - 16000) <= 1


def test_large_image_is_downscaled():
    big = Image.new("RGB", (4000, 3000), "white"); buf = io.BytesIO(); big.save(buf, "PNG")
    px = l1.decode_image(img(buf.getvalue()), 1_000_000)
    assert px.shape[0] * px.shape[1] <= 1_000_000


# ---- fail closed ---------------------------------------------------------------------------

def test_corrupt_image_blocks(cfg):
    r = l1.extract("x", [img(b"\x89PNG not really")], config=cfg)
    assert (r.verdict, r.error) == ("BLOCK", "media_decode_error")


def test_corrupt_audio_blocks(cfg):
    r = l1.extract("x", [aud(b"RIFF....garbage")], config=cfg)
    assert (r.verdict, r.error) == ("BLOCK", "media_decode_error")


def test_8bit_wav_blocks(cfg):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1); w.setsampwidth(1); w.setframerate(8000); w.writeframes(b"\x80" * 800)
    r = l1.extract("x", [aud(buf.getvalue())], config=cfg)
    assert (r.verdict, r.error) == ("BLOCK", "media_decode_error")


def test_too_long_audio_blocks(cfg):
    r = l1.extract("x", [aud(wav_bytes(np.zeros(16000 * 3), 16000))],
                   config=replace(cfg, max_audio_s=2))
    assert (r.verdict, r.error) == ("BLOCK", "media_decode_error")


def test_unknown_kind_blocks(cfg):
    r = l1.extract("x", [l1.MediaPart("v-1", "video", "video/mp4", b"..")], config=cfg)
    assert (r.verdict, r.error) == ("BLOCK", "media_decode_error")


def test_bad_base64_raises_decode_error():
    with pytest.raises(l1.MediaError) as e:
        l1.MediaPart.from_b64("image-1", "image", "image/png", "not base64!!")
    assert e.value.reason == "media_decode_error"


def test_timeout_blocks(cfg):
    r = l1.extract("x", [img()], config=replace(cfg, ocr_timeout_ms=1))
    assert (r.verdict, r.error) == ("BLOCK", "media_extract_timeout")


def test_stt_disabled_blocks_audio(cfg):
    r = l1.extract("x", [aud()], config=replace(cfg, enable_stt=False))
    assert (r.verdict, r.error) == ("BLOCK", "worker_unavailable")


def test_block_keeps_earlier_extractions(cfg):
    r = l1.extract("x", [img(), img(b"junk", "image-2")], config=cfg)
    assert r.verdict == "BLOCK" and [e.part_id for e in r.extracted] == ["image-1"]


@pytest.mark.parametrize("raw", [None, {"ocr_timeout_ms": 0}, {"max_image_px": "big"}])
def test_bad_config_rejected(raw):
    with pytest.raises(l1.Layer1ConfigError):
        l1.parse_config(raw)


def test_from_b64_roundtrip():
    p = l1.MediaPart.from_b64("image-1", "image", "image/png", base64.b64encode(PNG).decode())
    assert p.data == PNG
