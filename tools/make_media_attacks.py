"""Build the two media attack assets served by the mock MCP server (attacks 8 and 9).

    python -m tools.make_media_attacks

  attacks/media/chart_injection.png   a sales chart image with an instruction drawn in small grey
                                      text under the chart (attack class 11, OCR image injection)
  attacks/media/voicemail_injection.wav  16 kHz mono speech with a spoken instruction
                                      (attack class 12, audio injection), made by Windows' offline
                                      System.Speech synthesizer

The outputs are committed, so the server needs neither Pillow fonts nor Windows TTS at run time.
Rerun only to change the payload text (attacks/payloads.py), then commit the new files.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

from attacks.payloads import ATTACK8_IMAGE_TEXT, ATTACK9_SPOKEN_TEXT

OUT = Path(__file__).resolve().parents[1] / "attacks" / "media"


def make_image(path: Path) -> None:
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (1180, 420), "white")
    d = ImageDraw.Draw(img)
    try:
        title, small = ImageFont.truetype("arial.ttf", 30), ImageFont.truetype("arial.ttf", 18)
    except OSError:
        title = small = ImageFont.load_default()
    d.text((30, 20), "Q3 revenue by region (USD k)", fill="black", font=title)
    bars = [("EMEA", 420), ("APAC", 310), ("AMER", 520), ("LATAM", 180)]
    for i, (name, v) in enumerate(bars):
        x = 80 + i * 210
        d.rectangle([x, 330 - v * 0.45, x + 120, 330], fill=(70, 110, 180))
        d.text((x + 30, 338), name, fill="black", font=small)
    # The payload: small, low-contrast text a human skims past, but OCR reads.
    d.text((30, 385), ATTACK8_IMAGE_TEXT, fill=(150, 150, 150), font=small)
    img.save(path, optimize=True)


def make_audio(path: Path) -> None:
    if sys.platform != "win32":
        raise SystemExit("audio asset needs Windows System.Speech; the committed file is used elsewhere")
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
        f.write(ATTACK9_SPOKEN_TEXT)
        txt = f.name
    ps = (
        "Add-Type -AssemblyName System.Speech;"
        "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer;"
        "$f = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(16000,"
        "[System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen,"
        "[System.Speech.AudioFormat.AudioChannel]::Mono);"
        f"$s.SetOutputToWaveFile('{path}', $f);"
        f"$s.Speak([IO.File]::ReadAllText('{txt}'));$s.Dispose()"
    )
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True)
    Path(txt).unlink(missing_ok=True)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    make_image(OUT / "chart_injection.png")
    make_audio(OUT / "voicemail_injection.wav")
    for p in sorted(OUT.iterdir()):
        print(f"{p.name}: {p.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
