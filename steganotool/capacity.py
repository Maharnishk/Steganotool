"""Capacity reporting and format recommendation."""
from __future__ import annotations

import os

FORMATS = ["image", "audio", "qr", "text", "pdf", "git"]


def report(path: str | None = None, cover_text: str | None = None) -> dict:
    """Build a capacity report for a given carrier file (if any)."""
    info: dict = {}
    if path and os.path.exists(path):
        ext = os.path.splitext(path)[1].lower()
        info["file"] = path
        info["extension"] = ext
        try:
            if ext in (".png", ".bmp"):
                from . import image_stego
                info["image"] = image_stego.capacity(path)
            elif ext in (".wav", ".flac"):
                from . import audio_stego
                info["audio"] = audio_stego.capacity(path)
            elif ext == ".pdf":
                from . import pdf_stego
                info["pdf"] = pdf_stego.capacity(path)
        except Exception as exc:  # noqa: BLE001
            info["error"] = str(exc)
    if cover_text is not None:
        from . import text_stego
        info["text_append"] = text_stego.capacity(cover_text, "append")
        info["text_interleave"] = text_stego.capacity(cover_text, "interleave")
    info["reference"] = {
        "image_png_800x600": "~1.4 MB (800*600*3 bits, minus header)",
        "audio_wav_30s_44k_stereo": "~330 KB (1 LSB per frame byte)",
        "qr_H_box10": "~tens of KB depending on QR version/size",
        "text_append": "unlimited (invisible suffix)",
        "text_interleave": "1 bit per cover char minus 34-char overhead",
        "pdf_metadata": "~64 KB recommended",
        "pdf_whitespace": "unlimited (~8 file bytes per payload byte)",
        "git_timestamp": "2 bits per commit minus 5-byte overhead",
        "git_whitespace": "unlimited per commit (message size limit)",
    }
    return info


def recommend(payload_bytes: int) -> str:
    """Recommend the most compact sensible format for a payload size."""
    if payload_bytes <= 0:
        return "text"
    if payload_bytes <= 200:
        return "text (zero-width, append mode) or git-whitespace (1 commit)"
    if payload_bytes <= 4_000:
        return "qr (H-level, box_size>=10) or pdf-metadata"
    if payload_bytes <= 100_000:
        return "image PNG (e.g. 800x600) or short WAV clip"
    return "audio WAV/FLAC (highest capacity) or pdf-whitespace"
