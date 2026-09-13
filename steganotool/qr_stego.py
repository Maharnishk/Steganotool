"""QR-code steganography via error-correction redundancy.

Theory: QR codes use Reed-Solomon error correction. At level H up to ~30%
of codewords can be damaged yet the symbol still scans to the original
message. We exploit that tolerance: the QR is rendered for a cover URL,
then the *image pixels* of the QR carry an LSB-embedded secret. Because an
LSB flip changes a pixel by 1/255, binarisation thresholds used by readers
are unaffected, so the code scans identically while carrying a hidden
payload extractable only with this tool.

This mirrors real "error correction exploitation": spare redundancy budget
is spent on a covert channel instead of damage tolerance.
"""
from __future__ import annotations

import struct

import qrcode
from qrcode.constants import ERROR_CORRECT_H, ERROR_CORRECT_M
from PIL import Image

from .crypto import FLAG_ENCRYPTED, bits_to_bytes, bytes_to_bits, unwrap, wrap
from . import image_stego

MAGIC = b"STGQ"
HEADER_LEN = 4 + 1 + 4
EC_LEVELS = {"L": 1, "M": 0, "Q": 3, "H": 2}


def generate(
    cover_text: str,
    output_path: str,
    secret: bytes | None = None,
    password: str | None = None,
    ec_level: str = "H",
    box_size: int = 10,
    border: int = 4,
) -> dict:
    """Create a QR PNG for cover_text, optionally embedding secret via LSB."""
    ec = EC_LEVELS.get(ec_level.upper(), 2)
    qr = qrcode.QRCode(
        error_correction=ec, box_size=box_size, border=border)
    qr.add_data(cover_text)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    img.save(output_path)

    info: dict = {
        "output": output_path,
        "cover": cover_text,
        "ec_level": ec_level.upper(),
        "size": img.size,
        "embedded": False,
    }
    if secret is not None:
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        wrapped = wrap(secret, password)
        frame = MAGIC + bytes([FLAG_ENCRYPTED if password else 0x00]) \
            + struct.pack(">I", len(wrapped)) + wrapped
        bits = bytes_to_bits(frame)
        pixels = list(img.getdata())
        flat: list[int] = []
        for r, g, b in pixels:
            flat.extend([r, g, b])
        if len(bits) > len(flat):
            raise ValueError(
                f"secret too large for QR image: needs {len(wrapped)} bytes, "
                f"QR holds {len(flat) // 8 - HEADER_LEN} bytes. "
                f"Increase box_size or shorten the secret."
            )
        for i, bit in enumerate(bits):
            flat[i] = (flat[i] & 0xFE) | bit
        img2 = Image.new("RGB", img.size)
        img2.putdata([tuple(flat[i:i + 3]) for i in range(0, len(flat), 3)])
        img2.save(output_path)
        info.update({
            "embedded": True,
            "payload_bytes": len(secret),
            "embedded_bytes": len(frame),
            "encrypted": bool(password),
        })
    return info


def capacity(qr_image_path: str) -> dict:
    """LSB capacity of an existing QR PNG."""
    with Image.open(qr_image_path) as img:
        img = img.convert("RGB")
        w, h = img.size
    total = w * h * 3 // 8
    return {
        "width": w,
        "height": h,
        "total_bytes": total,
        "header_bytes": HEADER_LEN,
        "max_payload_bytes": max(0, total - HEADER_LEN),
        "max_payload_bytes_encrypted": max(0, total - HEADER_LEN - 45),
    }


def decode_secret(qr_image_path: str, password: str | None = None) -> bytes:
    """Extract the hidden LSB payload from a QR PNG."""
    with Image.open(qr_image_path) as img:
        img = img.convert("RGB")
        pixels = list(img.getdata())
    flat: list[int] = []
    for r, g, b in pixels:
        flat.extend([r, g, b])
    bits = [v & 1 for v in flat]
    header = bits_to_bytes(bits[: HEADER_LEN * 8])
    if header[:4] != MAGIC:
        # Tolerate plain image-stego frames too (user may have used them).
        if header[:4] == image_stego.MAGIC:
            (ln,) = struct.unpack(">I", header[5:9])
            frame = bits_to_bytes(bits[:(HEADER_LEN + ln) * 8])
            return unwrap(frame[HEADER_LEN:], password)
        raise ValueError("no hidden payload found in QR image (bad magic)")
    (payload_len,) = struct.unpack(">I", header[5:9])
    frame = bits_to_bytes(bits[:(HEADER_LEN + payload_len) * 8])
    return unwrap(frame[HEADER_LEN:], password)


def decode_visible(qr_image_path: str) -> str:
    """Read the visible QR content (the cover URL/text).

    Prefers OpenCV's QRCodeDetector; falls back to error if unavailable.
    """
    try:
        import cv2
    except ImportError as exc:
        raise ImportError(
            "decode_visible needs opencv-python: pip install opencv-python"
        ) from exc
    img = cv2.imread(qr_image_path)
    if img is None:
        raise ValueError(f"cannot read image '{qr_image_path}'")
    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    if not data:
        raise ValueError("no QR code detected in image")
    return data
