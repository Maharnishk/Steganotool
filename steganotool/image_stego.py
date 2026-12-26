"""Image steganography: LSB encoding in PNG/BMP via Pillow.

Theory: each colour channel byte (R/G/B) contributes its least significant
bit. Flipping it changes intensity by at most 1/255 -- invisible to the eye
but recoverable bit-for-bit. Lossless formats (PNG, BMP) preserve these
bits; JPEG's lossy DCT would destroy them, so JPEG is refused.

Framing inside the pixel stream (big-endian):
    MAGIC (4 bytes: b'STGI') || FLAGS (1) || LEN (4) || WRAPPED_PAYLOAD
where WRAPPED_PAYLOAD = crypto.wrap(plaintext, password) and LEN is the
length of WRAPPED_PAYLOAD. FLAGS bit0 mirrors the crypto flag for quick
inspection (informational only; crypto.unwrap is authoritative).
"""
from __future__ import annotations

import os
import struct

from PIL import Image

from .crypto import FLAG_ENCRYPTED, bits_to_bytes, bytes_to_bits, unwrap, wrap

MAGIC = b"STGI"
HEADER_LEN = 4 + 1 + 4  # MAGIC + FLAGS + LEN
SUPPORTED_EXTS = {".png", ".bmp"}
# Refuse absurd declared sizes before allocating pixels (decompression
# bombs compress to tiny files). 10000x10000 is already generous.
MAX_PIXELS = 100_000_000


def _load_rgb(path: str):
    """Return (w, h, RGB bytes) without materialising a huge image."""
    with Image.open(path) as img:
        w, h = img.size
        if w * h > MAX_PIXELS:
            raise ValueError(
                f"image too large: {w}x{h} exceeds {MAX_PIXELS} pixels")
        return w, h, img.convert("RGB").tobytes()


def _check_format(path: str) -> None:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".jpg" or ext == ".jpeg":
        raise ValueError(
            "JPEG uses lossy compression which destroys LSB data; "
            "use PNG or BMP"
        )
    if ext not in SUPPORTED_EXTS:
        raise ValueError(f"unsupported image format '{ext}'; use PNG or BMP")


def capacity(image_path: str) -> dict:
    """Return max payload size (bytes) that fits in the image."""
    with Image.open(image_path) as img:
        w, h = img.size
    total_bits = w * h * 3  # 1 LSB per R/G/B channel
    total_bytes = total_bits // 8
    usable = max(0, total_bytes - HEADER_LEN)
    # If encrypted, crypto framing costs 1 + 16 + 12 + 16 = 45 bytes overhead.
    return {
        "width": w,
        "height": h,
        "channels": 3,
        "total_bytes": total_bytes,
        "header_bytes": HEADER_LEN,
        "max_payload_bytes": usable,
        "max_payload_bytes_encrypted": max(0, usable - 45),
    }


def encode(
    input_path: str,
    output_path: str,
    data: bytes,
    password: str | None = None,
) -> dict:
    """Hide data in image LSBs and save to output_path (PNG/BMP)."""
    _check_format(input_path)
    _check_format(output_path)
    if isinstance(data, str):
        data = data.encode("utf-8")

    wrapped = wrap(data, password)
    flags = FLAG_ENCRYPTED if password else 0x00
    frame = MAGIC + bytes([flags]) + struct.pack(">I", len(wrapped)) + wrapped
    bits = bytes_to_bits(frame)

    w, h, raw = _load_rgb(input_path)
    flat = bytearray(raw)

    if len(bits) > len(flat):
        cap = len(flat) // 8 - HEADER_LEN
        raise ValueError(
            f"payload too large: needs {len(wrapped)} bytes, "
            f"image holds {cap} bytes"
        )

    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit

    Image.frombytes("RGB", (w, h), bytes(flat)).save(output_path)
    return {
        "output": output_path,
        "payload_bytes": len(data),
        "embedded_bytes": len(frame),
        "capacity_bytes": len(flat) // 8 - HEADER_LEN,
        "encrypted": bool(password),
    }


def _masked_bits(data: bytes) -> bytes:
    # 1 byte per bit value, not a Python list of ints (8+ bytes each):
    # a crafted 100M-pixel PNG must not amplify into multi-GB RAM.
    return bytes(v & 1 for v in data)


def _check_flag_byte(flags: int, wrapped: bytes) -> None:
    if flags not in (0x00, 0x01):
        raise ValueError(f"bad payload flag byte 0x{flags:02x}")
    if not wrapped:
        raise ValueError("truncated payload: missing wrapped payload")
    expected = (0x00,) if flags == 0x00 else (0x01, 0x02)
    if wrapped[0] not in expected:
        raise ValueError("payload flag byte does not match framing")


def _extract_wrapped(path: str, magics: tuple[bytes, ...]) -> bytes:
    """Read header first, then only as many rows as the payload claims.

    Never materialises bits for the whole carrier: a tiny solid-color
    PNG can claim 100M pixels, and the old decode built a list of one
    Python int per channel byte before even checking the magic.
    """
    with Image.open(path) as img:
        w, h = img.size
        if w * h > MAX_PIXELS:
            raise ValueError(
                f"image too large: {w}x{h} exceeds {MAX_PIXELS} pixels")
        per_row = w * 3

        def raw_prefix(n_bits: int) -> bytes:
            rows = min(h, max(1, (n_bits + per_row - 1) // per_row))
            return img.crop((0, 0, w, rows)).convert("RGB").tobytes()

        header = bits_to_bytes(_masked_bits(raw_prefix(HEADER_LEN * 8)[: HEADER_LEN * 8]))
        if header[:4] not in magics:
            raise ValueError("no hidden payload found (bad magic)")
        if len(header) < HEADER_LEN:
            raise ValueError("truncated payload: image too small for header")
        (payload_len,) = struct.unpack(">I", header[5:9])
        total_bits = (HEADER_LEN + payload_len) * 8
        if total_bits > w * h * 3:
            raise ValueError("truncated payload: image too small for header length")
        frame = bits_to_bytes(_masked_bits(raw_prefix(total_bits)[:total_bits]))
    wrapped = frame[HEADER_LEN:]
    _check_flag_byte(header[4], wrapped)
    return wrapped


def decode(input_path: str, password: str | None = None) -> bytes:
    """Extract hidden data from an image."""
    return unwrap(_extract_wrapped(input_path, (MAGIC,)), password)
