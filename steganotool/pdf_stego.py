"""PDF steganography: three complementary channels.

1. Metadata   -- payload (base64, optionally AES-encrypted) stored in the
   document information dictionary (/Keywords, fallback custom key).
   Invisible in every reader; survives print-to-PDF poorly but copy well.
2. Invisible text layer -- a white-on-white 1pt line "[[STEGO:<b64>]]"
   overlaid at the page corner via a reportlab overlay merged with pypdf.
   Renders invisibly, extracts via text extraction.
3. Whitespace  -- hidden bits appended as PDF comments ("%...") before the
   final %%EOF. Lines starting with '%' are ignored by readers, so the
   rendering is pixel-identical. Bits encoded as SPACE=0 / TAB=1 runs.

All three can be combined. decode() tries metadata, then invisible text,
then whitespace unless a specific method is requested.
"""
from __future__ import annotations

import base64
import io
import os
import re

from .crypto import unwrap, wrap

META_KEY = "/Keywords"
META_MARKER = "STEGO1:"
INVISIBLE_MARKER_START = "[[STEGO:"
INVISIBLE_MARKER_END = "]]"
WS_BEGIN = b"%STEGO-BEGIN\n"
WS_END = b"%STEGO-END\n"
MAX_PDF_BYTES = 100_000_000


def _check_pdf_size(path: str) -> None:
    if os.path.getsize(path) > MAX_PDF_BYTES:
        raise ValueError(f"PDF too large: exceeds {MAX_PDF_BYTES} bytes")


# ------------------------------------------------------------- helpers ------

def _ensure_pypdf():
    try:
        import pypdf  # noqa: F401
    except ImportError as exc:
        raise ImportError("PDF support needs pypdf: pip install pypdf") from exc


def _ensure_reportlab():
    try:
        import reportlab  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "PDF creation needs reportlab: pip install reportlab") from exc


def create_blank_pdf(path: str, text: str = "Steganography carrier document.") -> str:
    """Create a minimal one-page PDF carrier with reportlab."""
    _ensure_reportlab()
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    c = canvas.Canvas(path, pagesize=letter)
    c.setFont("Helvetica", 12)
    c.drawString(72, 720, text)
    c.save()
    return path


# ------------------------------------------------------------- metadata -----

def encode_metadata(
    input_path: str | None,
    output_path: str,
    data: bytes | str,
    password: str | None = None,
) -> dict:
    _ensure_pypdf()
    from pypdf import PdfReader, PdfWriter
    if input_path is not None and not os.path.exists(input_path):
        raise FileNotFoundError(f"input PDF not found: {input_path}")
    if isinstance(data, str):
        data = data.encode("utf-8")
    wrapped = wrap(data, password)
    b64 = META_MARKER + base64.b64encode(wrapped).decode("ascii")

    writer = PdfWriter()
    if input_path and os.path.exists(input_path):
        reader = PdfReader(input_path)
        for page in reader.pages:
            writer.add_page(page)
        if reader.metadata:
            writer.add_metadata({k: v for k, v in reader.metadata.items()})
    else:
        # build a minimal blank page (US Letter, empty content)
        writer.add_blank_page(width=612, height=792)
    writer.add_metadata({META_KEY: b64})
    with open(output_path, "wb") as f:
        writer.write(f)
    return {"output": output_path, "method": "metadata",
            "payload_bytes": len(data), "encrypted": bool(password)}


def decode_metadata(path: str, password: str | None = None) -> bytes:
    _ensure_pypdf()
    _check_pdf_size(path)
    from pypdf import PdfReader
    reader = PdfReader(path)
    meta = reader.metadata or {}
    raw = meta.get(META_KEY, "")
    raw = str(raw)
    if not raw.startswith(META_MARKER):
        # search any metadata value for the marker (tolerant)
        found = None
        for v in meta.values():
            if META_MARKER in str(v):
                found = str(v)
                break
        if found is None:
            raise ValueError("no metadata payload found")
        raw = found[found.index(META_MARKER):]
    b64 = raw[len(META_MARKER):].strip()
    wrapped = base64.b64decode(b64)
    return unwrap(wrapped, password)


# ----------------------------------------------------- invisible text -------

def encode_invisible(
    input_path: str | None,
    output_path: str,
    data: bytes | str,
    password: str | None = None,
) -> dict:
    """Overlay white 1pt base64 text on page 1."""
    _ensure_pypdf()
    _ensure_reportlab()
    from pypdf import PdfReader, PdfWriter
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    if input_path is not None and not os.path.exists(input_path):
        raise FileNotFoundError(f"input PDF not found: {input_path}")
    if isinstance(data, str):
        data = data.encode("utf-8")
    wrapped = wrap(data, password)
    b64 = base64.b64encode(wrapped).decode("ascii")
    marker_text = f"{INVISIBLE_MARKER_START}{b64}{INVISIBLE_MARKER_END}"

    # Build overlay PDF in memory with identical page size.
    if input_path and os.path.exists(input_path):
        reader = PdfReader(input_path)
        if len(reader.pages) == 0:
            raise ValueError("input PDF has no pages")
        box = reader.pages[0].mediabox
        w, h = float(box.width), float(box.height)
    else:
        reader = None
        w, h = letter
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(w, h))
    c.setFillColorRGB(1, 1, 1)  # white on white
    c.setFont("Helvetica", 1)
    # Corner position; long strings may overflow -- split into chunks.
    y = 10.0
    chunk = 200
    for i in range(0, len(marker_text), chunk):
        c.drawString(10, y, marker_text[i:i + chunk])
        y += 2.0
    c.save()
    buf.seek(0)

    from pypdf import PdfReader as R2
    overlay = R2(buf)
    writer = PdfWriter()
    if reader is None:
        # fresh carrier: overlay page is the document
        writer.add_page(overlay.pages[0])
    else:
        for i, page in enumerate(reader.pages):
            writer.add_page(page)
            if i == 0:
                writer.pages[0].merge_page(overlay.pages[0])
        if reader.metadata:
            writer.add_metadata({k: v for k, v in reader.metadata.items()})
    with open(output_path, "wb") as f:
        writer.write(f)
    return {"output": output_path, "method": "invisible",
            "payload_bytes": len(data), "encrypted": bool(password)}


def decode_invisible(path: str, password: str | None = None) -> bytes:
    _ensure_pypdf()
    _check_pdf_size(path)
    from pypdf import PdfReader
    reader = PdfReader(path)
    pattern = re.compile(
        re.escape(INVISIBLE_MARKER_START) + r"([A-Za-z0-9+/=]+)"
        + re.escape(INVISIBLE_MARKER_END))
    found: list[str] = []
    for page in reader.pages:
        try:
            text = page.extract_text() or ""
        except Exception:
            text = ""
        # Remove whitespace inserted by extraction (wrapping) inside marker.
        compact = re.sub(r"\s+", "", text)
        for m in pattern.finditer(compact):
            found.append(m.group(1))
    if not found:
        raise ValueError("no invisible-text payload found")
    wrapped = base64.b64decode("".join(found))
    return unwrap(wrapped, password)


# --------------------------------------------------------- whitespace -------

def _ws_encode_bits(payload: bytes) -> bytes:
    """Encode bytes as SPACE(0)/TAB(1) lines inside PDF comments."""
    out = bytearray()
    out += WS_BEGIN
    n = len(payload).to_bytes(4, "big")
    for byte in n + payload:
        for i in range(7, -1, -1):
            out.append(0x20 if ((byte >> i) & 1) == 0 else 0x09)
        out.append(0x0A)  # newline per byte keeps lines short
    out += WS_END
    # Prefix each line with '%' so PDF readers treat it as a comment.
    lines = bytes(out).split(b"\n")
    commented = b"\n".join(
        (b"%" + ln) if ln and not ln.startswith(b"%") else ln for ln in lines)
    return commented


def _ws_decode_bits(blob: bytes) -> bytes:
    start = blob.find(WS_BEGIN)
    # commented variant: search without requiring leading '%'
    if start == -1:
        start = blob.find(b"STEGO-BEGIN")
        if start == -1:
            raise ValueError("no whitespace payload found")
        start = blob.rfind(b"\n", 0, start) + 1
    end = blob.find(WS_END, start)
    if end == -1:
        end = blob.find(b"STEGO-END", start)
        if end == -1:
            raise ValueError("truncated whitespace payload")
    section = blob[start:end]
    bits: list[int] = []
    for byte in section:
        if byte == 0x20:
            bits.append(0)
        elif byte == 0x09:
            bits.append(1)
        # ignore everything else (% letters newlines digits -)
    if len(bits) < 32:
        raise ValueError("truncated whitespace payload")
    length = 0
    for b in bits[:32]:
        length = (length << 1) | b
    total = 32 + length * 8
    if len(bits) < total:
        raise ValueError("truncated whitespace payload")
    out = bytearray()
    for i in range(32, total, 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


def encode_whitespace(
    input_path: str | None,
    output_path: str,
    data: bytes | str,
    password: str | None = None,
) -> dict:
    if isinstance(data, str):
        data = data.encode("utf-8")
    if input_path is not None and not os.path.exists(input_path):
        raise FileNotFoundError(f"input PDF not found: {input_path}")
    if input_path:
        with open(input_path, "rb") as f:
            pdf = f.read()
    else:
        # Random-name temp file (not a predictable output-derived path a
        # symlink could be planted on), always cleaned up.
        import tempfile
        fd, tmp = tempfile.mkstemp(
            suffix=".tmp.pdf",
            dir=os.path.dirname(os.path.abspath(output_path)))
        os.close(fd)
        try:
            create_blank_pdf(tmp)
            with open(tmp, "rb") as f:
                pdf = f.read()
        finally:
            os.remove(tmp)
    wrapped = wrap(data, password)
    comment_block = _ws_encode_bits(wrapped)
    # Append AFTER %%EOF as trailing comments. Every byte before %%EOF --
    # including the xref table and its startxref offset -- stays untouched,
    # so the document remains fully valid. Readers ignore trailing data
    # after %%EOF and render pixel-identically; pypdf still parses it.
    if not pdf.endswith(b"\n"):
        pdf += b"\n"
    # NOTE: no trailing %%EOF is added -- the original %%EOF stays the last
    # one in the file so strict parsers (pypdf) still locate startxref.
    stego = pdf + comment_block + b"\n"
    with open(output_path, "wb") as f:
        f.write(stego)
    return {"output": output_path, "method": "whitespace",
            "payload_bytes": len(data), "embedded_bytes": len(comment_block),
            "encrypted": bool(password)}


def decode_whitespace(path: str, password: str | None = None) -> bytes:
    _check_pdf_size(path)
    with open(path, "rb") as f:
        blob = f.read()
    wrapped = _ws_decode_bits(blob)
    return unwrap(wrapped, password)


# ------------------------------------------------------------- unified ------

def encode(
    input_path: str | None,
    output_path: str,
    data: bytes | str,
    password: str | None = None,
    method: str = "metadata",
) -> dict:
    method = method.lower()
    if method == "metadata":
        return encode_metadata(input_path, output_path, data, password)
    if method == "invisible":
        return encode_invisible(input_path, output_path, data, password)
    if method == "whitespace":
        return encode_whitespace(input_path, output_path, data, password)
    raise ValueError(f"unknown PDF method '{method}'")


def decode(
    path: str,
    password: str | None = None,
    method: str = "auto",
) -> bytes:
    method = method.lower()
    if method == "metadata":
        return decode_metadata(path, password)
    if method == "invisible":
        return decode_invisible(path, password)
    if method == "whitespace":
        return decode_whitespace(path, password)
    if method == "auto":
        errors = []
        for fn in (decode_metadata, decode_invisible, decode_whitespace):
            try:
                return fn(path, password)
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
        raise ValueError("no PDF payload found (tried metadata, invisible, "
                         "whitespace): " + " | ".join(errors))
    raise ValueError(f"unknown PDF method '{method}'")


def capacity(path: str | None = None) -> dict:
    return {
        "metadata": "up to ~64 KB recommended (unlimited technically)",
        "invisible": "a few KB per page (base64 expands data by ~33%)",
        "whitespace": "unlimited (file grows ~8 bytes per payload byte)",
    }
