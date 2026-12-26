"""Zero-width Unicode text steganography.

Invisible characters embedded between visible ones:
    U+200B ZERO WIDTH SPACE      -> bit 0
    U+200C ZERO WIDTH NON-JOINER -> bit 1
    U+200D ZERO WIDTH JOINER     -> (reserved separator, unused in v1)
    U+FEFF ZERO WIDTH NO-BREAK SPACE -> start/end sentinel

The output renders identically to the cover text in Discord, Slack,
browsers, etc., but carries a hidden binary message in the invisible
pattern. Recipients without the tool (and key) see only normal text.

Framing: SENTINEL || LEN(32 bits, big-endian, as ZW chars) || payload bits
as ZW chars || SENTINEL. Modes:
  - 'append': invisible block appended after cover (unlimited capacity,
    robust, survives word-wrap).
  - 'interleave': one ZW char woven after each cover char (capacity =
    len(cover) chars; breaks if the platform normalises whitespace, but
    less obvious under cursor inspection).
"""
from __future__ import annotations

from .crypto import bits_to_bytes, bytes_to_bits, unwrap, wrap

ZWSP = "\u200b"  # 0
ZWNJ = "\u200c"  # 1
ZWJ = "\u200d"   # reserved
SENTINEL = "\ufeff"

ZW_CHARS = {ZWSP, ZWNJ, ZWJ, SENTINEL}

_BIT_TO_ZW = {"0": ZWSP, "1": ZWNJ}
_ZW_TO_BIT = {ZWSP: "0", ZWNJ: "1"}


def _bits_to_zw(bits: list[int]) -> str:
    return "".join(ZWNJ if b else ZWSP for b in bits)


def _zw_to_bits(s: str) -> list[int]:
    out: list[int] = []
    for ch in s:
        if ch == ZWSP:
            out.append(0)
        elif ch == ZWNJ:
            out.append(1)
        # ZWJ/SENTINEL are structural; skip them here
    return out


def capacity(cover_text: str, mode: str = "append") -> dict:
    if mode == "interleave":
        # one invisible char per gap between visible chars
        max_chars = max(0, len(cover_text) - 1) if cover_text else 0
        overhead_chars = 32 + 2  # length prefix + sentinels
        return {
            "mode": mode,
            "cover_chars": len(cover_text),
            "max_hidden_bits": max_chars,
            "max_hidden_bytes": max(0, (max_chars - overhead_chars) // 8),
        }
    return {
        "mode": "append",
        "cover_chars": len(cover_text),
        "max_hidden_bits": "unlimited (invisible suffix)",
        "max_hidden_bytes": "unlimited (invisible suffix)",
    }


def encode(
    cover_text: str,
    secret: bytes | str,
    password: str | None = None,
    mode: str = "append",
) -> str:
    """Hide secret inside cover_text; returns the stego text."""
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    wrapped = wrap(secret, password)
    if len(wrapped) > 0xFFFFFFFF:
        raise ValueError("secret too large")
    length = len(wrapped).to_bytes(4, "big")
    bits = bytes_to_bits(length) + bytes_to_bits(wrapped)
    zw = _bits_to_zw(bits)
    block = SENTINEL + zw + SENTINEL

    if mode == "append":
        return cover_text + block
    if mode == "interleave":
        gaps = max(0, len(cover_text) - 1)
        # Sentinels sit outside the gaps; only the bit chars need room.
        inner = zw  # length+payload bits as zw
        if len(inner) > gaps:
            raise ValueError(
                f"secret too large for interleave mode: needs {len(inner)} "
                f"invisible chars, cover has {gaps} gaps. Use mode='append' "
                f"or a longer cover text."
            )
        # Weave invisible chars between chars; sentinels at the very
        # start/end so extraction stays uniform.
        chars = list(cover_text)
        out: list[str] = [SENTINEL]
        for i, ch in enumerate(chars):
            out.append(ch)
            if i < len(inner) and i < len(chars) - 1:
                out.append(inner[i])
        # Any remaining inner chars (when cover much longer than payload)
        # were already placed; leftover gaps stay clean. If payload longer
        # than gaps we already raised. Append END sentinel.
        # NOTE: when cover >> payload, only first len(inner) gaps are used
        # and decoding must know where the payload ends -- it does, via the
        # 32-bit length prefix.
        out.append(SENTINEL)
        return "".join(out)
    raise ValueError(f"unknown mode '{mode}'; use 'append' or 'interleave'")


def _extract_zw_payload(stego_text: str) -> bytes:
    # Find outermost sentinels; fall back to scanning all zw chars.
    start = stego_text.find(SENTINEL)
    end = stego_text.rfind(SENTINEL)
    if start != -1 and end != -1 and end > start:
        inner = stego_text[start + 1:end]
    else:
        inner = stego_text
    bits = _zw_to_bits(inner)
    if len(bits) < 32:
        raise ValueError("no hidden payload found (too few invisible chars)")
    length = int("".join(str(b) for b in bits[:32]), 2)
    total = 32 + length * 8
    if len(bits) < total:
        raise ValueError(
            f"truncated hidden message: header says {length} bytes, "
            f"found {(len(bits) - 32) // 8}"
        )
    payload_bits = bits[32:total]
    bitstr = "".join(str(b) for b in payload_bits)
    return bytes(int(bitstr[i:i + 8], 2) for i in range(0, len(bitstr), 8))


def decode(stego_text: str, password: str | None = None) -> bytes:
    """Extract hidden bytes from stego text."""
    # Quick check: any invisible chars at all?
    if not any(c in stego_text for c in (ZWSP, ZWNJ, SENTINEL)):
        raise ValueError("no hidden payload found (no invisible characters)")
    wrapped = _extract_zw_payload(stego_text)
    return unwrap(wrapped, password)


def visible_text(stego_text: str) -> str:
    """Strip invisible characters, returning what a normal reader sees."""
    return "".join(c for c in stego_text if c not in ZW_CHARS)
