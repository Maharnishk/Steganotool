"""Audio steganography: LSB replacement in WAV / FLAC samples.

Theory: PCM audio stores each sample as a 8/16/24/32-bit integer.
Replacing the least significant bit changes amplitude by 1 step --
~ -90 dB for 16-bit audio, far below human hearing and masked by dither.
A 30 s stereo 44.1 kHz 16-bit WAV has 30*44100*2 = 2.6M samples, i.e.
~330 KB of LSB capacity.

WAV is handled with the stdlib `wave` module (byte-level LSB over frames).
FLAC is handled with `soundfile` (integer PCM LSB) when available.
MP3/OGG are refused: lossy psychoacoustic coding destroys LSBs.

Framing: MAGIC b'STGA' || FLAGS(1) || LEN(4) || wrapped payload.
"""
from __future__ import annotations

import os
import struct
import wave

from .crypto import FLAG_ENCRYPTED, bits_to_bytes, bytes_to_bits, unwrap, wrap

MAGIC = b"STGA"
HEADER_LEN = 4 + 1 + 4


def _ext(path: str) -> str:
    return os.path.splitext(path)[1].lower()


# ---------------------------------------------------------------- WAV -------

def _read_wav(path: str):
    with wave.open(path, "rb") as w:
        params = w.getparams()
        frames = w.readframes(w.getnframes())
    return params, frames


def capacity_wav(path: str) -> dict:
    params, frames = _read_wav(path)
    total_bytes = len(frames) // 8
    return {
        "format": "WAV",
        "channels": params.nchannels,
        "sample_width_bytes": params.sampwidth,
        "framerate": params.framerate,
        "n_frames": params.nframes,
        "total_bytes": total_bytes,
        "header_bytes": HEADER_LEN,
        "max_payload_bytes": max(0, total_bytes - HEADER_LEN),
        "max_payload_bytes_encrypted": max(0, total_bytes - HEADER_LEN - 45),
        "duration_sec": params.nframes / float(params.framerate or 1),
    }


def encode_wav(
    input_path: str,
    output_path: str,
    data: bytes,
    password: str | None = None,
) -> dict:
    if isinstance(data, str):
        data = data.encode("utf-8")
    params, frames = _read_wav(input_path)
    raw = bytearray(frames)

    wrapped = wrap(data, password)
    frame = MAGIC + bytes([FLAG_ENCRYPTED if password else 0x00]) \
        + struct.pack(">I", len(wrapped)) + wrapped
    bits = bytes_to_bits(frame)

    if len(bits) > len(raw):
        raise ValueError(
            f"payload too large: needs {len(wrapped)} bytes, "
            f"WAV holds {len(raw) // 8 - HEADER_LEN} bytes"
        )
    for i, bit in enumerate(bits):
        raw[i] = (raw[i] & 0xFE) | bit

    with wave.open(output_path, "wb") as w:
        w.setparams(params)
        w.writeframes(bytes(raw))
    return {
        "output": output_path,
        "payload_bytes": len(data),
        "embedded_bytes": len(frame),
        "encrypted": bool(password),
    }


def _check_audio_flags(header: bytes, wrapped: bytes) -> None:
    if header[4] not in (0x00, 0x01):
        raise ValueError(f"bad payload flag byte 0x{header[4]:02x}")
    if not wrapped:
        raise ValueError("truncated payload")
    expected = (0x00,) if header[4] == 0x00 else (0x01, 0x02)
    if wrapped[0] not in expected:
        raise ValueError("payload flag byte does not match framing")


def decode_wav(path: str, password: str | None = None) -> bytes:
    # Header first, then read only the frames the payload claims; a WAV
    # header can claim billions of frames in a tiny file.
    with wave.open(path, "rb") as w:
        params = w.getparams()
        frame_size = params.sampwidth * params.nchannels
        if frame_size <= 0:
            raise ValueError("bad WAV frame size")
        header_frames = (HEADER_LEN * 8 + frame_size - 1) // frame_size
        raw = w.readframes(header_frames)
        header = bits_to_bytes(bytes(b & 1 for b in raw[: HEADER_LEN * 8]))
        if header[:4] != MAGIC:
            raise ValueError("no hidden payload found in WAV (bad magic)")
        if len(header) < HEADER_LEN:
            raise ValueError("truncated WAV payload")
        (payload_len,) = struct.unpack(">I", header[5:9])
        total = (HEADER_LEN + payload_len) * 8
        if total > params.nframes * frame_size:
            raise ValueError("truncated WAV payload")
        w.rewind()
        raw = w.readframes((total + frame_size - 1) // frame_size)
    if len(raw) < total:
        raise ValueError("truncated WAV payload")
    frame = bits_to_bytes(bytes(b & 1 for b in raw[:total]))
    wrapped = frame[HEADER_LEN:]
    _check_audio_flags(header, wrapped)
    return unwrap(wrapped, password)


def audio_difference_db(input_path: str, stego_path: str) -> float:
    """Rough quality check: peak sample-byte difference expressed in dB.

    Since only LSBs change, the max abs byte delta is 1. Returns the
    ratio of peak signal to peak error in dB (inf if identical).
    """
    _, a = _read_wav(input_path)
    _, b = _read_wav(stego_path)
    n = min(len(a), len(b))
    peak = 0
    err = 0
    for i in range(n):
        if abs(a[i] - 128) > peak:
            peak = abs(a[i] - 128)
        d = abs(a[i] - b[i])
        if d > err:
            err = d
    if err == 0:
        return float("inf")
    import math
    return 20 * math.log10(max(peak, 1) / err)


# ---------------------------------------------------------------- FLAC ------

def _require_soundfile():
    try:
        import soundfile  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "FLAC support needs the 'soundfile' package: pip install soundfile"
        ) from exc


def capacity_flac(path: str) -> dict:
    _require_soundfile()
    import soundfile as sf
    info = sf.info(path)
    # 1 LSB per channel per frame
    total_bits = info.frames * info.channels
    total_bytes = total_bits // 8
    return {
        "format": "FLAC",
        "channels": info.channels,
        "samplerate": info.samplerate,
        "frames": info.frames,
        "total_bytes": total_bytes,
        "header_bytes": HEADER_LEN,
        "max_payload_bytes": max(0, total_bytes - HEADER_LEN),
        "max_payload_bytes_encrypted": max(0, total_bytes - HEADER_LEN - 45),
        "duration_sec": info.frames / float(info.samplerate or 1),
    }


def _flac_dtype(path: str) -> str:
    """Native integer dtype for a FLAC file so LSBs survive round-trips.

    soundfile upscales e.g. PCM_16 to int32 by <<16, whose low 16 bits are
    discarded on write -- so we must embed in the *native* width's LSB.
    """
    import soundfile as sf
    subtype = sf.info(path).subtype
    if subtype == "PCM_16":
        return "int16"
    if subtype in ("PCM_24", "PCM_32"):
        return "int32"
    # FLOAT/DOUBLE/OPUS-ish: fall back to 16-bit PCM conversion path.
    return "int16"


def encode_flac(
    input_path: str,
    output_path: str,
    data: bytes,
    password: str | None = None,
) -> dict:
    _require_soundfile()
    import soundfile as sf
    if isinstance(data, str):
        data = data.encode("utf-8")

    dtype = _flac_dtype(input_path)
    subtype = sf.info(input_path).subtype
    if subtype not in ("PCM_16", "PCM_24", "PCM_32"):
        subtype = "PCM_16"
    pcm, sr = sf.read(input_path, dtype=dtype)
    single = pcm.ndim == 1
    flat = pcm.reshape(-1).copy()

    wrapped = wrap(data, password)
    frame = MAGIC + bytes([FLAG_ENCRYPTED if password else 0x00]) \
        + struct.pack(">I", len(wrapped)) + wrapped
    bits = bytes_to_bits(frame)
    if len(bits) > len(flat):
        raise ValueError(
            f"payload too large: needs {len(wrapped)} bytes, "
            f"FLAC holds {len(flat) // 8 - HEADER_LEN} bytes"
        )
    # Embed at the native LSB. PCM_24 is upscaled to int32 by <<8, so its
    # native LSB is bit 8 here; writing bit 0 would be truncated away.
    shift = 8 if subtype == "PCM_24" else 0
    mask = 1 << shift
    for i, bit in enumerate(bits):
        flat[i] = (int(flat[i]) & ~mask) | (bit << shift)
    out = flat.reshape(pcm.shape)
    if single:
        out = out.reshape(-1)
    sf.write(output_path, out, sr, format="FLAC", subtype=subtype)
    return {
        "output": output_path,
        "payload_bytes": len(data),
        "embedded_bytes": len(frame),
        "encrypted": bool(password),
    }


def decode_flac(path: str, password: str | None = None) -> bytes:
    _require_soundfile()
    import soundfile as sf
    info = sf.info(path)
    dtype = _flac_dtype(path)
    shift = 8 if info.subtype == "PCM_24" else 0

    def sample_bits(values):
        return [(int(v) >> shift) & 1 for v in values]

    def read_prefix(n_samples: int):
        # Header first: sf.read(frames=...) bounds memory to what the
        # (checked-below) payload length actually needs.
        frames = (n_samples + info.channels - 1) // info.channels
        pcm, _ = sf.read(path, dtype=dtype, frames=frames)
        return pcm.reshape(-1)

    header = bits_to_bytes(sample_bits(read_prefix(HEADER_LEN * 8)[: HEADER_LEN * 8]))
    if header[:4] != MAGIC:
        raise ValueError("no hidden payload found in FLAC (bad magic)")
    if len(header) < HEADER_LEN:
        raise ValueError("truncated FLAC payload")
    (payload_len,) = struct.unpack(">I", header[5:9])
    total = HEADER_LEN + payload_len
    if total * 8 > info.frames * info.channels:
        raise ValueError("truncated FLAC payload")
    flat = read_prefix(total * 8)
    if len(flat) < total * 8:
        raise ValueError("truncated FLAC payload")
    frame = bits_to_bytes(sample_bits(flat[: total * 8]))
    wrapped = frame[HEADER_LEN:]
    _check_audio_flags(header, wrapped)
    return unwrap(wrapped, password)


# ------------------------------------------------------------- dispatch -----

def capacity(path: str) -> dict:
    ext = _ext(path)
    if ext == ".wav":
        return capacity_wav(path)
    if ext == ".flac":
        return capacity_flac(path)
    raise ValueError(f"unsupported audio format '{ext}'; use WAV or FLAC")


def encode(
    input_path: str,
    output_path: str,
    data: bytes,
    password: str | None = None,
) -> dict:
    ext = _ext(input_path)
    if ext == ".wav":
        if _ext(output_path) != ".wav":
            raise ValueError("WAV input must produce WAV output")
        return encode_wav(input_path, output_path, data, password)
    if ext == ".flac":
        if _ext(output_path) != ".flac":
            raise ValueError("FLAC input must produce FLAC output")
        return encode_flac(input_path, output_path, data, password)
    raise ValueError(f"unsupported audio format '{ext}'; use WAV or FLAC")


def decode(path: str, password: str | None = None) -> bytes:
    ext = _ext(path)
    if ext == ".wav":
        return decode_wav(path, password)
    if ext == ".flac":
        return decode_flac(path, password)
    raise ValueError(f"unsupported audio format '{ext}'; use WAV or FLAC")
