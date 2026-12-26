"""Universal encryption layer wrapping every stego format.

All formats call encrypt_payload() before embedding and decrypt_payload()
after extracting, so extraction without the key yields only noise.

Format of the encrypted blob (when password is given):
    salt (16 bytes) || nonce (12 bytes) || ciphertext+tag (AES-256-GCM)

When no password is given the payload is passed through untouched, but a
1-byte flag prefix is added by the *framing* helpers so decoders can tell
encrypted blobs from plaintext:

    flag (1 byte: 0x00 = plain, 0x01 = encrypted) || data

Use wrap()/unwrap() for that framing, or encrypt()/decrypt() for raw crypto.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
NONCE_SIZE = 12
KDF_ITERATIONS = 200_000

FLAG_PLAIN = 0x00
FLAG_ENCRYPTED = 0x01


class DecryptionError(ValueError):
    """Raised when decryption fails (wrong password or corrupt data)."""


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt(data: bytes, password: str) -> bytes:
    """Encrypt bytes with AES-256-GCM. Returns salt||nonce||ciphertext."""
    if not password:
        raise ValueError("password must be a non-empty string")
    salt = os.urandom(SALT_SIZE)
    key = _derive_key(password, salt)
    nonce = os.urandom(NONCE_SIZE)
    ct = AESGCM(key).encrypt(nonce, data, None)
    return salt + nonce + ct


def decrypt(blob: bytes, password: str) -> bytes:
    """Inverse of encrypt(). Raises DecryptionError on failure."""
    if not password:
        raise ValueError("password must be a non-empty string")
    min_len = SALT_SIZE + NONCE_SIZE + 16  # GCM tag is 16 bytes
    if len(blob) < min_len:
        raise DecryptionError("blob too short to be an encrypted payload")
    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ct = blob[SALT_SIZE + NONCE_SIZE:]
    key = _derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except InvalidTag as exc:
        raise DecryptionError(
            "decryption failed: wrong password or corrupted data"
        ) from exc


def wrap(data: bytes, password: str | None = None) -> bytes:
    """Add encryption flag framing. Encrypts when password is given."""
    if password == "":
        raise ValueError("password must be non-empty; omit it for plaintext")
    if password:
        return bytes([FLAG_ENCRYPTED]) + encrypt(data, password)
    return bytes([FLAG_PLAIN]) + data


def unwrap(blob: bytes, password: str | None = None) -> bytes:
    """Remove framing added by wrap(). Decrypts when flag says encrypted."""
    if not blob:
        raise DecryptionError("empty payload")
    flag = blob[0]
    body = blob[1:]
    if flag == FLAG_ENCRYPTED:
        if not password:
            raise DecryptionError(
                "payload is AES-encrypted; supply --password to decrypt"
            )
        return decrypt(body, password)
    if flag == FLAG_PLAIN:
        return body
    # Backwards tolerance: old payloads without framing are returned raw.
    # If the first byte is not a known flag we assume legacy plain data.
    # (Encrypted legacy blobs cannot be detected; caller must pass password.)
    return blob


# ---------------------------------------------------------------------------
# Bit helpers shared by LSB formats
# ---------------------------------------------------------------------------

def bytes_to_bits(data: bytes) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: list[int] | bytes | bytearray) -> bytes:
    # Pad trailing zeros to a full byte (callers normally pass multiples of 8)
    bits = list(bits)
    while len(bits) % 8:
        bits.append(0)
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | (b & 1)
        out.append(byte)
    return bytes(out)
