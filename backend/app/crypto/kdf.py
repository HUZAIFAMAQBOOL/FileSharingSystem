"""Password-based key derivation using scrypt for encrypting user private keys."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SCRYPT_SALT_BYTES = 16
SCRYPT_KEY_LENGTH = 32  # 256-bit derived key for AES-256-GCM
SCRYPT_N = 2**15  # 32768 work factor
SCRYPT_R = 8
SCRYPT_P = 1


def generate_salt() -> bytes:
    """Return a cryptographically random 16-byte salt."""
    return os.urandom(SCRYPT_SALT_BYTES)


def derive_key_scrypt(
    password: str,
    salt: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
    length: int = SCRYPT_KEY_LENGTH,
) -> bytes:
    """Derive a symmetric encryption key from a user password and random salt."""
    if not password:
        raise ValueError("Password must not be empty")
    if len(salt) != SCRYPT_SALT_BYTES:
        raise ValueError(f"Salt must be {SCRYPT_SALT_BYTES} bytes")
    kdf = Scrypt(salt=salt, length=length, n=n, r=r, p=p)
    return kdf.derive(password.encode("utf-8"))
