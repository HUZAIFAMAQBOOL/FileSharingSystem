"""Symmetric encryption (AES-256-GCM) and SHA-256 integrity helpers."""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_BYTES = 32  # 256-bit AES key
AES_NONCE_BYTES = 12  # 96-bit recommended GCM nonce


def generate_aes_key() -> bytes:
    """Return a cryptographically random 256-bit AES key."""
    return os.urandom(AES_KEY_BYTES)


def generate_nonce() -> bytes:
    """Return a cryptographically random 96-bit AES-GCM nonce."""
    return os.urandom(AES_NONCE_BYTES)


def encrypt_aes_gcm(
    plaintext: bytes,
    key: bytes,
    aad: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt bytes using AES-256-GCM. Returns (nonce, ciphertext_with_tag)."""
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES-256 key must be {AES_KEY_BYTES} bytes")
    nonce = generate_nonce()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_aes_gcm(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    aad: bytes | None = None,
) -> bytes:
    """Decrypt AES-256-GCM ciphertext. Raises InvalidTag if tampered or wrong key."""
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES-256 key must be {AES_KEY_BYTES} bytes")
    if len(nonce) != AES_NONCE_BYTES:
        raise ValueError(f"AES-GCM nonce must be {AES_NONCE_BYTES} bytes")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def sha256_bytes(data: bytes) -> bytes:
    """Compute raw 32-byte SHA-256 digest."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Compute 64-character lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def verify_sha256(data: bytes, expected_hex: str) -> bool:
    """Verify SHA-256 digest in constant time."""
    actual = sha256_hex(data)
    return hmac.compare_digest(actual, expected_hex.lower())
