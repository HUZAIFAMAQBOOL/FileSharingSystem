"""Asymmetric RSA-2048 helpers: key generation, password protection, OAEP wrap, PSS sign."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from app.crypto.kdf import derive_key_scrypt, generate_salt
from app.crypto.symmetric import AES_KEY_BYTES, decrypt_aes_gcm, encrypt_aes_gcm

RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537
PRIVATE_KEY_AAD = b"rsa-private-key-v1"


def generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate a new RSA-2048 private/public key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )
    return private_key, private_key.public_key()


def serialize_public_key(public_key: rsa.RSAPublicKey) -> str:
    """Serialize an RSA public key to a UTF-8 PEM string."""
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem_bytes.decode("utf-8")


def load_public_key(public_key_pem: str) -> rsa.RSAPublicKey:
    """Deserialize an RSA public key from a PEM string."""
    key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Loaded key is not an RSA public key")
    return key


def encrypt_private_key(
    private_key: rsa.RSAPrivateKey,
    password: str,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt an RSA private key with a scrypt-derived AES-256-GCM key.

    Returns (encrypted_private_key_bytes, salt, nonce).
    """
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    salt = generate_salt()
    derived_key = derive_key_scrypt(password, salt)
    nonce, ciphertext = encrypt_aes_gcm(private_pem, derived_key, aad=PRIVATE_KEY_AAD)
    return ciphertext, salt, nonce


def decrypt_private_key(
    encrypted_private_key: bytes,
    password: str,
    salt: bytes,
    nonce: bytes,
) -> rsa.RSAPrivateKey:
    """Decrypt a password-protected RSA private key into memory.

    Raises cryptography.exceptions.InvalidTag on wrong password or tampering.
    """
    derived_key = derive_key_scrypt(password, salt)
    private_pem = decrypt_aes_gcm(
        encrypted_private_key,
        derived_key,
        nonce,
        aad=PRIVATE_KEY_AAD,
    )
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Decrypted key is not an RSA private key")
    return key


def wrap_aes_key(aes_key: bytes, recipient_public_key: rsa.RSAPublicKey) -> bytes:
    """Wrap a 256-bit AES key using RSA-2048 OAEP (SHA-256)."""
    if len(aes_key) != AES_KEY_BYTES:
        raise ValueError(f"AES key must be {AES_KEY_BYTES} bytes")
    return recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def unwrap_aes_key(wrapped_key: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Unwrap an RSA-OAEP encrypted AES key using the user's RSA private key."""
    aes_key = private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    if len(aes_key) != AES_KEY_BYTES:
        raise ValueError("Unwrapped key has unexpected length")
    return aes_key


def _parse_sha256_hex(digest_hex: str) -> bytes:
    digest = bytes.fromhex(digest_hex)
    if len(digest) != 32:
        raise ValueError("Expected a 32-byte (64-hex-char) SHA-256 digest")
    return digest


def sign_hash_pss(digest_hex: str, private_key: rsa.RSAPrivateKey) -> bytes:
    """Sign a precomputed SHA-256 hex digest using RSA-PSS (SHA-256)."""
    digest = _parse_sha256_hex(digest_hex)
    return private_key.sign(
        digest,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        utils.Prehashed(hashes.SHA256()),
    )


def verify_hash_pss(
    digest_hex: str,
    signature: bytes,
    public_key: rsa.RSAPublicKey,
) -> bool:
    """Verify an RSA-PSS signature over a precomputed SHA-256 hex digest."""
    try:
        digest = _parse_sha256_hex(digest_hex)
        public_key.verify(
            signature,
            digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            utils.Prehashed(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError):
        return False
