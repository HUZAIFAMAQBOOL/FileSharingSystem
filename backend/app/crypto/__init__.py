"""Public cryptographic API for the Secure File Sharing System."""

from app.crypto.asymmetric import (
    RSA_KEY_SIZE,
    decrypt_private_key,
    encrypt_private_key,
    generate_rsa_keypair,
    load_public_key,
    serialize_public_key,
    sign_hash_pss,
    unwrap_aes_key,
    verify_hash_pss,
    wrap_aes_key,
)
from app.crypto.audit import GENESIS_HASH, compute_audit_entry_hash, verify_audit_chain
from app.crypto.kdf import SCRYPT_SALT_BYTES, derive_key_scrypt, generate_salt
from app.crypto.symmetric import (
    AES_KEY_BYTES,
    AES_NONCE_BYTES,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_aes_key,
    generate_nonce,
    sha256_bytes,
    sha256_hex,
    verify_sha256,
)

__all__ = [
    "AES_KEY_BYTES",
    "AES_NONCE_BYTES",
    "GENESIS_HASH",
    "RSA_KEY_SIZE",
    "SCRYPT_SALT_BYTES",
    "compute_audit_entry_hash",
    "decrypt_aes_gcm",
    "decrypt_private_key",
    "derive_key_scrypt",
    "encrypt_aes_gcm",
    "encrypt_private_key",
    "generate_aes_key",
    "generate_nonce",
    "generate_rsa_keypair",
    "generate_salt",
    "load_public_key",
    "serialize_public_key",
    "sha256_bytes",
    "sha256_hex",
    "sign_hash_pss",
    "unwrap_aes_key",
    "verify_audit_chain",
    "verify_hash_pss",
    "verify_sha256",
    "wrap_aes_key",
]
