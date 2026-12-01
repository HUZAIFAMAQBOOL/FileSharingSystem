"""Round-trip and tamper-detection tests for the crypto module."""

import os

import pytest
from cryptography.exceptions import InvalidTag

from app.crypto import (
    AES_KEY_BYTES,
    AES_NONCE_BYTES,
    GENESIS_HASH,
    SCRYPT_SALT_BYTES,
    compute_audit_entry_hash,
    decrypt_aes_gcm,
    decrypt_private_key,
    derive_key_scrypt,
    encrypt_aes_gcm,
    encrypt_private_key,
    generate_aes_key,
    generate_rsa_keypair,
    generate_salt,
    load_public_key,
    serialize_public_key,
    sha256_hex,
    sign_hash_pss,
    unwrap_aes_key,
    verify_hash_pss,
    verify_sha256,
    wrap_aes_key,
)


def test_aes_gcm_round_trip_various_payloads():
    key = generate_aes_key()
    assert len(key) == AES_KEY_BYTES

    for payload in [b"", b"hello infosec", os.urandom(1024 * 1024)]:
        nonce, ciphertext = encrypt_aes_gcm(payload, key, aad=b"file-meta")
        assert len(nonce) == AES_NONCE_BYTES
        assert ciphertext != payload or payload == b""
        recovered = decrypt_aes_gcm(ciphertext, key, nonce, aad=b"file-meta")
        assert recovered == payload


def test_aes_gcm_detects_tampering_and_wrong_key_or_aad():
    key = generate_aes_key()
    wrong_key = generate_aes_key()
    nonce, ciphertext = encrypt_aes_gcm(b"top secret file", key, aad=b"v1")

    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(ciphertext, wrong_key, nonce, aad=b"v1")

    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(ciphertext, key, nonce, aad=b"wrong-aad")

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(bytes(tampered), key, nonce, aad=b"v1")


def test_sha256_verify():
    data = b"integrity check payload"
    digest = sha256_hex(data)
    assert len(digest) == 64
    assert verify_sha256(data, digest)
    assert not verify_sha256(b"integrity check payloaD", digest)


def test_scrypt_kdf_determinism_and_salt_isolation():
    salt1 = generate_salt()
    salt2 = generate_salt()
    assert len(salt1) == SCRYPT_SALT_BYTES

    k1 = derive_key_scrypt("StrongPass!123", salt1)
    k1_repeat = derive_key_scrypt("StrongPass!123", salt1)
    k_diff_salt = derive_key_scrypt("StrongPass!123", salt2)
    k_diff_pass = derive_key_scrypt("OtherPass!123", salt1)

    assert len(k1) == 32
    assert k1 == k1_repeat
    assert k1 != k_diff_salt
    assert k1 != k_diff_pass


def test_rsa_private_key_password_protection():
    priv, pub = generate_rsa_keypair()
    pub_pem = serialize_public_key(pub)
    loaded_pub = load_public_key(pub_pem)
    assert serialize_public_key(loaded_pub) == pub_pem

    enc_priv, salt, nonce = encrypt_private_key(priv, "MyVaultPassword!99")
    assert b"BEGIN PRIVATE KEY" not in enc_priv

    unlocked = decrypt_private_key(enc_priv, "MyVaultPassword!99", salt, nonce)
    assert serialize_public_key(unlocked.public_key()) == pub_pem

    with pytest.raises(InvalidTag):
        decrypt_private_key(enc_priv, "WrongPassword!99", salt, nonce)


def test_rsa_oaep_wrap_unwrap_and_rewrap():
    owner_priv, owner_pub = generate_rsa_keypair()
    recipient_priv, recipient_pub = generate_rsa_keypair()
    outsider_priv, _ = generate_rsa_keypair()

    aes_key = generate_aes_key()
    owner_wrapped = wrap_aes_key(aes_key, owner_pub)
    assert owner_wrapped != aes_key

    unwrapped_by_owner = unwrap_aes_key(owner_wrapped, owner_priv)
    assert unwrapped_by_owner == aes_key

    # Share flow: re-wrap for recipient
    recipient_wrapped = wrap_aes_key(unwrapped_by_owner, recipient_pub)
    assert unwrap_aes_key(recipient_wrapped, recipient_priv) == aes_key

    # Outsider cannot unwrap
    with pytest.raises(ValueError):
        unwrap_aes_key(recipient_wrapped, outsider_priv)


def test_rsa_pss_sign_and_verify():
    signer_priv, signer_pub = generate_rsa_keypair()
    _, other_pub = generate_rsa_keypair()

    digest = sha256_hex(b"signed file content")
    sig = sign_hash_pss(digest, signer_priv)

    assert verify_hash_pss(digest, sig, signer_pub)
    assert not verify_hash_pss(sha256_hex(b"tampered file content"), sig, signer_pub)
    assert not verify_hash_pss(digest, sig, other_pub)

    tampered_sig = bytearray(sig)
    tampered_sig[-1] ^= 0x01
    assert not verify_hash_pss(digest, bytes(tampered_sig), signer_pub)


def test_end_to_end_upload_share_download_crypto_flow():
    # Register owner & recipient
    owner_priv, owner_pub = generate_rsa_keypair()
    owner_enc_priv, owner_salt, owner_nonce = encrypt_private_key(owner_priv, "owner-pass")

    recip_priv, recip_pub = generate_rsa_keypair()
    recip_enc_priv, recip_salt, recip_nonce = encrypt_private_key(recip_priv, "recip-pass")

    # Owner logs in & uploads a file
    owner_session_key = decrypt_private_key(owner_enc_priv, "owner-pass", owner_salt, owner_nonce)
    plaintext = b"Confidential semester project report PDF bytes"
    file_hash = sha256_hex(plaintext)
    file_sig = sign_hash_pss(file_hash, owner_session_key)
    aes_key = generate_aes_key()
    file_nonce, encrypted_blob = encrypt_aes_gcm(plaintext, aes_key)
    owner_wrapped_key = wrap_aes_key(aes_key, owner_pub)

    # Owner shares file with recipient
    unwrapped = unwrap_aes_key(owner_wrapped_key, owner_session_key)
    recip_wrapped_key = wrap_aes_key(unwrapped, recip_pub)

    # Recipient logs in & downloads file
    recip_session_key = decrypt_private_key(recip_enc_priv, "recip-pass", recip_salt, recip_nonce)
    recip_aes_key = unwrap_aes_key(recip_wrapped_key, recip_session_key)
    decrypted = decrypt_aes_gcm(encrypted_blob, recip_aes_key, file_nonce)

    assert decrypted == plaintext
    assert verify_sha256(decrypted, file_hash)
    assert verify_hash_pss(file_hash, file_sig, owner_pub)
