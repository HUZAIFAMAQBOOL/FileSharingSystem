"""SQLAlchemy ORM model relationship, constraint, and audit hash-chain tests."""

from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.crypto import (
    GENESIS_HASH,
    compute_audit_entry_hash,
    encrypt_aes_gcm,
    encrypt_private_key,
    generate_aes_key,
    generate_rsa_keypair,
    serialize_public_key,
    sha256_hex,
    sign_hash_pss,
    verify_audit_chain,
    wrap_aes_key,
)
from app.database import build_engine, init_db
from app.models import AuditLog, File, FileKey, User, UserRole


@pytest.fixture
def db_session() -> Session:
    engine = build_engine("sqlite:///:memory:")
    init_db(engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _create_user(db: Session, username: str, email: str, role: UserRole = UserRole.USER) -> tuple[User, object]:
    priv, pub = generate_rsa_keypair()
    enc_priv, salt, nonce = encrypt_private_key(priv, f"{username}-secret")
    user = User(
        username=username,
        email=email,
        password_hash="argon2-placeholder-hash",
        role=role.value,
        public_key_pem=serialize_public_key(pub),
        encrypted_private_key=enc_priv,
        private_key_salt=salt,
        private_key_nonce=nonce,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, priv


def test_user_file_filekey_relationships_and_cascade(db_session: Session):
    owner, owner_priv = _create_user(db_session, "alice", "alice@example.com", UserRole.USER)
    viewer, _ = _create_user(db_session, "bob", "bob@example.com", UserRole.VIEWER)

    aes_key = generate_aes_key()
    plaintext = b"encrypted document"
    digest = sha256_hex(plaintext)
    nonce, _ciphertext = encrypt_aes_gcm(plaintext, aes_key)
    sig = sign_hash_pss(digest, owner_priv)

    file_row = File(
        owner_id=owner.id,
        original_filename="notes.txt",
        content_type="text/plain",
        size_bytes=len(plaintext),
        storage_filename="blob-uuid-1.enc",
        aes_nonce=nonce,
        plaintext_sha256=digest,
        signature=sig,
    )
    db_session.add(file_row)
    db_session.commit()

    owner_key = FileKey(
        file_id=file_row.id,
        user_id=owner.id,
        wrapped_aes_key=wrap_aes_key(aes_key, owner_priv.public_key()),
        granted_by_id=owner.id,
    )
    viewer_key = FileKey(
        file_id=file_row.id,
        user_id=viewer.id,
        wrapped_aes_key=b"wrapped-key-placeholder",
        granted_by_id=owner.id,
    )
    db_session.add_all([owner_key, viewer_key])
    db_session.commit()

    db_session.refresh(file_row)
    assert len(file_row.file_keys) == 2

    # Duplicate (file_id, user_id) must violate UniqueConstraint
    dup_key = FileKey(
        file_id=file_row.id,
        user_id=viewer.id,
        wrapped_aes_key=b"duplicate",
        granted_by_id=owner.id,
    )
    db_session.add(dup_key)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Deleting the file cascades and removes all associated FileKey rows
    db_session.delete(file_row)
    db_session.commit()
    assert db_session.query(FileKey).count() == 0


def test_audit_log_hash_chain_verification_and_tamper_detection(db_session: Session):
    user, _ = _create_user(db_session, "admin", "admin@example.com", UserRole.ADMIN)

    prev = GENESIS_HASH
    events = [
        ("register", "user", str(user.id), "127.0.0.1", "initial account"),
        ("login", "user", str(user.id), "10.0.0.5", "session started"),
        ("upload", "file", "file-123", "10.0.0.5", "notes.txt"),
    ]

    for event_type, target_type, target_id, ip_addr, details in events:
        ts = datetime.now(timezone.utc)
        entry_hash = compute_audit_entry_hash(
            timestamp=ts,
            actor_id=user.id,
            actor_username=user.username,
            event_type=event_type,
            target_type=target_type,
            target_id=target_id,
            ip_address=ip_addr,
            details=details,
            prev_hash=prev,
        )
        log = AuditLog(
            timestamp=ts,
            actor_id=user.id,
            actor_username=user.username,
            event_type=event_type,
            target_type=target_type,
            target_id=target_id,
            ip_address=ip_addr,
            details=details,
            prev_hash=prev,
            entry_hash=entry_hash,
        )
        db_session.add(log)
        db_session.commit()
        prev = entry_hash

    rows = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert len(rows) == 3
    assert verify_audit_chain(rows) == (True, None)

    # Tamper with middle log entry's details directly in DB
    rows[1].details = "tampered details"
    db_session.commit()

    tampered_rows = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert verify_audit_chain(tampered_rows) == (False, 1)
