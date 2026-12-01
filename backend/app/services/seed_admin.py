"""Idempotent service to seed an initial Admin user."""

from __future__ import annotations

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.crypto import encrypt_private_key, generate_rsa_keypair, serialize_public_key
from app.models import User, UserRole
from app.schemas.auth import RegisterRequest
from app.services.audit_service import record_audit_event
from app.services.passwords import hash_password


def seed_admin_user(
    db: Session,
    *,
    username: str,
    email: str,
    password: str,
) -> tuple[User, bool]:
    """Create an initial Admin user if username/email does not already exist.

    Returns (user, created_flag). Validates inputs using RegisterRequest rules.
    """
    validated = RegisterRequest(username=username, email=email, password=password)

    existing = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.username) == validated.username.lower(),
                func.lower(User.email) == validated.email.lower(),
            )
        )
        .first()
    )
    if existing is not None:
        return existing, False

    private_key, public_key = generate_rsa_keypair()
    enc_private_key, salt, nonce = encrypt_private_key(private_key, validated.password)

    admin = User(
        username=validated.username,
        email=validated.email,
        password_hash=hash_password(validated.password),
        role=UserRole.ADMIN.value,
        public_key_pem=serialize_public_key(public_key),
        encrypted_private_key=enc_private_key,
        private_key_salt=salt,
        private_key_nonce=nonce,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)

    record_audit_event(
        db,
        event_type="admin_seed",
        actor_id=admin.id,
        actor_username=admin.username,
        target_type="user",
        target_id=str(admin.id),
        ip_address="127.0.0.1",
        details="Initial Admin account seeded locally",
    )
    return admin, True
