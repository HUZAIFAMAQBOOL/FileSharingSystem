"""Append-only hash-chained audit logging service."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import Request
from sqlalchemy.orm import Session

from app.crypto import GENESIS_HASH, compute_audit_entry_hash
from app.models import AuditLog


def get_client_ip(request: Request) -> str:
    """Extract client IP address, respecting X-Forwarded-For from local Vite proxy."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first_ip = forwarded.split(",")[0].strip()
        if first_ip:
            return first_ip
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    actor_id: int | None = None,
    actor_username: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    details: str | None = None,
) -> AuditLog:
    """Append a hash-chained audit log record and commit it."""
    last_entry = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last_entry.entry_hash if last_entry is not None else GENESIS_HASH

    timestamp = datetime.now(timezone.utc)
    entry_hash = compute_audit_entry_hash(
        timestamp=timestamp,
        actor_id=actor_id,
        actor_username=actor_username,
        event_type=event_type,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        details=details,
        prev_hash=prev_hash,
    )

    entry = AuditLog(
        timestamp=timestamp,
        actor_id=actor_id,
        actor_username=actor_username,
        event_type=event_type,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        details=details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
