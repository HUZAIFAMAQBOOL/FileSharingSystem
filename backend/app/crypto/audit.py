"""Canonical SHA-256 hash-chaining helpers for tamper-evident audit logs."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Protocol

GENESIS_HASH = "0" * 64


class AuditEntryLike(Protocol):
    timestamp: datetime
    actor_id: int | None
    actor_username: str | None
    event_type: str
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: str | None
    prev_hash: str
    entry_hash: str


def _normalize_timestamp(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)
    return ts.isoformat(timespec="microseconds")


def compute_audit_entry_hash(
    *,
    timestamp: datetime,
    actor_id: int | None,
    actor_username: str | None,
    event_type: str,
    target_type: str | None,
    target_id: str | None,
    ip_address: str | None,
    details: str | None,
    prev_hash: str,
) -> str:
    """Compute a deterministic SHA-256 hash over an audit entry and prev_hash."""
    payload = {
        "timestamp": _normalize_timestamp(timestamp),
        "actor_id": actor_id,
        "actor_username": actor_username,
        "event_type": event_type,
        "target_type": target_type,
        "target_id": target_id,
        "ip_address": ip_address,
        "details": details,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_audit_chain(entries: Sequence[AuditEntryLike]) -> tuple[bool, int | None]:
    """Verify hash-chain integrity across an ordered sequence of audit entries.

    Returns (True, None) if valid, or (False, broken_index) for the first invalid entry.
    """
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        if not hmac.compare_digest(entry.prev_hash, expected_prev):
            return False, idx
        recomputed = compute_audit_entry_hash(
            timestamp=entry.timestamp,
            actor_id=entry.actor_id,
            actor_username=entry.actor_username,
            event_type=entry.event_type,
            target_type=entry.target_type,
            target_id=entry.target_id,
            ip_address=entry.ip_address,
            details=entry.details,
            prev_hash=entry.prev_hash,
        )
        if not hmac.compare_digest(entry.entry_hash, recomputed):
            return False, idx
        expected_prev = entry.entry_hash
    return True, None
