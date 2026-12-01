"""Thread-safe in-memory session cache for unlocked user RSA private keys.

Private keys exist in plaintext only in server RAM while a session is active,
and are evicted on logout, session expiry, account disable, or server restart.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import rsa


@dataclass(frozen=True)
class SessionKeyEntry:
    user_id: int
    private_key: rsa.RSAPrivateKey
    expires_at: datetime


class SessionKeyStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionKeyEntry] = {}

    def _purge_expired_locked(self, now: datetime) -> None:
        expired = [sid for sid, entry in self._sessions.items() if entry.expires_at <= now]
        for sid in expired:
            del self._sessions[sid]

    def put(
        self,
        session_id: str,
        user_id: int,
        private_key: rsa.RSAPrivateKey,
        expires_at: datetime,
    ) -> None:
        now = datetime.now(timezone.utc)
        with self._lock:
            self._purge_expired_locked(now)
            self._sessions[session_id] = SessionKeyEntry(
                user_id=user_id,
                private_key=private_key,
                expires_at=expires_at,
            )

    def get(self, session_id: str, expected_user_id: int) -> rsa.RSAPrivateKey | None:
        now = datetime.now(timezone.utc)
        with self._lock:
            self._purge_expired_locked(now)
            entry = self._sessions.get(session_id)
            if entry is None or entry.user_id != expected_user_id:
                return None
            return entry.private_key

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def delete_for_user(self, user_id: int) -> None:
        with self._lock:
            to_remove = [sid for sid, entry in self._sessions.items() if entry.user_id == user_id]
            for sid in to_remove:
                del self._sessions[sid]

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()


session_key_store = SessionKeyStore()
