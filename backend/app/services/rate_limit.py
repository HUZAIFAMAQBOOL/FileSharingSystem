"""Per-IP request rate limiter backed by slowapi."""

from __future__ import annotations

from slowapi import Limiter

from app.config import settings
from app.services.audit_service import get_client_ip

limiter = Limiter(
    key_func=get_client_ip,
    default_limits=[settings.rate_limit_default],
    enabled=settings.rate_limit_enabled,
)
