"""Pydantic schemas for Admin user management and audit log verification."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models import UserRole


class AdminUserResponse(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool
    failed_login_attempts: int
    locked_until: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class UpdateRoleRequest(BaseModel):
    role: UserRole


class UpdateStatusRequest(BaseModel):
    is_active: bool


class AuditLogEntryResponse(BaseModel):
    id: int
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

    model_config = ConfigDict(from_attributes=True)


class AuditChainVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_at_index: int | None = None
    broken_entry_id: int | None = None
    message: str
