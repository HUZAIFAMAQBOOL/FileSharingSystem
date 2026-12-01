"""Pydantic schemas for encrypted file metadata and sharing operations."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class FileMetadataResponse(BaseModel):
    id: str
    owner_id: int
    owner_username: str
    original_filename: str
    content_type: str
    size_bytes: int
    plaintext_sha256: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SharedFileResponse(FileMetadataResponse):
    shared_at: datetime
    shared_by_username: str | None = None


class ShareFileRequest(BaseModel):
    recipient_username: str = Field(..., min_length=1, max_length=255)

    @field_validator("recipient_username")
    @classmethod
    def strip_recipient(cls, value: str) -> str:
        return value.strip()


class ShareRecipientResponse(BaseModel):
    user_id: int
    username: str
    email: str
    role: str
    shared_at: datetime


class ShareableUserResponse(BaseModel):
    id: int
    username: str
    role: str
