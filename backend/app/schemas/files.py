"""Pydantic schemas for encrypted file metadata and operations."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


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
