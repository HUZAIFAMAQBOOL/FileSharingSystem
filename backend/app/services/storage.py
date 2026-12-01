"""Encrypted local blob storage helpers (plaintext is never written to disk)."""

from __future__ import annotations

import re
import uuid
from pathlib import Path

from fastapi import HTTPException, UploadFile, status

from app.config import settings

_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


def sanitize_filename(raw_name: str | None) -> str:
    """Strip path traversal components and unsafe header characters from a filename."""
    if not raw_name:
        return "unnamed_file"
    # Extract basename safely across both POSIX and Windows separators
    base = raw_name.replace("\\", "/").split("/")[-1].strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip(". ")
    if not cleaned:
        return "unnamed_file"
    return cleaned[:200]


async def read_upload_with_limit(upload: UploadFile, max_bytes: int | None = None) -> bytes:
    """Stream an UploadFile into memory while strictly enforcing the max upload size."""
    limit = max_bytes if max_bytes is not None else settings.max_upload_mb * 1024 * 1024
    chunks: list[bytes] = []
    total = 0

    while True:
        chunk = await upload.read(_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {settings.max_upload_mb} MB",
            )
        chunks.append(chunk)

    return b"".join(chunks)


def new_blob_filename() -> str:
    """Return a random UUID blob filename so original names are never exposed on disk."""
    return f"{uuid.uuid4()}.enc"


def resolve_blob_path(storage_filename: str) -> Path:
    """Resolve a blob path strictly inside settings.storage_dir."""
    base_dir = settings.storage_dir.resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    candidate = (base_dir / storage_filename).resolve()
    if not candidate.is_relative_to(base_dir):
        raise ValueError("Invalid storage filename path")
    return candidate


def write_encrypted_blob(storage_filename: str, ciphertext: bytes) -> Path:
    """Write encrypted ciphertext bytes to local storage."""
    path = resolve_blob_path(storage_filename)
    path.write_bytes(ciphertext)
    return path


def read_encrypted_blob(storage_filename: str) -> bytes:
    """Read encrypted ciphertext bytes from local storage."""
    path = resolve_blob_path(storage_filename)
    if not path.is_file():
        raise FileNotFoundError(f"Encrypted blob missing: {storage_filename}")
    return path.read_bytes()


def delete_encrypted_blob(storage_filename: str) -> None:
    """Delete an encrypted blob from local storage if it exists."""
    path = resolve_blob_path(storage_filename)
    if path.is_file():
        path.unlink()
