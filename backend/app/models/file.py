"""File metadata and per-recipient RSA-wrapped AES key ORM models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

if TYPE_CHECKING:
    from app.models.user import User


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_uuid() -> str:
    return str(uuid.uuid4())


class File(Base):
    __tablename__ = "files"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    owner_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream", nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)

    # Random UUID blob name in backend/storage/ (encrypted bytes only)
    storage_filename: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    aes_nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, nullable=False)

    owner: Mapped[User] = relationship("User", back_populates="owned_files")
    file_keys: Mapped[list[FileKey]] = relationship(
        "FileKey",
        back_populates="file",
        cascade="all, delete-orphan",
    )


class FileKey(Base):
    __tablename__ = "file_keys"
    __table_args__ = (UniqueConstraint("file_id", "user_id", name="uq_file_user_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    file_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("files.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    wrapped_aes_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    granted_by_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, nullable=False)

    file: Mapped[File] = relationship("File", back_populates="file_keys")
    user: Mapped[User] = relationship("User", foreign_keys=[user_id], back_populates="file_keys")
    granted_by: Mapped[User | None] = relationship("User", foreign_keys=[granted_by_id])
