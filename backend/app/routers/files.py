"""Encrypted file upload, listing, sharing, verified download, and deletion router."""

from __future__ import annotations

import uuid

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Depends, File as FastAPIFile, HTTPException, Request, Response, UploadFile, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.crypto import (
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_aes_key,
    load_public_key,
    sha256_hex,
    sign_hash_pss,
    unwrap_aes_key,
    verify_hash_pss,
    verify_sha256,
    wrap_aes_key,
)
from app.database import get_db
from app.models import File, FileKey, User, UserRole
from app.schemas.auth import MessageResponse
from app.schemas.files import (
    FileMetadataResponse,
    ShareableUserResponse,
    SharedFileResponse,
    ShareFileRequest,
    ShareRecipientResponse,
)
from app.services.audit_service import get_client_ip, record_audit_event
from app.services.auth_deps import AuthContext, require_csrf
from app.services.rbac import (
    require_file_deleter,
    require_file_downloader,
    require_file_sharer,
    require_uploader,
)
from app.services.storage import (
    delete_encrypted_blob,
    new_blob_filename,
    read_encrypted_blob,
    read_upload_with_limit,
    sanitize_filename,
    write_encrypted_blob,
)

router = APIRouter(prefix="/files", tags=["files"])


def _to_metadata(file_row: File) -> FileMetadataResponse:
    return FileMetadataResponse(
        id=file_row.id,
        owner_id=file_row.owner_id,
        owner_username=file_row.owner.username,
        original_filename=file_row.original_filename,
        content_type=file_row.content_type,
        size_bytes=file_row.size_bytes,
        plaintext_sha256=file_row.plaintext_sha256,
        created_at=file_row.created_at,
    )


@router.post("/upload", response_model=FileMetadataResponse, status_code=status.HTTP_201_CREATED)
async def upload_file(
    request: Request,
    uploaded_file: UploadFile = FastAPIFile(..., alias="file"),
    auth: AuthContext = Depends(require_uploader),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> FileMetadataResponse:
    plaintext = await read_upload_with_limit(uploaded_file)
    safe_name = sanitize_filename(uploaded_file.filename)
    content_type = (uploaded_file.content_type or "application/octet-stream")[:128]

    file_id = str(uuid.uuid4())
    storage_filename = new_blob_filename()

    plaintext_hash = sha256_hex(plaintext)
    signature = sign_hash_pss(plaintext_hash, auth.private_key)
    aes_key = generate_aes_key()
    nonce, ciphertext = encrypt_aes_gcm(plaintext, aes_key, aad=file_id.encode("utf-8"))

    owner_pub = load_public_key(auth.user.public_key_pem)
    wrapped_key = wrap_aes_key(aes_key, owner_pub)

    # Write ONLY encrypted bytes to local storage; never plaintext
    write_encrypted_blob(storage_filename, ciphertext)

    try:
        file_row = File(
            id=file_id,
            owner_id=auth.user.id,
            original_filename=safe_name,
            content_type=content_type,
            size_bytes=len(plaintext),
            storage_filename=storage_filename,
            aes_nonce=nonce,
            plaintext_sha256=plaintext_hash,
            signature=signature,
        )
        owner_file_key = FileKey(
            file_id=file_id,
            user_id=auth.user.id,
            wrapped_aes_key=wrapped_key,
            granted_by_id=auth.user.id,
        )
        db.add(file_row)
        db.add(owner_file_key)
        db.commit()
        db.refresh(file_row)
    except Exception:
        db.rollback()
        delete_encrypted_blob(storage_filename)
        raise

    record_audit_event(
        db,
        event_type="upload",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="file",
        target_id=file_row.id,
        ip_address=get_client_ip(request),
        details=f"Uploaded '{safe_name}' ({len(plaintext)} bytes)",
    )
    return _to_metadata(file_row)


@router.get("", response_model=list[FileMetadataResponse])
def list_owned_files(
    auth: AuthContext = Depends(require_file_downloader),
    db: Session = Depends(get_db),
) -> list[FileMetadataResponse]:
    files = (
        db.query(File)
        .filter(File.owner_id == auth.user.id)
        .order_by(File.created_at.desc())
        .all()
    )
    return [_to_metadata(f) for f in files]


@router.get("/shared-with-me", response_model=list[SharedFileResponse])
def list_shared_with_me(
    auth: AuthContext = Depends(require_file_downloader),
    db: Session = Depends(get_db),
) -> list[SharedFileResponse]:
    rows = (
        db.query(FileKey, File)
        .join(File, FileKey.file_id == File.id)
        .filter(FileKey.user_id == auth.user.id, File.owner_id != auth.user.id)
        .order_by(FileKey.created_at.desc())
        .all()
    )
    return [
        SharedFileResponse(
            id=file_row.id,
            owner_id=file_row.owner_id,
            owner_username=file_row.owner.username,
            original_filename=file_row.original_filename,
            content_type=file_row.content_type,
            size_bytes=file_row.size_bytes,
            plaintext_sha256=file_row.plaintext_sha256,
            created_at=file_row.created_at,
            shared_at=file_key.created_at,
            shared_by_username=file_key.granted_by.username if file_key.granted_by else file_row.owner.username,
        )
        for file_key, file_row in rows
    ]


@router.get("/shareable-users", response_model=list[ShareableUserResponse])
def list_shareable_users(
    auth: AuthContext = Depends(require_file_sharer),
    db: Session = Depends(get_db),
) -> list[ShareableUserResponse]:
    users = (
        db.query(User)
        .filter(
            User.is_active.is_(True),
            User.id != auth.user.id,
            User.role.in_([UserRole.USER.value, UserRole.VIEWER.value]),
        )
        .order_by(User.username.asc())
        .all()
    )
    return [ShareableUserResponse(id=u.id, username=u.username, role=u.role) for u in users]


@router.get("/{file_id}", response_model=FileMetadataResponse)
def get_file_metadata(
    file_id: str,
    auth: AuthContext = Depends(require_file_downloader),
    db: Session = Depends(get_db),
) -> FileMetadataResponse:
    file_row = db.get(File, file_id)
    if file_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    file_key = (
        db.query(FileKey)
        .filter(FileKey.file_id == file_id, FileKey.user_id == auth.user.id)
        .first()
    )
    if file_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this file",
        )
    return _to_metadata(file_row)


@router.get("/{file_id}/shares", response_model=list[ShareRecipientResponse])
def list_file_shares(
    file_id: str,
    auth: AuthContext = Depends(require_file_sharer),
    db: Session = Depends(get_db),
) -> list[ShareRecipientResponse]:
    file_row = db.get(File, file_id)
    if file_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    if file_row.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the file owner can view share recipients",
        )

    rows = (
        db.query(FileKey, User)
        .join(User, FileKey.user_id == User.id)
        .filter(FileKey.file_id == file_id, FileKey.user_id != auth.user.id)
        .order_by(FileKey.created_at.desc())
        .all()
    )
    return [
        ShareRecipientResponse(
            user_id=user.id,
            username=user.username,
            email=user.email,
            role=user.role,
            shared_at=fk.created_at,
        )
        for fk, user in rows
    ]


@router.post("/{file_id}/share", response_model=ShareRecipientResponse, status_code=status.HTTP_201_CREATED)
def share_file(
    file_id: str,
    payload: ShareFileRequest,
    request: Request,
    auth: AuthContext = Depends(require_file_sharer),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> ShareRecipientResponse:
    file_row = db.get(File, file_id)
    if file_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    if file_row.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the file owner can share this file",
        )

    identifier = payload.recipient_username.lower()
    recipient = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.username) == identifier,
                func.lower(User.email) == identifier,
            )
        )
        .first()
    )
    if recipient is None or not recipient.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient user not found",
        )

    if recipient.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share a file with yourself",
        )

    if recipient.role == UserRole.ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share files with Admin accounts",
        )

    existing_share = (
        db.query(FileKey)
        .filter(FileKey.file_id == file_id, FileKey.user_id == recipient.id)
        .first()
    )
    if existing_share is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="File is already shared with this user",
        )

    owner_key_row = (
        db.query(FileKey)
        .filter(FileKey.file_id == file_id, FileKey.user_id == auth.user.id)
        .first()
    )
    if owner_key_row is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Owner file key missing",
        )

    # Unwrap AES key with owner's session private key and re-wrap with recipient's RSA public key
    aes_key = unwrap_aes_key(owner_key_row.wrapped_aes_key, auth.private_key)
    recipient_pub = load_public_key(recipient.public_key_pem)
    recipient_wrapped_key = wrap_aes_key(aes_key, recipient_pub)

    share_key = FileKey(
        file_id=file_id,
        user_id=recipient.id,
        wrapped_aes_key=recipient_wrapped_key,
        granted_by_id=auth.user.id,
    )
    db.add(share_key)
    db.commit()
    db.refresh(share_key)

    record_audit_event(
        db,
        event_type="share",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="file",
        target_id=file_id,
        ip_address=get_client_ip(request),
        details=f"Shared '{file_row.original_filename}' with '{recipient.username}' (id={recipient.id})",
    )

    return ShareRecipientResponse(
        user_id=recipient.id,
        username=recipient.username,
        email=recipient.email,
        role=recipient.role,
        shared_at=share_key.created_at,
    )


@router.delete("/{file_id}/shares/{recipient_user_id}", response_model=MessageResponse)
def revoke_share(
    file_id: str,
    recipient_user_id: int,
    request: Request,
    auth: AuthContext = Depends(require_file_sharer),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> MessageResponse:
    file_row = db.get(File, file_id)
    if file_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    if file_row.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the file owner can revoke shares",
        )

    if recipient_user_id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot revoke owner's own file key; delete the file instead",
        )

    share_key = (
        db.query(FileKey)
        .filter(FileKey.file_id == file_id, FileKey.user_id == recipient_user_id)
        .first()
    )
    if share_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Share not found for this user",
        )

    recipient = db.get(User, recipient_user_id)
    recipient_name = recipient.username if recipient else f"user#{recipient_user_id}"

    db.delete(share_key)
    db.commit()

    record_audit_event(
        db,
        event_type="revoke",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="file",
        target_id=file_id,
        ip_address=get_client_ip(request),
        details=f"Revoked access to '{file_row.original_filename}' from '{recipient_name}' (id={recipient_user_id})",
    )
    return MessageResponse(message="Share revoked successfully")


@router.get("/{file_id}/download")
def download_file(
    file_id: str,
    request: Request,
    auth: AuthContext = Depends(require_file_downloader),
    db: Session = Depends(get_db),
) -> Response:
    client_ip = get_client_ip(request)
    file_row = db.get(File, file_id)
    if file_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    file_key = (
        db.query(FileKey)
        .filter(FileKey.file_id == file_id, FileKey.user_id == auth.user.id)
        .first()
    )
    if file_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this file",
        )

    def _reject_integrity(reason: str) -> None:
        record_audit_event(
            db,
            event_type="integrity_failure",
            actor_id=auth.user.id,
            actor_username=auth.user.username,
            target_type="file",
            target_id=file_row.id,
            ip_address=client_ip,
            details=reason,
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"File integrity verification failed: {reason}",
        )

    try:
        ciphertext = read_encrypted_blob(file_row.storage_filename)
    except FileNotFoundError:
        _reject_integrity("Encrypted blob missing from storage")

    try:
        aes_key = unwrap_aes_key(file_key.wrapped_aes_key, auth.private_key)
    except ValueError:
        _reject_integrity("Failed to unwrap file encryption key")

    try:
        plaintext = decrypt_aes_gcm(
            ciphertext,
            aes_key,
            file_row.aes_nonce,
            aad=file_row.id.encode("utf-8"),
        )
    except InvalidTag:
        _reject_integrity("AES-GCM authentication tag verification failed (tampered blob)")

    if not verify_sha256(plaintext, file_row.plaintext_sha256):
        _reject_integrity("SHA-256 plaintext digest mismatch")

    owner_pub = load_public_key(file_row.owner.public_key_pem)
    if not verify_hash_pss(file_row.plaintext_sha256, file_row.signature, owner_pub):
        _reject_integrity("RSA-PSS uploader signature verification failed")

    record_audit_event(
        db,
        event_type="download",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="file",
        target_id=file_row.id,
        ip_address=client_ip,
        details=f"Downloaded '{file_row.original_filename}' (AES-GCM, SHA-256, RSA-PSS verified)",
    )

    return Response(
        content=plaintext,
        media_type=file_row.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{file_row.original_filename}"',
            "X-File-SHA256": file_row.plaintext_sha256,
            "X-Signature-Verified": "true",
        },
    )


@router.delete("/{file_id}", response_model=MessageResponse)
def delete_file(
    file_id: str,
    request: Request,
    auth: AuthContext = Depends(require_file_deleter),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> MessageResponse:
    file_row = db.get(File, file_id)
    if file_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    if file_row.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the file owner can delete this file",
        )

    filename = file_row.original_filename
    storage_filename = file_row.storage_filename

    db.delete(file_row)
    db.commit()
    delete_encrypted_blob(storage_filename)

    record_audit_event(
        db,
        event_type="delete",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="file",
        target_id=file_id,
        ip_address=get_client_ip(request),
        details=f"Deleted '{filename}' and removed encrypted blob",
    )
    return MessageResponse(message="File deleted successfully")
