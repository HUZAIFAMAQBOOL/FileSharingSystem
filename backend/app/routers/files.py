"""Encrypted file upload, listing, verified download, and owner deletion router."""

from __future__ import annotations

import uuid

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Depends, File as FastAPIFile, HTTPException, Request, Response, UploadFile, status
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
from app.models import File, FileKey
from app.schemas.auth import MessageResponse
from app.schemas.files import FileMetadataResponse
from app.services.audit_service import get_client_ip, record_audit_event
from app.services.auth_deps import AuthContext, require_csrf
from app.services.rbac import (
    require_file_deleter,
    require_file_downloader,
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
