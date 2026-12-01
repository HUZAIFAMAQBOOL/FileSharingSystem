"""Admin router: user management, audit log viewer, and hash-chain verification."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.crypto import verify_audit_chain
from app.database import get_db
from app.models import AuditLog, User
from app.schemas.admin import (
    AdminUserResponse,
    AuditChainVerifyResponse,
    AuditLogEntryResponse,
    UpdateRoleRequest,
    UpdateStatusRequest,
)
from app.services.audit_service import get_client_ip, record_audit_event
from app.services.auth_deps import AuthContext, require_csrf
from app.services.rbac import Permission, require_admin, require_permission
from app.services.session_store import session_key_store

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/users", response_model=list[AdminUserResponse])
def list_users(
    _auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[User]:
    return db.query(User).order_by(User.id.asc()).all()


@router.patch("/users/{user_id}/role", response_model=AdminUserResponse)
def update_user_role(
    user_id: int,
    payload: UpdateRoleRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Admins cannot change their own role",
        )

    old_role = target.role
    new_role = payload.role.value
    if old_role != new_role:
        target.role = new_role
        db.commit()
        db.refresh(target)

        record_audit_event(
            db,
            event_type="admin_action",
            actor_id=auth.user.id,
            actor_username=auth.user.username,
            target_type="user",
            target_id=str(target.id),
            ip_address=get_client_ip(request),
            details=f"Changed role of '{target.username}' from '{old_role}' to '{new_role}'",
        )
    return target


@router.patch("/users/{user_id}/status", response_model=AdminUserResponse)
def update_user_status(
    user_id: int,
    payload: UpdateStatusRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Admins cannot disable their own account",
        )

    target.is_active = payload.is_active
    db.commit()
    db.refresh(target)

    if not target.is_active:
        session_key_store.delete_for_user(target.id)

    action_label = "Enabled" if target.is_active else "Disabled"
    record_audit_event(
        db,
        event_type="admin_action",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="user",
        target_id=str(target.id),
        ip_address=get_client_ip(request),
        details=f"{action_label} user account '{target.username}'",
    )
    return target


@router.post("/users/{user_id}/unlock", response_model=AdminUserResponse)
def unlock_user_account(
    user_id: int,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    target.failed_login_attempts = 0
    target.locked_until = None
    db.commit()
    db.refresh(target)

    record_audit_event(
        db,
        event_type="admin_action",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="user",
        target_id=str(target.id),
        ip_address=get_client_ip(request),
        details=f"Unlocked account '{target.username}'",
    )
    return target


@router.get("/audit-logs", response_model=list[AuditLogEntryResponse])
def list_audit_logs(
    event_type: str | None = Query(default=None),
    actor_username: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(require_permission(Permission.VIEW_AUDIT_LOGS)),
    db: Session = Depends(get_db),
) -> list[AuditLog]:
    query = db.query(AuditLog)
    if event_type:
        query = query.filter(AuditLog.event_type == event_type.strip())
    if actor_username:
        query = query.filter(func.lower(AuditLog.actor_username) == actor_username.strip().lower())
    return query.order_by(AuditLog.id.desc()).offset(offset).limit(limit).all()


@router.get("/audit-logs/verify", response_model=AuditChainVerifyResponse)
def verify_audit_logs(
    _auth: AuthContext = Depends(require_permission(Permission.VIEW_AUDIT_LOGS)),
    db: Session = Depends(get_db),
) -> AuditChainVerifyResponse:
    entries = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    valid, broken_idx = verify_audit_chain(entries)
    if valid:
        return AuditChainVerifyResponse(
            valid=True,
            total_entries=len(entries),
            broken_at_index=None,
            broken_entry_id=None,
            message="Audit log hash chain verified intact",
        )

    broken_id = entries[broken_idx].id if broken_idx is not None else None
    return AuditChainVerifyResponse(
        valid=False,
        total_entries=len(entries),
        broken_at_index=broken_idx,
        broken_entry_id=broken_id,
        message=f"Audit log tampering detected at entry id={broken_id} (index {broken_idx})",
    )
