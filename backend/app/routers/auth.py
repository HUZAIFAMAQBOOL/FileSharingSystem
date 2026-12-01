"""Authentication router: register, login, logout, and current session profile."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import (
    decrypt_private_key,
    encrypt_private_key,
    generate_rsa_keypair,
    serialize_public_key,
)
from app.database import get_db
from app.models import User, UserRole
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    MessageResponse,
    PermissionsResponse,
    RegisterRequest,
    UserPublic,
)
from app.services.audit_service import get_client_ip, record_audit_event
from app.services.auth_deps import AuthContext, get_current_auth, require_csrf
from app.services.passwords import hash_password, verify_password
from app.services.rate_limit import limiter
from app.services.rbac import get_role_permissions
from app.services.security import (
    clear_auth_cookies,
    create_access_token,
    generate_csrf_token,
    generate_session_id,
    set_auth_cookies,
)
from app.services.session_store import session_key_store

router = APIRouter(prefix="/auth", tags=["auth"])


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.post("/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.rate_limit_auth)
def register(
    request: Request,
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> User:
    existing = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.username) == payload.username.lower(),
                func.lower(User.email) == payload.email.lower(),
            )
        )
        .first()
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered",
        )

    private_key, public_key = generate_rsa_keypair()
    enc_private_key, salt, nonce = encrypt_private_key(private_key, payload.password)

    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=UserRole.USER.value,
        public_key_pem=serialize_public_key(public_key),
        encrypted_private_key=enc_private_key,
        private_key_salt=salt,
        private_key_nonce=nonce,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        event_type="register",
        actor_id=user.id,
        actor_username=user.username,
        target_type="user",
        target_id=str(user.id),
        ip_address=get_client_ip(request),
        details="Account registered with RSA-2048 key pair",
    )
    return user


@router.post("/login", response_model=AuthResponse)
@limiter.limit(settings.rate_limit_auth)
def login(
    request: Request,
    response: Response,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> AuthResponse:
    client_ip = get_client_ip(request)
    identifier = payload.username.lower()
    user = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.username) == identifier,
                func.lower(User.email) == identifier,
            )
        )
        .first()
    )

    now = datetime.now(timezone.utc)

    if user is None:
        record_audit_event(
            db,
            event_type="failed_login",
            actor_username=payload.username,
            ip_address=client_ip,
            details="Unknown username or email",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not user.is_active:
        record_audit_event(
            db,
            event_type="failed_login",
            actor_id=user.id,
            actor_username=user.username,
            target_type="user",
            target_id=str(user.id),
            ip_address=client_ip,
            details="Account is disabled",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled",
        )

    locked_until = _as_utc(user.locked_until)
    if locked_until is not None and locked_until > now:
        record_audit_event(
            db,
            event_type="failed_login",
            actor_id=user.id,
            actor_username=user.username,
            target_type="user",
            target_id=str(user.id),
            ip_address=client_ip,
            details="Account currently locked",
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to too many failed login attempts",
        )

    if not verify_password(user.password_hash, payload.password):
        user.failed_login_attempts += 1
        locked_now = False
        if user.failed_login_attempts >= settings.lockout_max_attempts:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            locked_now = True
        db.commit()

        record_audit_event(
            db,
            event_type="failed_login",
            actor_id=user.id,
            actor_username=user.username,
            target_type="user",
            target_id=str(user.id),
            ip_address=client_ip,
            details=(
                f"Account locked for {settings.lockout_minutes} minutes"
                if locked_now
                else f"Invalid password (attempt {user.failed_login_attempts})"
            ),
        )
        if locked_now:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to too many failed login attempts",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    # Valid credentials: clear lockout counters and unlock RSA private key in RAM
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()

    private_key = decrypt_private_key(
        user.encrypted_private_key,
        payload.password,
        user.private_key_salt,
        user.private_key_nonce,
    )

    session_id = generate_session_id()
    access_token, expires_at = create_access_token(
        user_id=user.id,
        role=user.role,
        session_id=session_id,
    )
    csrf_token = generate_csrf_token()

    session_key_store.put(
        session_id=session_id,
        user_id=user.id,
        private_key=private_key,
        expires_at=expires_at,
    )
    set_auth_cookies(response, access_token, csrf_token)

    record_audit_event(
        db,
        event_type="login",
        actor_id=user.id,
        actor_username=user.username,
        target_type="user",
        target_id=str(user.id),
        ip_address=client_ip,
        details="Login successful; private key unlocked for session",
    )

    return AuthResponse(
        user=UserPublic.model_validate(user),
        csrf_token=csrf_token,
        message="Login successful",
    )


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth),
    _csrf: None = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> MessageResponse:
    session_key_store.delete(auth.session_id)
    clear_auth_cookies(response)

    record_audit_event(
        db,
        event_type="logout",
        actor_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="user",
        target_id=str(auth.user.id),
        ip_address=get_client_ip(request),
        details="Session closed and private key evicted from memory",
    )
    return MessageResponse(message="Logged out successfully")


@router.get("/me", response_model=UserPublic)
def get_me(auth: AuthContext = Depends(get_current_auth)) -> User:
    return auth.user


@router.get("/permissions", response_model=PermissionsResponse)
def get_my_permissions(auth: AuthContext = Depends(get_current_auth)) -> PermissionsResponse:
    perms = sorted(p.value for p in get_role_permissions(auth.user.role))
    return PermissionsResponse(role=auth.user.role, permissions=perms)
