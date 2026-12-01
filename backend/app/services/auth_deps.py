"""FastAPI dependencies for authenticated sessions and double-submit CSRF checks."""

from __future__ import annotations

from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.services.security import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    decode_access_token,
    tokens_match,
)
from app.services.session_store import session_key_store


@dataclass(frozen=True)
class AuthContext:
    user: User
    session_id: str
    private_key: rsa.RSAPrivateKey


def get_current_auth(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Validate JWT cookie, active user account, and unlocked session private key."""
    token = request.cookies.get(ACCESS_COOKIE_NAME)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
        session_id = str(payload["sid"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token",
        )

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        session_key_store.delete(session_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account unavailable",
        )

    private_key = session_key_store.get(session_id, expected_user_id=user.id)
    if private_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or locked; please log in again",
        )

    return AuthContext(user=user, session_id=session_id, private_key=private_key)


def require_csrf(request: Request) -> None:
    """Enforce double-submit CSRF token check on state-changing authenticated endpoints."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    header_token = request.headers.get(CSRF_HEADER_NAME)
    if not tokens_match(cookie_token, header_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing or invalid",
        )
