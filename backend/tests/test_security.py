"""Cross-cutting security tests: SQLi, path traversal, JWT forgery, IDOR, secret leakage."""

from __future__ import annotations

import base64
import json

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import User
from app.services.security import ACCESS_COOKIE_NAME, CSRF_HEADER_NAME
from app.services.seed_admin import seed_admin_user
from app.services.storage import resolve_blob_path, sanitize_filename


def _register_and_login(
    client: TestClient,
    username: str,
    email: str,
    password: str = "SecurePass1",
    ip: str = "10.5.0.1",
) -> str:
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    assert login.status_code == 200
    return login.json()["csrf_token"]


def test_sql_injection_attempts_fail_safely(client: TestClient, db_session: Session):
    seed_admin_user(db_session, username="sysadmin", email="admin@local.test", password="AdminPassword1")
    _register_and_login(client, "alice", "alice@local.test", ip="10.5.0.1")

    sqli_payloads = [
        "' OR '1'='1",
        "admin' --",
        "alice'; DROP TABLE users; --",
    ]
    for idx, payload in enumerate(sqli_payloads):
        res = client.post(
            "/api/auth/login",
            json={"username": payload, "password": "NotThePassword1"},
            headers={"X-Forwarded-For": f"10.5.1.{idx + 1}"},
        )
        assert res.status_code == 401

    # Confirm users table is intact
    assert db_session.query(User).count() == 2

    # SQLi in admin audit-log filters returns empty list safely
    admin_login = client.post(
        "/api/auth/login",
        json={"username": "sysadmin", "password": "AdminPassword1"},
        headers={"X-Forwarded-For": "10.5.1.10"},
    )
    assert admin_login.status_code == 200
    filter_res = client.get("/api/admin/audit-logs?actor_username=' OR 1=1 --")
    assert filter_res.status_code == 200
    assert filter_res.json() == []


def test_path_traversal_blocked_in_filenames_and_storage():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename(r"..\..\Windows\System32\cmd.exe") == "cmd.exe"
    assert sanitize_filename("...") == "unnamed_file"
    assert sanitize_filename('bad"\r\nX-Injected: yes.txt') == "bad_X-Injected_ yes.txt"

    with pytest.raises(ValueError):
        resolve_blob_path("../escape.enc")
    with pytest.raises(ValueError):
        resolve_blob_path("../../secret.db")


def test_jwt_forgery_and_alg_none_rejected(client: TestClient):
    _register_and_login(client, "alice", "alice@local.test", ip="10.5.0.2")

    # 1. Token signed with wrong secret
    forged_secret = jwt.encode(
        {"sub": "1", "role": "admin", "sid": "fake-sid", "exp": 4102444800},
        "attacker-wrong-secret-key-at-least-32-bytes-long",
        algorithm="HS256",
    )
    client.cookies.set(ACCESS_COOKIE_NAME, forged_secret)
    assert client.get("/api/auth/me").status_code == 401

    # 2. Unsigned alg=none JWT token
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload = (
        base64.urlsafe_b64encode(
            json.dumps({"sub": "1", "role": "admin", "sid": "fake-sid", "exp": 4102444800}).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    alg_none_token = f"{header}.{payload}."
    client.cookies.set(ACCESS_COOKIE_NAME, alg_none_token)
    assert client.get("/api/auth/me").status_code == 401


def test_security_headers_and_no_secret_fields_exposed(client: TestClient, db_session: Session):
    seed_admin_user(db_session, username="sysadmin", email="admin@local.test", password="AdminPassword1")
    alice_csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.5.0.3")

    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.headers["X-Content-Type-Options"] == "nosniff"
    assert me_res.headers["X-Frame-Options"] == "DENY"
    assert me_res.headers["Referrer-Policy"] == "no-referrer"

    forbidden_keys = {
        "password_hash",
        "encrypted_private_key",
        "private_key_salt",
        "private_key_nonce",
        "wrapped_aes_key",
        "storage_filename",
        "aes_nonce",
    }

    assert forbidden_keys.isdisjoint(me_res.json().keys())

    up_res = client.post(
        "/api/files/upload",
        files={"file": ("secret.txt", b"confidential", "text/plain")},
        headers={CSRF_HEADER_NAME: alice_csrf},
    )
    assert up_res.status_code == 201
    assert forbidden_keys.isdisjoint(up_res.json().keys())

    # Admin user list also never exposes secret fields
    client.post(
        "/api/auth/login",
        json={"username": "sysadmin", "password": "AdminPassword1"},
        headers={"X-Forwarded-For": "10.5.0.4"},
    )
    users_res = client.get("/api/admin/users")
    assert users_res.status_code == 200
    for u in users_res.json():
        assert forbidden_keys.isdisjoint(u.keys())


def test_idor_cross_tenant_file_isolation(client: TestClient):
    alice_csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.5.0.5")
    up = client.post(
        "/api/files/upload",
        files={"file": ("alice_only.txt", b"Alice private data", "text/plain")},
        headers={CSRF_HEADER_NAME: alice_csrf},
    )
    assert up.status_code == 201
    file_id = up.json()["id"]

    # Eve knows the exact file_id UUID, but has no FileKey and is not owner
    eve_csrf = _register_and_login(client, "eve", "eve@local.test", ip="10.5.0.6")
    assert client.get(f"/api/files/{file_id}").status_code == 403
    assert client.get(f"/api/files/{file_id}/download").status_code == 403
    assert client.get(f"/api/files/{file_id}/shares").status_code == 403
    assert (
        client.post(
            f"/api/files/{file_id}/share",
            json={"recipient_username": "alice"},
            headers={CSRF_HEADER_NAME: eve_csrf},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/files/{file_id}",
            headers={CSRF_HEADER_NAME: eve_csrf},
        ).status_code
        == 403
    )
