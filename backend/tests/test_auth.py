"""Authentication, CSRF, session key cache, lockout, rate limit, and audit tests."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.crypto import verify_audit_chain
from app.models import AuditLog, User, UserRole
from app.services.security import ACCESS_COOKIE_NAME, CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from app.services.session_store import session_key_store


def _register(client: TestClient, username: str = "alice", email: str = "alice@example.com", password: str = "SecurePass1"):
    return client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
    )


def _login(client: TestClient, username: str = "alice", password: str = "SecurePass1", headers: dict | None = None):
    return client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers=headers or {},
    )


def test_register_generates_argon2_hash_and_encrypted_rsa_keys(client: TestClient, db_session: Session):
    res = _register(client)
    assert res.status_code == 201
    body = res.json()
    assert body["username"] == "alice"
    assert body["email"] == "alice@example.com"
    assert body["role"] == UserRole.USER.value
    assert "password_hash" not in body
    assert "encrypted_private_key" not in body

    user = db_session.query(User).filter_by(username="alice").one()
    assert user.password_hash.startswith("$argon2id$")
    assert "BEGIN PUBLIC KEY" in user.public_key_pem
    assert b"BEGIN PRIVATE KEY" not in user.encrypted_private_key

    # Duplicate username or email rejected
    dup_user = _register(client, username="Alice", email="other@example.com")
    assert dup_user.status_code == 409
    dup_email = _register(client, username="alice2", email="ALICE@example.com")
    assert dup_email.status_code == 409

    # Weak password rejected
    weak = _register(client, username="bob", email="bob@example.com", password="weak")
    assert weak.status_code == 422


def test_login_sets_secure_httponly_cookies_and_unlocks_session_key(client: TestClient):
    assert _register(client).status_code == 201
    assert client.get("/api/auth/me").status_code == 401

    login_res = _login(client)
    assert login_res.status_code == 200
    data = login_res.json()
    assert data["user"]["username"] == "alice"
    assert data["csrf_token"]

    # Verify Set-Cookie security attributes
    set_cookies = login_res.headers.get_list("set-cookie")
    access_header = next(c for c in set_cookies if c.startswith(f"{ACCESS_COOKIE_NAME}="))
    csrf_header = next(c for c in set_cookies if c.startswith(f"{CSRF_COOKIE_NAME}="))
    assert "HttpOnly" in access_header
    assert "Secure" in access_header
    assert "SameSite=lax" in access_header
    assert "HttpOnly" not in csrf_header
    assert "Secure" in csrf_header

    # Authenticated /me works
    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "alice"

    # Simulating server restart (in-memory key cache cleared) forces re-login
    session_key_store.clear()
    assert client.get("/api/auth/me").status_code == 401


def test_login_by_email_and_csrf_protected_logout(client: TestClient):
    assert _register(client).status_code == 201

    login_res = _login(client, username="alice@example.com")
    assert login_res.status_code == 200
    csrf_token = login_res.json()["csrf_token"]
    saved_access_cookie = client.cookies.get(ACCESS_COOKIE_NAME)

    # Logout without CSRF header -> 403
    assert client.post("/api/auth/logout").status_code == 403

    # Logout with wrong CSRF header -> 403
    assert client.post("/api/auth/logout", headers={CSRF_HEADER_NAME: "wrong-token"}).status_code == 403

    # Logout with valid CSRF header -> 200
    out_res = client.post("/api/auth/logout", headers={CSRF_HEADER_NAME: csrf_token})
    assert out_res.status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    # Replaying the old JWT cookie after logout must fail because session key was evicted
    client.cookies.set(ACCESS_COOKIE_NAME, saved_access_cookie)
    assert client.get("/api/auth/me").status_code == 401


def test_account_lockout_after_5_failed_attempts_and_expiry_recovery(client: TestClient, db_session: Session):
    assert _register(client).status_code == 201

    for attempt in range(4):
        res = _login(client, password="WrongPassword1", headers={"X-Forwarded-For": f"10.0.0.{attempt + 1}"})
        assert res.status_code == 401

    # 5th failed attempt locks account for 15 minutes
    fifth = _login(client, password="WrongPassword1", headers={"X-Forwarded-For": "10.0.0.5"})
    assert fifth.status_code == 423

    user = db_session.query(User).filter_by(username="alice").one()
    assert user.failed_login_attempts == 5
    assert user.locked_until is not None

    # Correct password still rejected while locked
    while_locked = _login(client, password="SecurePass1", headers={"X-Forwarded-For": "10.0.0.6"})
    assert while_locked.status_code == 423

    # Once lockout expires, valid login succeeds and resets attempts
    user.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1)
    db_session.commit()

    recovered = _login(client, password="SecurePass1", headers={"X-Forwarded-For": "10.0.0.7"})
    assert recovered.status_code == 200
    db_session.refresh(user)
    assert user.failed_login_attempts == 0
    assert user.locked_until is None


def test_disabled_account_blocked(client: TestClient, db_session: Session):
    assert _register(client).status_code == 201
    user = db_session.query(User).filter_by(username="alice").one()
    user.is_active = False
    db_session.commit()

    assert _login(client).status_code == 403


def test_per_ip_rate_limiting_on_auth_endpoints(client: TestClient):
    # 10 requests from 192.168.1.50 are allowed (returning 401 for unknown user)
    for _ in range(10):
        res = _login(client, username="nobody", password="Password1", headers={"X-Forwarded-For": "192.168.1.50"})
        assert res.status_code == 401

    # 11th request from same IP hits 429 Too Many Requests
    blocked = _login(client, username="nobody", password="Password1", headers={"X-Forwarded-For": "192.168.1.50"})
    assert blocked.status_code == 429

    # Different IP is unaffected
    other_ip = _login(client, username="nobody", password="Password1", headers={"X-Forwarded-For": "192.168.1.51"})
    assert other_ip.status_code == 401


def test_auth_events_write_valid_hash_chained_audit_log(client: TestClient, db_session: Session):
    assert _register(client).status_code == 201
    assert _login(client, password="WrongPassword1").status_code == 401
    login_res = _login(client)
    assert login_res.status_code == 200
    csrf_token = login_res.json()["csrf_token"]
    assert client.post("/api/auth/logout", headers={CSRF_HEADER_NAME: csrf_token}).status_code == 200

    rows = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert [r.event_type for r in rows] == ["register", "failed_login", "login", "logout"]
    assert verify_audit_chain(rows) == (True, None)
