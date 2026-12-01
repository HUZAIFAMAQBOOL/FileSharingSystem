"""Admin user management, audit log viewer, and hash-chain tamper-detection tests."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import AuditLog, UserRole
from app.services.security import ACCESS_COOKIE_NAME, CSRF_HEADER_NAME
from app.services.seed_admin import seed_admin_user


def _register(client: TestClient, username: str, email: str, password: str = "SecurePass1", ip: str = "10.4.0.1"):
    res = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    assert res.status_code == 201
    return res.json()


def _login(client: TestClient, username: str, password: str = "SecurePass1", ip: str = "10.4.0.1") -> str:
    res = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    assert res.status_code == 200
    return res.json()["csrf_token"]


def test_non_admin_gets_403_on_admin_endpoints(client: TestClient, db_session: Session):
    seed_admin_user(db_session, username="sysadmin", email="admin@local.test", password="AdminPassword1")
    alice = _register(client, "alice", "alice@local.test", ip="10.4.0.1")
    csrf = _login(client, "alice", ip="10.4.0.2")

    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/audit-logs").status_code == 403
    assert client.get("/api/admin/audit-logs/verify").status_code == 403
    assert (
        client.patch(
            f"/api/admin/users/{alice['id']}/role",
            json={"role": "admin"},
            headers={CSRF_HEADER_NAME: csrf},
        ).status_code
        == 403
    )


def test_admin_user_management_role_status_and_unlock(client: TestClient, db_session: Session):
    admin_user, _ = seed_admin_user(
        db_session, username="sysadmin", email="admin@local.test", password="AdminPassword1"
    )
    alice = _register(client, "alice", "alice@local.test", ip="10.4.0.3")
    alice_csrf = _login(client, "alice", ip="10.4.0.4")
    alice_cookie = client.cookies.get(ACCESS_COOKIE_NAME)

    # Lock out bob with 5 failed logins
    bob = _register(client, "bob", "bob@local.test", ip="10.4.0.5")
    for attempt in range(5):
        client.post(
            "/api/auth/login",
            json={"username": "bob", "password": "WrongPassword1"},
            headers={"X-Forwarded-For": f"10.4.1.{attempt + 1}"},
        )
    assert (
        client.post(
            "/api/auth/login",
            json={"username": "bob", "password": "SecurePass1"},
            headers={"X-Forwarded-For": "10.4.1.6"},
        ).status_code
        == 423
    )

    # Admin logs in
    admin_csrf = _login(client, "sysadmin", "AdminPassword1", ip="10.4.0.10")

    # List users (no secrets leaked)
    users_res = client.get("/api/admin/users")
    assert users_res.status_code == 200
    users = users_res.json()
    assert {u["username"] for u in users} == {"sysadmin", "alice", "bob"}
    assert all("password_hash" not in u and "encrypted_private_key" not in u for u in users)

    # CSRF required on mutations
    assert client.patch(f"/api/admin/users/{alice['id']}/role", json={"role": "viewer"}).status_code == 403

    # Admin cannot change own role or disable self
    assert (
        client.patch(
            f"/api/admin/users/{admin_user.id}/role",
            json={"role": "user"},
            headers={CSRF_HEADER_NAME: admin_csrf},
        ).status_code
        == 400
    )
    assert (
        client.patch(
            f"/api/admin/users/{admin_user.id}/status",
            json={"is_active": False},
            headers={CSRF_HEADER_NAME: admin_csrf},
        ).status_code
        == 400
    )

    # Change alice role to viewer
    role_res = client.patch(
        f"/api/admin/users/{alice['id']}/role",
        json={"role": UserRole.VIEWER.value},
        headers={CSRF_HEADER_NAME: admin_csrf},
    )
    assert role_res.status_code == 200
    assert role_res.json()["role"] == "viewer"

    # Disable alice -> immediately evicts alice's active session
    disable_res = client.patch(
        f"/api/admin/users/{alice['id']}/status",
        json={"is_active": False},
        headers={CSRF_HEADER_NAME: admin_csrf},
    )
    assert disable_res.status_code == 200
    assert disable_res.json()["is_active"] is False

    # Unlock bob
    unlock_res = client.post(
        f"/api/admin/users/{bob['id']}/unlock",
        headers={CSRF_HEADER_NAME: admin_csrf},
    )
    assert unlock_res.status_code == 200
    assert unlock_res.json()["failed_login_attempts"] == 0
    assert unlock_res.json()["locked_until"] is None

    # Alice's previously saved cookie no longer works (session evicted + account disabled)
    client.cookies.set(ACCESS_COOKIE_NAME, alice_cookie)
    assert client.get("/api/auth/me").status_code == 401
    assert alice_csrf  # keep lint clean

    # Bob can now log in immediately
    bob_login = client.post(
        "/api/auth/login",
        json={"username": "bob", "password": "SecurePass1"},
        headers={"X-Forwarded-For": "10.4.1.7"},
    )
    assert bob_login.status_code == 200


def test_audit_log_viewer_and_chain_tamper_detection(client: TestClient, db_session: Session):
    seed_admin_user(db_session, username="sysadmin", email="admin@local.test", password="AdminPassword1")
    _register(client, "alice", "alice@local.test", ip="10.4.2.1")
    _login(client, "alice", ip="10.4.2.2")
    _login(client, "sysadmin", "AdminPassword1", ip="10.4.2.3")

    # View all logs & filter by event_type
    all_logs_res = client.get("/api/admin/audit-logs")
    assert all_logs_res.status_code == 200
    all_logs = all_logs_res.json()
    assert len(all_logs) >= 4

    login_logs_res = client.get("/api/admin/audit-logs?event_type=login&actor_username=alice")
    assert login_logs_res.status_code == 200
    assert len(login_logs_res.json()) == 1
    assert login_logs_res.json()[0]["actor_username"] == "alice"

    # Chain verification passes initially
    verify_ok = client.get("/api/admin/audit-logs/verify")
    assert verify_ok.status_code == 200
    assert verify_ok.json()["valid"] is True
    assert verify_ok.json()["broken_at_index"] is None

    # Tamper 1: modify details of entry #2 directly in SQLite
    entries = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    target_entry = entries[1]
    original_details = target_entry.details
    target_entry.details = "FORGED AUDIT RECORD"
    db_session.commit()

    verify_tampered = client.get("/api/admin/audit-logs/verify")
    assert verify_tampered.status_code == 200
    body = verify_tampered.json()
    assert body["valid"] is False
    assert body["broken_at_index"] == 1
    assert body["broken_entry_id"] == target_entry.id

    # Restore details, then Tamper 2: delete an entry from the middle of the chain
    target_entry.details = original_details
    db_session.commit()
    assert client.get("/api/admin/audit-logs/verify").json()["valid"] is True

    db_session.delete(target_entry)
    db_session.commit()

    verify_deleted = client.get("/api/admin/audit-logs/verify")
    assert verify_deleted.status_code == 200
    assert verify_deleted.json()["valid"] is False
    assert verify_deleted.json()["broken_at_index"] == 1
