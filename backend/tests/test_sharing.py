"""File sharing (RSA-OAEP key re-wrapping), shared-with-me, and revocation tests."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.crypto import verify_audit_chain
from app.models import AuditLog, FileKey, User, UserRole
from app.services.security import CSRF_HEADER_NAME
from app.services.seed_admin import seed_admin_user


def _register(client: TestClient, username: str, email: str, password: str = "SecurePass1", ip: str = "10.3.0.1"):
    res = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    assert res.status_code == 201
    return res.json()


def _login(client: TestClient, username: str, password: str = "SecurePass1", ip: str = "10.3.0.1") -> str:
    res = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    assert res.status_code == 200
    return res.json()["csrf_token"]


def test_share_recipient_decrypts_and_revoked_user_cannot(client: TestClient, db_session: Session):
    _register(client, "alice", "alice@local.test", ip="10.3.0.1")
    bob = _register(client, "bob", "bob@local.test", ip="10.3.0.2")
    viewer_data = _register(client, "carol", "carol@local.test", ip="10.3.0.3")
    seed_admin_user(db_session, username="sysadmin", email="admin@local.test", password="AdminPassword1")

    carol_user = db_session.query(User).filter_by(username="carol").one()
    carol_user.role = UserRole.VIEWER.value
    db_session.commit()

    # Alice uploads a file
    alice_csrf = _login(client, "alice", ip="10.3.0.10")
    payload = b"Shared architecture specification - confidential!"
    up = client.post(
        "/api/files/upload",
        files={"file": ("spec.txt", payload, "text/plain")},
        headers={CSRF_HEADER_NAME: alice_csrf},
    )
    assert up.status_code == 201
    file_id = up.json()["id"]

    # Shareable users list includes bob & carol, excludes alice and sysadmin
    shareable = client.get("/api/files/shareable-users")
    assert shareable.status_code == 200
    assert [u["username"] for u in shareable.json()] == ["bob", "carol"]

    # CSRF required to share
    assert client.post(f"/api/files/{file_id}/share", json={"recipient_username": "bob"}).status_code == 403

    # Cannot share with self or Admin
    assert (
        client.post(
            f"/api/files/{file_id}/share",
            json={"recipient_username": "alice"},
            headers={CSRF_HEADER_NAME: alice_csrf},
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"/api/files/{file_id}/share",
            json={"recipient_username": "sysadmin"},
            headers={CSRF_HEADER_NAME: alice_csrf},
        ).status_code
        == 400
    )

    # Share with Bob (User) and Carol (Viewer)
    share_bob = client.post(
        f"/api/files/{file_id}/share",
        json={"recipient_username": "bob"},
        headers={CSRF_HEADER_NAME: alice_csrf},
    )
    assert share_bob.status_code == 201
    assert share_bob.json()["username"] == "bob"

    # Duplicate share -> 409
    assert (
        client.post(
            f"/api/files/{file_id}/share",
            json={"recipient_username": "bob@local.test"},
            headers={CSRF_HEADER_NAME: alice_csrf},
        ).status_code
        == 409
    )

    share_carol = client.post(
        f"/api/files/{file_id}/share",
        json={"recipient_username": "carol@local.test"},
        headers={CSRF_HEADER_NAME: alice_csrf},
    )
    assert share_carol.status_code == 201

    # Owner lists active shares
    shares_list = client.get(f"/api/files/{file_id}/shares")
    assert shares_list.status_code == 200
    assert {s["username"] for s in shares_list.json()} == {"bob", "carol"}

    # Carol (Viewer) sees file in shared-with-me and decrypts it cleanly
    carol_csrf = _login(client, "carol", ip="10.3.0.11")
    shared_carol = client.get("/api/files/shared-with-me")
    assert shared_carol.status_code == 200
    assert len(shared_carol.json()) == 1
    assert shared_carol.json()[0]["id"] == file_id
    assert shared_carol.json()[0]["shared_by_username"] == "alice"

    dl_carol = client.get(f"/api/files/{file_id}/download")
    assert dl_carol.status_code == 200
    assert dl_carol.content == payload
    assert dl_carol.headers["X-Signature-Verified"] == "true"

    # Viewer cannot re-share or revoke
    assert (
        client.post(
            f"/api/files/{file_id}/share",
            json={"recipient_username": "bob"},
            headers={CSRF_HEADER_NAME: carol_csrf},
        ).status_code
        == 403
    )

    # Bob (User recipient, not owner) sees file in shared-with-me, decrypts it, but cannot manage shares
    bob_csrf = _login(client, "bob", ip="10.3.0.12")
    shared_bob = client.get("/api/files/shared-with-me")
    assert shared_bob.status_code == 200
    assert len(shared_bob.json()) == 1
    assert client.get(f"/api/files/{file_id}/download").content == payload
    assert client.get(f"/api/files/{file_id}/shares").status_code == 403
    assert (
        client.delete(
            f"/api/files/{file_id}/shares/{viewer_data['id']}",
            headers={CSRF_HEADER_NAME: bob_csrf},
        ).status_code
        == 403
    )

    # Alice revokes Carol's share (CSRF required)
    alice_csrf = _login(client, "alice", ip="10.3.0.13")
    assert client.delete(f"/api/files/{file_id}/shares/{viewer_data['id']}").status_code == 403
    rev = client.delete(
        f"/api/files/{file_id}/shares/{viewer_data['id']}",
        headers={CSRF_HEADER_NAME: alice_csrf},
    )
    assert rev.status_code == 200

    # Carol's FileKey is gone from DB
    assert (
        db_session.query(FileKey)
        .filter_by(file_id=file_id, user_id=viewer_data["id"])
        .first()
        is None
    )

    # Carol can no longer list or download the file
    _login(client, "carol", ip="10.3.0.14")
    assert client.get("/api/files/shared-with-me").json() == []
    assert client.get(f"/api/files/{file_id}").status_code == 403
    assert client.get(f"/api/files/{file_id}/download").status_code == 403

    # Bob (not revoked) can still download cleanly
    _login(client, "bob", ip="10.3.0.15")
    assert client.get(f"/api/files/{file_id}/download").content == payload
    assert bob["id"] is not None

    # Audit log chain includes share & revoke events and verifies intact
    logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    event_types = [entry.event_type for entry in logs]
    assert event_types.count("share") == 2
    assert event_types.count("revoke") == 1
    assert verify_audit_chain(logs) == (True, None)
