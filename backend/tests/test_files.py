"""Encrypted file upload, verified download, tamper detection, and delete tests."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import verify_audit_chain
from app.models import AuditLog, File, FileKey, User, UserRole
from app.services.security import CSRF_HEADER_NAME
from app.services.seed_admin import seed_admin_user
from app.services.storage import resolve_blob_path


def _register_and_login(
    client: TestClient,
    username: str,
    email: str,
    password: str = "SecurePass1",
    ip: str = "10.2.0.1",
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


def test_encrypted_upload_round_trip_and_no_plaintext_on_disk(client: TestClient, db_session: Session):
    csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.2.0.1")
    secret_bytes = b"Top secret financial report: SSN 123-45-6789"

    # Missing CSRF -> 403
    no_csrf = client.post(
        "/api/files/upload",
        files={"file": ("../../etc/report.txt", secret_bytes, "text/plain")},
    )
    assert no_csrf.status_code == 403

    # Valid upload -> 201
    up = client.post(
        "/api/files/upload",
        files={"file": ("../../etc/report.txt", secret_bytes, "text/plain")},
        headers={CSRF_HEADER_NAME: csrf},
    )
    assert up.status_code == 201
    meta = up.json()
    assert meta["original_filename"] == "report.txt"
    assert meta["size_bytes"] == len(secret_bytes)
    assert meta["owner_username"] == "alice"

    # Verify encrypted UUID blob on disk contains NO plaintext and hides original filename
    file_row = db_session.get(File, meta["id"])
    assert file_row is not None
    assert file_row.storage_filename.endswith(".enc")
    assert "report.txt" not in file_row.storage_filename

    blob_path = resolve_blob_path(file_row.storage_filename)
    assert blob_path.is_file()
    raw_disk_bytes = blob_path.read_bytes()
    assert secret_bytes not in raw_disk_bytes
    assert b"Top secret" not in raw_disk_bytes

    # List owned files
    listed = client.get("/api/files")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert listed.json()[0]["id"] == meta["id"]

    # Download & verify headers + exact plaintext
    dl = client.get(f"/api/files/{meta['id']}/download")
    assert dl.status_code == 200
    assert dl.content == secret_bytes
    assert dl.headers["X-File-SHA256"] == meta["plaintext_sha256"]
    assert dl.headers["X-Signature-Verified"] == "true"


def test_upload_enforces_size_limit(client: TestClient, db_session: Session, monkeypatch):
    csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.2.0.2")
    monkeypatch.setattr(settings, "max_upload_mb", 1)

    oversized = b"A" * (1024 * 1024 + 1)
    res = client.post(
        "/api/files/upload",
        files={"file": ("big.bin", oversized, "application/octet-stream")},
        headers={CSRF_HEADER_NAME: csrf},
    )
    assert res.status_code == 413
    assert db_session.query(File).count() == 0
    assert list(settings.storage_dir.glob("*.enc")) == []


def test_tampered_blob_is_detected_rejected_and_logged(client: TestClient, db_session: Session):
    csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.2.0.3")
    up = client.post(
        "/api/files/upload",
        files={"file": ("contract.pdf", b"Original contract content", "application/pdf")},
        headers={CSRF_HEADER_NAME: csrf},
    )
    assert up.status_code == 201
    file_id = up.json()["id"]

    # Flip one bit in the encrypted blob on disk
    file_row = db_session.get(File, file_id)
    blob_path = resolve_blob_path(file_row.storage_filename)
    corrupted = bytearray(blob_path.read_bytes())
    corrupted[0] ^= 0x01
    blob_path.write_bytes(bytes(corrupted))

    dl = client.get(f"/api/files/{file_id}/download")
    assert dl.status_code == 409
    assert "integrity" in dl.json()["detail"].lower()

    integrity_logs = db_session.query(AuditLog).filter_by(event_type="integrity_failure").all()
    assert len(integrity_logs) == 1
    assert integrity_logs[0].target_id == file_id
    all_logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert verify_audit_chain(all_logs) == (True, None)


def test_bad_rsa_pss_signature_is_detected_and_rejected(client: TestClient, db_session: Session):
    csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.2.0.4")
    up = client.post(
        "/api/files/upload",
        files={"file": ("signed.txt", b"Authentic document", "text/plain")},
        headers={CSRF_HEADER_NAME: csrf},
    )
    assert up.status_code == 201
    file_id = up.json()["id"]

    # Corrupt stored RSA-PSS signature in DB
    file_row = db_session.get(File, file_id)
    bad_sig = bytearray(file_row.signature)
    bad_sig[-1] ^= 0xFF
    file_row.signature = bytes(bad_sig)
    db_session.commit()

    dl = client.get(f"/api/files/{file_id}/download")
    assert dl.status_code == 409
    assert "signature" in dl.json()["detail"].lower()


def test_swapped_encrypted_blobs_rejected_by_aad(client: TestClient, db_session: Session):
    csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.2.0.5")
    up_a = client.post(
        "/api/files/upload",
        files={"file": ("a.txt", b"File A data", "text/plain")},
        headers={CSRF_HEADER_NAME: csrf},
    )
    up_b = client.post(
        "/api/files/upload",
        files={"file": ("b.txt", b"File B data", "text/plain")},
        headers={CSRF_HEADER_NAME: csrf},
    )
    file_a = db_session.get(File, up_a.json()["id"])
    file_b = db_session.get(File, up_b.json()["id"])

    path_a = resolve_blob_path(file_a.storage_filename)
    path_b = resolve_blob_path(file_b.storage_filename)
    bytes_a, bytes_b = path_a.read_bytes(), path_b.read_bytes()
    path_a.write_bytes(bytes_b)
    path_b.write_bytes(bytes_a)

    assert client.get(f"/api/files/{file_a.id}/download").status_code == 409


def test_access_control_and_owner_delete(client: TestClient, db_session: Session):
    # Alice uploads a file
    alice_csrf = _register_and_login(client, "alice", "alice@local.test", ip="10.2.0.6")
    up = client.post(
        "/api/files/upload",
        files={"file": ("private.txt", b"Only for Alice", "text/plain")},
        headers={CSRF_HEADER_NAME: alice_csrf},
    )
    assert up.status_code == 201
    file_id = up.json()["id"]
    blob_path = resolve_blob_path(db_session.get(File, file_id).storage_filename)

    # Bob (another User) cannot view, download, or delete Alice's file
    bob_csrf = _register_and_login(client, "bob", "bob@local.test", ip="10.2.0.7")
    assert client.get(f"/api/files/{file_id}").status_code == 403
    assert client.get(f"/api/files/{file_id}/download").status_code == 403
    assert client.delete(f"/api/files/{file_id}", headers={CSRF_HEADER_NAME: bob_csrf}).status_code == 403

    # Admin cannot upload or download files
    seed_admin_user(db_session, username="admin1", email="admin1@local.test", password="AdminPassword1")
    admin_login = client.post(
        "/api/auth/login",
        json={"username": "admin1", "password": "AdminPassword1"},
        headers={"X-Forwarded-For": "10.2.0.8"},
    )
    assert admin_login.status_code == 200
    admin_csrf = admin_login.json()["csrf_token"]
    assert client.get(f"/api/files/{file_id}/download").status_code == 403
    assert (
        client.post(
            "/api/files/upload",
            files={"file": ("x.txt", b"x", "text/plain")},
            headers={CSRF_HEADER_NAME: admin_csrf},
        ).status_code
        == 403
    )

    # Viewer cannot upload or delete
    _register_and_login(client, "viewer1", "viewer1@local.test", ip="10.2.0.9")
    viewer = db_session.query(User).filter_by(username="viewer1").one()
    viewer.role = UserRole.VIEWER.value
    db_session.commit()
    viewer_login = client.post(
        "/api/auth/login",
        json={"username": "viewer1", "password": "SecurePass1"},
        headers={"X-Forwarded-For": "10.2.0.10"},
    )
    viewer_csrf = viewer_login.json()["csrf_token"]
    assert (
        client.post(
            "/api/files/upload",
            files={"file": ("x.txt", b"x", "text/plain")},
            headers={CSRF_HEADER_NAME: viewer_csrf},
        ).status_code
        == 403
    )

    # Alice logs back in and deletes her own file (CSRF required)
    alice_login = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": "SecurePass1"},
        headers={"X-Forwarded-For": "10.2.0.11"},
    )
    alice_csrf = alice_login.json()["csrf_token"]
    assert client.delete(f"/api/files/{file_id}").status_code == 403

    deleted = client.delete(f"/api/files/{file_id}", headers={CSRF_HEADER_NAME: alice_csrf})
    assert deleted.status_code == 200
    assert not blob_path.exists()
    assert db_session.get(File, file_id) is None
    assert db_session.query(FileKey).filter_by(file_id=file_id).count() == 0

    all_logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert verify_audit_chain(all_logs) == (True, None)
