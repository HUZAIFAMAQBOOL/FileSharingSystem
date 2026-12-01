"""RBAC permission matrix, 403 enforcement, and Admin seed tests."""

from __future__ import annotations

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.crypto import verify_audit_chain
from app.database import get_db
from app.models import AuditLog, User, UserRole
from app.routers import auth as auth_router
from app.services.auth_deps import AuthContext
from app.services.rate_limit import limiter
from app.services.rbac import (
    Permission,
    get_role_permissions,
    require_admin,
    require_file_deleter,
    require_file_downloader,
    require_file_sharer,
    require_permission,
    require_uploader,
)
from app.services.seed_admin import seed_admin_user
from app.services.session_store import session_key_store


def _build_rbac_test_app(db_session: Session) -> FastAPI:
    test_app = FastAPI()
    test_app.state.limiter = limiter
    test_app.include_router(auth_router.router, prefix="/api")

    @test_app.get("/api/test/admin-users")
    def admin_users_route(auth: AuthContext = Depends(require_admin)):
        return {"ok": True, "user": auth.user.username}

    @test_app.get("/api/test/admin-audit")
    def admin_audit_route(auth: AuthContext = Depends(require_permission(Permission.VIEW_AUDIT_LOGS))):
        return {"ok": True, "user": auth.user.username}

    @test_app.post("/api/test/upload")
    def upload_route(auth: AuthContext = Depends(require_uploader)):
        return {"ok": True, "user": auth.user.username}

    @test_app.post("/api/test/share")
    def share_route(auth: AuthContext = Depends(require_file_sharer)):
        return {"ok": True, "user": auth.user.username}

    @test_app.delete("/api/test/delete")
    def delete_route(auth: AuthContext = Depends(require_file_deleter)):
        return {"ok": True, "user": auth.user.username}

    @test_app.get("/api/test/download")
    def download_route(auth: AuthContext = Depends(require_file_downloader)):
        return {"ok": True, "user": auth.user.username}

    def _override_db():
        yield db_session

    test_app.dependency_overrides[get_db] = _override_db
    return test_app


def _login_user(client: TestClient, username: str, password: str, ip: str) -> None:
    res = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    assert res.status_code == 200


def test_role_permission_matrix():
    assert get_role_permissions(UserRole.ADMIN) == frozenset(
        {Permission.MANAGE_USERS, Permission.VIEW_AUDIT_LOGS}
    )
    assert get_role_permissions(UserRole.USER) == frozenset(
        {
            Permission.UPLOAD_FILES,
            Permission.SHARE_FILES,
            Permission.DELETE_OWN_FILES,
            Permission.DOWNLOAD_FILES,
        }
    )
    assert get_role_permissions(UserRole.VIEWER) == frozenset({Permission.DOWNLOAD_FILES})
    assert get_role_permissions("nonexistent_role") == frozenset()


def test_seed_admin_idempotent_and_login_works(db_session: Session, client: TestClient):
    admin, created = seed_admin_user(
        db_session,
        username="rootadmin",
        email="rootadmin@local.test",
        password="AdminPassword1",
    )
    assert created is True
    assert admin.role == UserRole.ADMIN.value

    # Re-running is idempotent
    same_admin, created_again = seed_admin_user(
        db_session,
        username="rootadmin",
        email="rootadmin@local.test",
        password="AdminPassword1",
    )
    assert created_again is False
    assert same_admin.id == admin.id

    # Seeded admin can log in and inspect permissions
    res = client.post(
        "/api/auth/login",
        json={"username": "rootadmin", "password": "AdminPassword1"},
    )
    assert res.status_code == 200
    assert res.json()["user"]["role"] == UserRole.ADMIN.value

    perms_res = client.get("/api/auth/permissions")
    assert perms_res.status_code == 200
    assert perms_res.json() == {
        "role": "admin",
        "permissions": ["manage_users", "view_audit_logs"],
    }

    rows = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert [r.event_type for r in rows] == ["admin_seed", "login"]
    assert verify_audit_chain(rows) == (True, None)


def test_rbac_403_enforcement_across_all_roles(db_session: Session):
    session_key_store.clear()
    limiter._storage.reset()

    test_app = _build_rbac_test_app(db_session)
    seed_admin_user(
        db_session,
        username="sysadmin",
        email="sysadmin@local.test",
        password="AdminPassword1",
    )

    with TestClient(test_app, base_url="https://testserver") as c:
        # Unauthenticated gets 401 on all protected routes
        assert c.get("/api/test/admin-users").status_code == 401
        assert c.post("/api/test/upload").status_code == 401
        assert c.get("/api/test/download").status_code == 401

        # Create regular user and viewer
        assert c.post(
            "/api/auth/register",
            json={"username": "alice", "email": "alice@local.test", "password": "UserPassword1"},
            headers={"X-Forwarded-For": "10.1.0.1"},
        ).status_code == 201
        assert c.post(
            "/api/auth/register",
            json={"username": "viewer1", "email": "viewer1@local.test", "password": "ViewPassword1"},
            headers={"X-Forwarded-For": "10.1.0.2"},
        ).status_code == 201
        viewer = db_session.query(User).filter_by(username="viewer1").one()
        viewer.role = UserRole.VIEWER.value
        db_session.commit()

        # 1. Admin: allowed on admin & audit; 403 on upload, share, delete, AND download
        _login_user(c, "sysadmin", "AdminPassword1", ip="10.1.0.10")
        assert c.get("/api/test/admin-users").status_code == 200
        assert c.get("/api/test/admin-audit").status_code == 200
        assert c.post("/api/test/upload").status_code == 403
        assert c.post("/api/test/share").status_code == 403
        assert c.delete("/api/test/delete").status_code == 403
        assert c.get("/api/test/download").status_code == 403

        # 2. User: allowed on upload, share, delete, download; 403 on admin & audit
        _login_user(c, "alice", "UserPassword1", ip="10.1.0.11")
        assert c.get("/api/test/admin-users").status_code == 403
        assert c.get("/api/test/admin-audit").status_code == 403
        assert c.post("/api/test/upload").status_code == 200
        assert c.post("/api/test/share").status_code == 200
        assert c.delete("/api/test/delete").status_code == 200
        assert c.get("/api/test/download").status_code == 200
        assert c.get("/api/auth/permissions").json() == {
            "role": "user",
            "permissions": ["delete_own_files", "download_files", "share_files", "upload_files"],
        }

        # 3. Viewer: allowed ONLY on download; 403 on upload, share, delete, admin, audit
        _login_user(c, "viewer1", "ViewPassword1", ip="10.1.0.12")
        assert c.get("/api/test/admin-users").status_code == 403
        assert c.get("/api/test/admin-audit").status_code == 403
        assert c.post("/api/test/upload").status_code == 403
        assert c.post("/api/test/share").status_code == 403
        assert c.delete("/api/test/delete").status_code == 403
        assert c.get("/api/test/download").status_code == 200
        assert c.get("/api/auth/permissions").json() == {
            "role": "viewer",
            "permissions": ["download_files"],
        }

    session_key_store.clear()
    limiter._storage.reset()
