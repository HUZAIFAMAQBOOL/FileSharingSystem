"""Role-Based Access Control (RBAC) permission matrix and FastAPI dependencies."""

from __future__ import annotations

from enum import Enum

from fastapi import Depends, HTTPException, status

from app.models import User, UserRole
from app.services.auth_deps import AuthContext, get_current_auth


class Permission(str, Enum):
    MANAGE_USERS = "manage_users"
    VIEW_AUDIT_LOGS = "view_audit_logs"
    UPLOAD_FILES = "upload_files"
    SHARE_FILES = "share_files"
    DELETE_OWN_FILES = "delete_own_files"
    DOWNLOAD_FILES = "download_files"


ROLE_PERMISSIONS: dict[UserRole, frozenset[Permission]] = {
    # Admin manages users and views/verifies audit logs; cannot read file contents.
    UserRole.ADMIN: frozenset(
        {
            Permission.MANAGE_USERS,
            Permission.VIEW_AUDIT_LOGS,
        }
    ),
    # User uploads, shares, deletes own files, and downloads own or shared files.
    UserRole.USER: frozenset(
        {
            Permission.UPLOAD_FILES,
            Permission.SHARE_FILES,
            Permission.DELETE_OWN_FILES,
            Permission.DOWNLOAD_FILES,
        }
    ),
    # Viewer can only download files explicitly shared with them.
    UserRole.VIEWER: frozenset(
        {
            Permission.DOWNLOAD_FILES,
        }
    ),
}


def get_role_permissions(role: str | UserRole) -> frozenset[Permission]:
    """Return the permission set for a given role."""
    try:
        resolved = role if isinstance(role, UserRole) else UserRole(role)
    except ValueError:
        return frozenset()
    return ROLE_PERMISSIONS.get(resolved, frozenset())


def has_permission(user: User, permission: Permission) -> bool:
    """Return True if the user's role grants the requested permission."""
    return permission in get_role_permissions(user.role)


def require_roles(*allowed_roles: UserRole):
    """FastAPI dependency enforcing that the authenticated user has one of allowed_roles."""
    allowed_values = frozenset(role.value for role in allowed_roles)

    def _checker(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
        if auth.user.role not in allowed_values:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions for this action",
            )
        return auth

    return _checker


def require_permission(permission: Permission):
    """FastAPI dependency enforcing that the authenticated user holds a specific Permission."""

    def _checker(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
        if not has_permission(auth.user, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: requires '{permission.value}'",
            )
        return auth

    return _checker


# Reusable permission dependencies for upcoming routers
require_admin = require_roles(UserRole.ADMIN)
require_uploader = require_permission(Permission.UPLOAD_FILES)
require_file_sharer = require_permission(Permission.SHARE_FILES)
require_file_deleter = require_permission(Permission.DELETE_OWN_FILES)
require_file_downloader = require_permission(Permission.DOWNLOAD_FILES)
