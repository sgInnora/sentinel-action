"""
RBAC Permission Dependencies for FastAPI (G-11.1).

Provides `require_permission()` — a FastAPI Depends factory that checks
the current user's DB-backed permissions before allowing endpoint access.

Usage:
    from src.api.dependencies.rbac import require_permission
    from src.api.handlers.models import Permission

    @router.post("/scan")
    async def create_scan(
        current_user = Depends(require_permission(Permission.RUN_ANALYSIS)),
    ):
        ...

    # Or apply to an entire router:
    router = APIRouter(
        dependencies=[Depends(require_permission(Permission.VIEW_ANALYSIS))],
    )
"""

from __future__ import annotations

import logging
from typing import Any, Optional

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from src.api.handlers.database import get_db
from src.api.handlers.models import Permission
from src.api.handlers.models import User as DBUser
from src.api.services.auth import get_current_user, get_user_permissions


logger = logging.getLogger(__name__)


def require_permission(permission: Permission) -> Any:
    """FastAPI dependency factory: require a specific permission.

    Returns a dependency that resolves to the authenticated User if they
    hold *permission* (or the wildcard ``*``).  Raises 403 otherwise.
    """

    async def _check(
        current_user: DBUser = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> DBUser:
        user_perms = get_user_permissions(db, current_user)

        # Wildcard grants everything
        if "*" in user_perms:
            return current_user

        if permission.value not in user_perms:
            logger.warning(
                "permission_denied user=%s permission=%s",
                current_user.username,
                permission.value,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"权限不足: {permission.value}",
            )
        return current_user

    return _check


def require_any_permission(*permissions: Permission) -> Any:
    """Require at least one of the listed permissions."""

    async def _check(
        current_user: DBUser = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> DBUser:
        user_perms = get_user_permissions(db, current_user)

        if "*" in user_perms:
            return current_user

        if not any(p.value in user_perms for p in permissions):
            logger.warning(
                "permission_denied user=%s required_any=%s",
                current_user.username,
                [p.value for p in permissions],
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"权限不足: 需要以下任一权限 {[p.value for p in permissions]}",
            )
        return current_user

    return _check


def require_authenticated() -> Any:
    """Require only that the user is authenticated (no specific permission)."""

    async def _check(
        current_user: DBUser = Depends(get_current_user),
    ) -> DBUser:
        return current_user

    return _check
