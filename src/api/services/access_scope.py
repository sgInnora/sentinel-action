"""Shared progressive access-scope policies for API product paths.

This module is deliberately router-neutral. Importing access helpers from a
router module caused circular initialization through ``src.api.routers``.
"""

from __future__ import annotations

from typing import Any


def can_access_file(file_obj: Any, current_user: Any) -> bool:
    """Fail-closed file access with legacy NULL-tenant compatibility."""
    if file_obj is None or current_user is None:
        return False
    uid = getattr(current_user, "id", None)
    tid = getattr(current_user, "tenant_id", None)
    file_tid = getattr(file_obj, "tenant_id", None)
    owner_id = getattr(file_obj, "owner_id", None)
    if tid is not None:
        if file_tid == tid:
            return True
        return file_tid is None and uid is not None and owner_id == uid
    if uid is None:
        return False
    return owner_id == uid


def apply_file_scope(query: Any, current_user: Any, models: Any) -> Any:
    """Apply the same progressive policy to a SQLAlchemy File query."""
    from sqlalchemy import or_

    tid = getattr(current_user, "tenant_id", None)
    uid = getattr(current_user, "id", None)
    if tid is not None:
        if uid is None:
            return query.filter(models.File.tenant_id == tid)
        return query.filter(
            or_(
                models.File.tenant_id == tid,
                (models.File.tenant_id.is_(None) & (models.File.owner_id == uid)),
            )
        )
    if uid is None:
        return query.filter(False)
    return query.filter(models.File.owner_id == uid)
