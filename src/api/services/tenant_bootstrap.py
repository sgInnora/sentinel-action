"""Progressive multi-tenant activation (Top1 2026-07-26).

Design goals:
- Do NOT brick existing single-tenant deployments where User.tenant_id is NULL.
- Assign a personal tenant UUID to users that lack one (register + optional login lazy).
- Backfill owned files' tenant_id so tenant filters start working without data loss.
- Keep owner fallback for legacy rows still missing tenant_id.

Activation switch:
- SENTINEL_AUTO_TENANT=1 (default): ensure tenant on register/login
- SENTINEL_AUTO_TENANT=0: no auto assignment (owner-only mode remains)
"""

from __future__ import annotations

import os
import uuid
from typing import Any, Optional

from sqlalchemy.orm import Session

from src.api.handlers import models


def auto_tenant_enabled() -> bool:
    return os.getenv("SENTINEL_AUTO_TENANT", "1").lower() not in {
        "0",
        "false",
        "no",
        "off",
    }


def new_tenant_id() -> uuid.UUID:
    return uuid.uuid4()


def ensure_user_tenant(
    db: Session, user: Any, *, backfill_owned_files: bool = True
) -> Optional[uuid.UUID]:
    """Ensure user.tenant_id is set; optionally backfill owned rows.

    Backfill covers File / Analysis / Report rows owned by the user with NULL
    tenant_id only (never steals other users' rows).

    Returns the tenant UUID (or None if disabled / no user).
    """
    if user is None:
        return None
    if not auto_tenant_enabled():
        return getattr(user, "tenant_id", None)

    tid = getattr(user, "tenant_id", None)
    if tid is None:
        tid = new_tenant_id()
        user.tenant_id = tid
        # Set default display name from username if not already set.
        if not getattr(user, "tenant_name", None):
            username = getattr(user, "username", None) or "user"
            user.tenant_name = f"{username}-workspace"
        db.add(user)
        db.commit()
        db.refresh(user)
    elif not getattr(user, "tenant_name", None):
        # Backfill tenant_name for users that already have tenant_id but no name.
        username = getattr(user, "username", None) or "user"
        user.tenant_name = f"{username}-workspace"
        db.add(user)
        db.commit()
        db.refresh(user)

    if backfill_owned_files and getattr(user, "id", None) is not None and tid is not None:
        # Only fill NULL tenant rows owned by this user (never steal others).
        (
            db.query(models.File)
            .filter(
                models.File.owner_id == user.id,
                models.File.tenant_id.is_(None),
            )
            .update({models.File.tenant_id: tid}, synchronize_session=False)
        )
        # Analysis ownership uses user_id (not owner_id).
        (
            db.query(models.Analysis)
            .filter(
                models.Analysis.user_id == user.id,
                models.Analysis.tenant_id.is_(None),
            )
            .update({models.Analysis.tenant_id: tid}, synchronize_session=False)
        )
        # Report ownership uses user_id.
        (
            db.query(models.Report)
            .filter(
                models.Report.user_id == user.id,
                models.Report.tenant_id.is_(None),
            )
            .update({models.Report.tenant_id: tid}, synchronize_session=False)
        )
        db.commit()
    return tid


def assign_tenant_on_create(user: Any) -> uuid.UUID:
    """Assign tenant id on new user object before commit (no DB roundtrip)."""
    tid = new_tenant_id()
    if auto_tenant_enabled():
        user.tenant_id = tid
    return tid
