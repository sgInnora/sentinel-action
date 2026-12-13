"""Production startup validation — refuses startup if critical secrets are missing or insecure.

Called from FastAPI startup hooks in BOTH `src/api/main.py` (the platform API, used by
Dockerfile) AND `src/api/saas_app.py` (the SaaS MVP entry). Single source of truth for
what env vars must be set in production.

Design:
- Production: missing/insecure REQUIRED vars → raise StartupValidationError (refuse start)
- Staging: same checks but downgrade to warnings (debug-friendly)
- Development: skip all checks (keeps local dev usable)
- RECOMMENDED vars: always warn (never raise) — surfaces operational risks without blocking

Why both app entries hook in: production runs main.py (per Dockerfile CMD); saas_app.py
is the future SaaS MVP. Validating in both means switching entry doesn't lose the gate.
"""

from __future__ import annotations

import logging
import os
from typing import Optional


logger = logging.getLogger(__name__)


# Values that should NEVER appear as a real production secret.
# Centralized here so any future secret-handling code can import + check.
INSECURE_DEFAULTS: frozenset[str] = frozenset(
    {
        "",
        "test-jwt-secret-key-for-development",
        "your-secret-key-change-in-production",
        "change_this_in_production",
        "changeme",
        "secret",
        "test",
        "dev",
        "development",
    }
)


# Required env vars (production: missing → raise; staging: → warn; dev: → skip)
# Each value is a dict of validation rules.
PRODUCTION_REQUIRED: dict[str, dict] = {
    "SECRET_KEY": {
        "min_length": 32,
        "check_insecure": True,
        "purpose": "JWT signing — short/known values let attackers forge tokens",
    },
    "DATABASE_URL": {
        "min_length": 10,
        "must_not_contain": ["sqlite:///"],
        "purpose": "Production must not use SQLite (no concurrent writes, no RLS)",
    },
}


# Recommended env vars (always warn-only — surfaces ops risk without blocking deploy)
PRODUCTION_RECOMMENDED: dict[str, dict] = {
    "REDIS_URL": {
        "min_length": 10,
        "purpose": "Rate limit fail-closed degrades to fail-open without Redis",
    },
    "STRIPE_API_KEY": {
        "min_length": 10,
        "purpose": "Billing endpoints will 500 without Stripe API key",
    },
    "STRIPE_WEBHOOK_SECRET": {
        "min_length": 10,
        "purpose": "Webhook signature verification cannot validate without secret",
    },
}


class StartupValidationError(RuntimeError):
    """Raised when production startup validation fails. Refuses app to start."""

    pass


def _check_var(var: str, val: str, rules: dict) -> Optional[str]:
    """Return human-readable error message if validation fails for `var`, else None."""
    min_length: int = rules.get("min_length", 0)
    if not val:
        return f"{var} is not set"
    if rules.get("check_insecure", False) and val.lower() in INSECURE_DEFAULTS:
        return f"{var} is set to a known insecure default value"
    if len(val) < min_length:
        return f"{var} too short ({len(val)} chars, minimum {min_length})"
    for forbidden in rules.get("must_not_contain", []):
        if forbidden in val:
            return f"{var} contains forbidden substring '{forbidden}'"
    return None


def validate_production_secrets(
    env: Optional[str] = None,
    raise_on_failure: bool = True,
) -> dict:
    """Validate critical env vars based on ENVIRONMENT.

    Args:
        env: Override ENVIRONMENT (for testing). If None, reads os.getenv("ENVIRONMENT").
        raise_on_failure: If True (default), raises StartupValidationError in production
                          when required vars missing/insecure. If False, returns result
                          dict without raising — useful for diagnostic / pre-flight checks.

    Returns:
        Dict with keys: `environment` (str), `errors` (list[str]), `warnings` (list[str]),
        `ok` (bool — True iff zero errors).

    Raises:
        StartupValidationError: In production environment when REQUIRED vars are missing
        or insecure AND raise_on_failure=True. The error message lists ALL failures so
        ops can fix them in one pass.
    """
    # rank-5: ENVIRONMENT 优先, 回退 SENTINEL_ENV (compose 用后者) → 消除 gate 静默失效:
    # 原仅读 ENVIRONMENT, compose 只设 SENTINEL_ENV=production → gate 恒判 development → 跳过
    # 全部 production 校验 (SECRET_KEY='changeme' 也能静默启动)。二者皆未设 → development (保本地)。
    env = (env or os.getenv("ENVIRONMENT") or os.getenv("SENTINEL_ENV", "development")).lower()
    errors: list[str] = []
    warnings: list[str] = []

    is_production = env == "production"
    is_staging = env == "staging"
    is_strict = is_production or is_staging  # required vars checked in both

    # Required vars: errors in production, warnings in staging, skip in dev
    for var, rules in PRODUCTION_REQUIRED.items():
        if var == "SECRET_KEY":
            # 对齐 JWT resolver (config.resolve_jwt_secret) 的三变量链, 而非硬 os.getenv("SECRET_KEY")
            # — 消除 false negative: 部署仅设 JWT_SECRET_KEY (compose 用的) 时 JWT 正常但原 gate 误拒启动
            val = (
                os.getenv("SENTINEL_JWT_SECRET_KEY")
                or os.getenv("SECRET_KEY")
                or os.getenv("JWT_SECRET_KEY")
                or ""
            ).strip()
        else:
            val = os.getenv(var, "").strip()
        problem = _check_var(var, val, rules)
        if problem:
            purpose = rules.get("purpose", "")
            full_msg = f"{problem}. Purpose: {purpose}" if purpose else problem
            if is_production:
                errors.append(full_msg)
            elif is_staging:
                warnings.append(f"[staging required] {full_msg}")
            # development: silently skip

    # rank-18: SaaS 部署用 SENTINEL_SAAS_DB_URL (非 DATABASE_URL) 作数据库。仅当其被设置时校验
    # — 平台部署 (main.py) 不设它 → 跳过, 不误伤; SaaS 部署 (saas_app.py) 下不得为 SQLite:
    # api+worker 是两个进程共享同一 DB 文件, 会争 SQLite 写锁 → 负载下静默 scan 失败。
    saas_db = os.getenv("SENTINEL_SAAS_DB_URL", "").strip()
    # 按 URL scheme 判定 (非子串) — 否则 postgresql://sqlite_user:...@host 会被误拒。
    # 覆盖 sqlite:/// 与 sqlite+pysqlite:// 等所有 sqlite 方言。
    if saas_db and saas_db.lower().startswith("sqlite"):
        saas_msg = (
            "SENTINEL_SAAS_DB_URL uses SQLite. Purpose: SaaS api+worker are separate "
            "processes sharing one DB file — they contend on the SQLite write lock "
            "(silent scan failures under load). Use PostgreSQL."
        )
        if is_production:
            errors.append(saas_msg)
        elif is_staging:
            warnings.append(f"[staging required] {saas_msg}")

    # Recommended vars: always warnings, only in production/staging
    if is_strict:
        for var, rules in PRODUCTION_RECOMMENDED.items():
            val = os.getenv(var, "").strip()
            problem = _check_var(var, val, rules)
            if problem:
                purpose = rules.get("purpose", "")
                warnings.append(
                    f"[{env} recommended] {problem}. Purpose: {purpose}" if purpose else problem
                )

    result = {
        "environment": env,
        "errors": errors,
        "warnings": warnings,
        "ok": len(errors) == 0,
    }

    # Log warnings (always)
    for w in warnings:
        logger.warning(f"[startup_validation] {w}")

    # Handle errors
    if errors:
        msg = (
            f"Startup validation FAILED in '{env}' environment ({len(errors)} error(s)):\n"
            + "\n".join(f"  - {e}" for e in errors)
            + "\n\nRefusing to start with insecure config. Generate strong secrets via:\n"
            + '  python -c "import secrets; print(secrets.token_urlsafe(64))"\n'
        )
        logger.error(msg)
        if raise_on_failure and is_production:
            raise StartupValidationError(msg)
    elif is_production:
        logger.info(
            f"[startup_validation] All {len(PRODUCTION_REQUIRED)} required secrets validated "
            f"for production. {len(warnings)} recommended-var warning(s)."
        )

    return result
