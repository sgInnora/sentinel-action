"""API Key authentication + Redis rate limiting for SaaS API.

Key format: sk_live_<32 hex chars> (48 chars total)
Storage: SaasApiKey table (key_hash=SHA-256, key_prefix=first 12 chars)
Rate limit: Redis sliding window per tenant (graceful skip if Redis unavailable)
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import time
from datetime import UTC, datetime
from typing import Any, Optional

from fastapi import Header, HTTPException

from src.api.services.db_models import SaasApiKey
from src.api.services.saas_db import SessionLocal


logger = logging.getLogger(__name__)

# Rate limit config per plan
RATE_LIMITS: dict[str, tuple[int, int]] = {
    # plan: (max_requests, window_seconds)
    "free": (10, 60),
    "pro": (60, 60),
    "enterprise": (300, 60),
}

_redis = None


def _get_redis() -> Any:
    global _redis
    if _redis is None:
        try:
            import redis

            url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
            _redis = redis.from_url(url, decode_responses=True, socket_timeout=1)
            _redis.ping()
        except Exception:  # ratchet: broad-ok - redis probe failure degrades to no-cache, auth itself never depends on it
            _redis = False  # sentinel: tried and failed
    return _redis if _redis is not False else None


def hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()


def create_api_key(tenant_id: str, name: str = "default") -> dict:
    """Create a new API key. Returns the full key ONCE (not stored in cleartext)."""
    raw_key = f"sk_live_{secrets.token_hex(16)}"
    key_hash = hash_key(raw_key)
    key_prefix = raw_key[:12]

    db = SessionLocal()
    try:
        row = SaasApiKey(
            tenant_id=tenant_id,
            key_hash=key_hash,
            key_prefix=key_prefix,
            name=name,
            is_active=True,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return {
            "id": row.id,
            "key": raw_key,
            "key_prefix": key_prefix,
            "name": name,
            "created_at": row.created_at.isoformat() if row.created_at else "",
        }
    finally:
        db.close()


def verify_api_key(x_api_key: str = Header(alias="X-API-Key")) -> str:
    """FastAPI dependency: validate API key + enforce per-tenant rate limit, return tenant_id.

    Raises:
    - 401: API key missing or invalid (unknown key_hash)
    - 403: API key revoked (is_active=False)
    - 429: tenant has exceeded their plan's rate limit (Retry-After header set)
    - 503: rate-limit backend (Redis) unavailable in production (fail-closed). Set
           RATE_LIMIT_FAIL_OPEN=true env for emergency bypass.
    """
    if not x_api_key or not x_api_key.startswith("sk_live_"):
        raise HTTPException(status_code=401, detail="Missing or invalid API key")

    kh = hash_key(x_api_key)
    db = SessionLocal()
    try:
        row = db.query(SaasApiKey).filter(SaasApiKey.key_hash == kh).first()
        if not row:
            raise HTTPException(status_code=401, detail="Invalid API key")
        if not row.is_active:
            raise HTTPException(status_code=403, detail="API key revoked")

        # Explicit str() coerces SQLAlchemy Column[str] → str at instance access.
        # Long-term clean-up: migrate SaasApiKey/SaasQuota to Mapped[str] annotations.
        tenant_id = str(row.tenant_id)

        # === Rate limit enforcement (per tenant, plan-aware) ===
        # Look up tenant's plan from SaasQuota; default 'free' if no quota record exists.
        # Import lazily to avoid circular dependency (db_models imports SaasBase from saas_db,
        # and saas_auth is on the same dependency layer).
        from src.api.services.db_models import SaasQuota

        quota_row = db.query(SaasQuota).filter(SaasQuota.tenant_id == tenant_id).first()
        plan = str(quota_row.plan) if quota_row else "free"

        rl = check_rate_limit(tenant_id, plan)
        if rl is not None:
            reason = rl.get("reason", "rate_exceeded")
            # Distinguish "user exceeded their plan" (429) from "rate limiter broken" (503).
            # Stripe/clients should retry-after on both, but 503 signals server-side issue.
            status_code = 503 if reason.startswith("ratelimit_backend") else 429
            raise HTTPException(
                status_code=status_code,
                detail={
                    "error": reason,
                    "retry_after": rl.get("retry_after", 60),
                    "limit": rl.get("limit"),
                    "window": rl.get("window"),
                    "plan": plan,
                },
                headers={"Retry-After": str(rl.get("retry_after", 60))},
            )

        # Update last_used_at only on successful auth + rate-limit pass
        row.last_used_at = datetime.now(UTC)
        db.commit()
        return tenant_id
    finally:
        db.close()


def list_api_keys(tenant_id: str) -> list[dict]:
    db = SessionLocal()
    try:
        rows = (
            db.query(SaasApiKey)
            .filter(SaasApiKey.tenant_id == tenant_id, SaasApiKey.is_active.is_(True))
            .all()
        )
        return [
            {
                "id": r.id,
                "key_prefix": r.key_prefix,
                "name": r.name,
                "created_at": r.created_at.isoformat() if r.created_at else "",
                "last_used_at": r.last_used_at.isoformat() if r.last_used_at else None,
            }
            for r in rows
        ]
    finally:
        db.close()


def revoke_api_key(tenant_id: str, key_id: str) -> bool:
    db = SessionLocal()
    try:
        n = (
            db.query(SaasApiKey)
            .filter(SaasApiKey.id == key_id, SaasApiKey.tenant_id == tenant_id)
            .update({"is_active": False})
        )
        db.commit()
        return n > 0
    finally:
        db.close()


def rotate_api_key(tenant_id: str, key_id: str, name: str = "default") -> dict:
    """Rotate an API key: revoke the old key and create a new one atomically.

    【c448 新增】rotate 轮换功能（c446 核心功能缺口分析修正后唯一缺失项）。
    轮换语义: 旧密钥立即失效（is_active=False）+ 新密钥立即生效——
    原子性保障（同一事务内完成——失败则回滚——不会出现两把都失效或两把都有效的中间态）。

    Returns:
        新密钥信息 dict（含完整 key——仅此一次返回，不落盘明文）。
        若旧密钥不存在或不属于该租户 → 抛 KeyError。
    """
    db = SessionLocal()
    try:
        # 1. 查找旧密钥（验证归属 + 存在性）
        old = (
            db.query(SaasApiKey)
            .filter(
                SaasApiKey.id == key_id,
                SaasApiKey.tenant_id == tenant_id,
                SaasApiKey.is_active.is_(True),
            )
            .first()
        )
        if old is None:
            raise KeyError(f"API key {key_id} not found or not active for tenant {tenant_id}")

        # 2. 生成新密钥
        raw_key = f"sk_live_{secrets.token_hex(16)}"
        new_key_hash = hash_key(raw_key)
        new_key_prefix = raw_key[:12]

        # 3. 原子轮换: 旧密钥失效 + 新密钥创建（同一事务）
        old.is_active = False
        new_row = SaasApiKey(
            tenant_id=tenant_id,
            user_id=old.user_id,
            key_hash=new_key_hash,
            key_prefix=new_key_prefix,
            name=name,
            scopes=old.scopes,
            is_active=True,
        )
        db.add(new_row)
        db.commit()
        db.refresh(new_row)

        return {
            "id": new_row.id,
            "key": raw_key,
            "key_prefix": new_key_prefix,
            "name": name,
            "created_at": new_row.created_at.isoformat() if new_row.created_at else "",
            "rotated_from": key_id,
        }
    finally:
        db.close()


def check_rate_limit(tenant_id: str, plan: str = "free") -> Optional[dict]:
    """Check rate limit via Redis sliding window.

    Returns None if request is allowed, or dict with rate-limit details if blocked.
    Result dict shape: {retry_after, limit, window, reason}

    Failure modes (Redis unavailable or errors mid-operation):
    - Development: fail-open (return None, log warning) — keeps dev usable
    - Production: fail-CLOSED (return dict with reason='ratelimit_backend_*') — refuses
      requests when the rate limiter cannot guarantee correctness. Override via
      RATE_LIMIT_FAIL_OPEN=true env (emergency only — disables protection).
    """
    env = os.getenv("ENVIRONMENT", "development").lower()
    fail_open_override = os.getenv("RATE_LIMIT_FAIL_OPEN", "").lower() in {"1", "true", "yes"}

    def _backend_failure(reason: str) -> Optional[dict]:
        """Decide fail-open vs fail-closed when Redis is unreachable / errors."""
        if env == "production" and not fail_open_override:
            logger.error(
                f"[RateLimit] Redis unavailable for tenant {tenant_id} in production; "
                f"failing CLOSED ({reason}). Set RATE_LIMIT_FAIL_OPEN=true to override "
                f"(emergency only — disables rate limit protection)."
            )
            return {"retry_after": 30, "limit": 0, "window": 60, "reason": reason}
        logger.warning(
            f"[RateLimit] Redis unavailable for tenant {tenant_id}; failing open "
            f"(env={env}, fail_open_override={fail_open_override}, reason={reason})"
        )
        return None

    r = _get_redis()
    if not r:
        return _backend_failure("ratelimit_backend_unavailable")

    max_req, window = RATE_LIMITS.get(plan, RATE_LIMITS["free"])
    key = f"sentinel:ratelimit:{tenant_id}"
    now = time.time()

    try:
        pipe = r.pipeline()
        pipe.zremrangebyscore(key, 0, now - window)
        pipe.zcard(key)
        pipe.zadd(key, {str(now): now})
        pipe.expire(key, window)
        results = pipe.execute()
        current_count = results[1]

        if current_count >= max_req:
            oldest = r.zrange(key, 0, 0, withscores=True)
            retry_after = int(window - (now - oldest[0][1])) + 1 if oldest else window
            return {
                "retry_after": retry_after,
                "limit": max_req,
                "window": window,
                "reason": "rate_exceeded",
            }
        return None
    except Exception as e:  # ratchet: broad-ok - any redis failure routes through _backend_failure, which fails CLOSED in production
        logger.warning(f"[RateLimit] Redis error: {e}")
        return _backend_failure("ratelimit_backend_error")
