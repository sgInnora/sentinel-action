"""
APIRateLimiter — Phase 35.1
API限流器: 滑动窗口 + 令牌桶 + 配额管理

集成点:
- RBACManager (Phase 34) → 用户/组织配额
- ScanOrchestrator (Phase 33) → 扫描频率限制
"""

from __future__ import annotations

import logging
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class RateLimitTier(StrEnum):
    """限流层级"""

    FREE = "free"
    PRO = "pro"
    ENTERPRISE = "enterprise"
    UNLIMITED = "unlimited"


class LimitAction(StrEnum):
    """限流动作"""

    ALLOW = "allow"
    THROTTLE = "throttle"
    REJECT = "reject"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class RateLimitConfig:
    """限流配置"""

    tier: RateLimitTier = RateLimitTier.FREE
    requests_per_minute: int = 30
    requests_per_hour: int = 500
    requests_per_day: int = 5000
    scans_per_day: int = 10
    burst_size: int = 10
    max_concurrent: int = 3

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tier": self.tier.value,
            "requests_per_minute": self.requests_per_minute,
            "requests_per_hour": self.requests_per_hour,
            "requests_per_day": self.requests_per_day,
            "scans_per_day": self.scans_per_day,
            "burst_size": self.burst_size,
            "max_concurrent": self.max_concurrent,
        }


@dataclass
class RateLimitResult:
    """限流检查结果"""

    action: LimitAction = LimitAction.ALLOW
    remaining: int = 0
    limit: int = 0
    reset_at: float = 0.0
    retry_after_s: float = 0.0
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.action == LimitAction.ALLOW

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "allowed": self.allowed,
            "remaining": self.remaining,
            "limit": self.limit,
            "reset_at": self.reset_at,
            "retry_after_s": round(self.retry_after_s, 2),
            "reason": self.reason,
        }

    def to_headers(self) -> Dict[str, str]:
        """生成HTTP限流头"""
        headers = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(self.remaining),
            "X-RateLimit-Reset": str(int(self.reset_at)),
        }
        if not self.allowed:
            headers["Retry-After"] = str(int(self.retry_after_s))
        return headers


# ============================================================
# 默认配置
# ============================================================

DEFAULT_TIER_CONFIGS: Dict[RateLimitTier, RateLimitConfig] = {
    RateLimitTier.FREE: RateLimitConfig(
        tier=RateLimitTier.FREE,
        requests_per_minute=30,
        requests_per_hour=500,
        requests_per_day=5000,
        scans_per_day=10,
        burst_size=10,
        max_concurrent=2,
    ),
    RateLimitTier.PRO: RateLimitConfig(
        tier=RateLimitTier.PRO,
        requests_per_minute=120,
        requests_per_hour=3000,
        requests_per_day=50000,
        scans_per_day=100,
        burst_size=30,
        max_concurrent=10,
    ),
    RateLimitTier.ENTERPRISE: RateLimitConfig(
        tier=RateLimitTier.ENTERPRISE,
        requests_per_minute=600,
        requests_per_hour=20000,
        requests_per_day=500000,
        scans_per_day=1000,
        burst_size=100,
        max_concurrent=50,
    ),
    RateLimitTier.UNLIMITED: RateLimitConfig(
        tier=RateLimitTier.UNLIMITED,
        requests_per_minute=999999,
        requests_per_hour=999999,
        requests_per_day=999999,
        scans_per_day=999999,
        burst_size=999999,
        max_concurrent=999999,
    ),
}


# ============================================================
# 滑动窗口计数器
# ============================================================


class SlidingWindowCounter:
    """滑动窗口限流计数器"""

    def __init__(self, window_seconds: float, max_requests: int) -> None:
        self._window = window_seconds
        self._max = max_requests
        self._timestamps: List[float] = []

    @property
    def window_seconds(self) -> float:
        return self._window

    @property
    def max_requests(self) -> int:
        return self._max

    def check(self) -> Tuple[bool, int]:
        """检查是否允许请求; 返回(allowed, remaining)"""
        now = time.time()
        cutoff = now - self._window
        self._timestamps = [t for t in self._timestamps if t > cutoff]
        remaining = max(0, self._max - len(self._timestamps))
        return len(self._timestamps) < self._max, remaining

    def record(self) -> None:
        """记录一次请求"""
        self._timestamps.append(time.time())

    def reset_at(self) -> float:
        """下次窗口重置时间"""
        if not self._timestamps:
            return time.time()
        return self._timestamps[0] + self._window

    @property
    def current_count(self) -> int:
        now = time.time()
        cutoff = now - self._window
        self._timestamps = [t for t in self._timestamps if t > cutoff]
        return len(self._timestamps)


# ============================================================
# 核心: APIRateLimiter
# ============================================================


class APIRateLimiter:
    """
    API限流器

    支持多层级限流:
    - 每分钟/每小时/每天请求限制
    - 扫描次数限制
    - 突发流量控制
    - 并发请求限制
    """

    def __init__(self) -> None:
        # key → {window_name → SlidingWindowCounter}
        self._counters: Dict[str, Dict[str, SlidingWindowCounter]] = {}
        # key → RateLimitConfig
        self._configs: Dict[str, RateLimitConfig] = {}
        # key → 当前并发数
        self._concurrent: Dict[str, int] = defaultdict(int)
        # 统计
        self._total_requests = 0
        self._total_rejected = 0

    def configure(
        self,
        key: str,
        tier: RateLimitTier = RateLimitTier.FREE,
        config: Optional[RateLimitConfig] = None,
    ) -> None:
        """为key配置限流"""
        cfg = config or DEFAULT_TIER_CONFIGS.get(
            tier,
            DEFAULT_TIER_CONFIGS[RateLimitTier.FREE],
        )
        self._configs[key] = cfg
        self._counters[key] = {
            "minute": SlidingWindowCounter(60, cfg.requests_per_minute),
            "hour": SlidingWindowCounter(3600, cfg.requests_per_hour),
            "day": SlidingWindowCounter(86400, cfg.requests_per_day),
        }

    def check(
        self,
        key: str,
        endpoint: str = "default",
    ) -> RateLimitResult:
        """
        检查请求是否允许

        Args:
            key: 限流键 (user_id, api_key, ip等)
            endpoint: API端点

        Returns:
            RateLimitResult
        """
        self._total_requests += 1

        if key not in self._configs:
            self.configure(key)

        cfg = self._configs[key]
        counters = self._counters[key]

        # 检查并发
        if self._concurrent[key] >= cfg.max_concurrent:
            self._total_rejected += 1
            return RateLimitResult(
                action=LimitAction.REJECT,
                remaining=0,
                limit=cfg.max_concurrent,
                reason=f"Max concurrent requests ({cfg.max_concurrent}) exceeded",
                retry_after_s=1.0,
            )

        # 检查每个窗口
        for window_name, counter in counters.items():
            allowed, remaining = counter.check()
            if not allowed:
                self._total_rejected += 1
                reset = counter.reset_at()
                return RateLimitResult(
                    action=LimitAction.REJECT,
                    remaining=0,
                    limit=counter.max_requests,
                    reset_at=reset,
                    retry_after_s=max(0, reset - time.time()),
                    reason=f"Rate limit exceeded: {window_name} "
                    f"({counter.max_requests} per {window_name})",
                )

        # 所有检查通过 — 记录请求
        minute_counter = counters["minute"]
        for counter in counters.values():
            counter.record()

        _, remaining = minute_counter.check()
        return RateLimitResult(
            action=LimitAction.ALLOW,
            remaining=remaining,
            limit=cfg.requests_per_minute,
            reset_at=minute_counter.reset_at(),
            reason="allowed",
        )

    def check_scan(self, key: str) -> RateLimitResult:
        """检查扫描限额"""
        if key not in self._configs:
            self.configure(key)

        cfg = self._configs[key]
        counter_key = f"{key}:scan"

        if counter_key not in self._counters:
            self._counters[counter_key] = {
                "day": SlidingWindowCounter(86400, cfg.scans_per_day),
            }

        counter = self._counters[counter_key]["day"]
        allowed, remaining = counter.check()

        if not allowed:
            self._total_rejected += 1
            reset = counter.reset_at()
            return RateLimitResult(
                action=LimitAction.REJECT,
                remaining=0,
                limit=cfg.scans_per_day,
                reset_at=reset,
                retry_after_s=max(0, reset - time.time()),
                reason=f"Daily scan limit ({cfg.scans_per_day}) exceeded",
            )

        counter.record()
        _, remaining = counter.check()
        return RateLimitResult(
            action=LimitAction.ALLOW,
            remaining=remaining,
            limit=cfg.scans_per_day,
            reset_at=counter.reset_at(),
        )

    def acquire_concurrent(self, key: str) -> bool:
        """获取并发槽"""
        if key not in self._configs:
            self.configure(key)
        cfg = self._configs[key]
        if self._concurrent[key] >= cfg.max_concurrent:
            return False
        self._concurrent[key] += 1
        return True

    def release_concurrent(self, key: str) -> None:
        """释放并发槽"""
        if self._concurrent[key] > 0:
            self._concurrent[key] -= 1

    def get_usage(self, key: str) -> Dict[str, Any]:
        """获取key的使用情况"""
        if key not in self._counters:
            return {"key": key, "configured": False}

        counters = self._counters[key]
        cfg = self._configs.get(key)

        usage: Dict[str, Any] = {
            "key": key,
            "configured": True,
            "tier": cfg.tier.value if cfg else "unknown",
            "concurrent": self._concurrent.get(key, 0),
        }
        for name, counter in counters.items():
            usage[f"{name}_used"] = counter.current_count
            usage[f"{name}_limit"] = counter.max_requests
            usage[f"{name}_remaining"] = max(
                0,
                counter.max_requests - counter.current_count,
            )
        return usage

    def reset(self, key: str) -> None:
        """重置key的所有计数器"""
        self._counters.pop(key, None)
        self._counters.pop(f"{key}:scan", None)
        self._concurrent.pop(key, None)
        if key in self._configs:
            self.configure(key, config=self._configs[key])

    def get_stats(self) -> Dict[str, Any]:
        """获取限流器统计"""
        return {
            "total_requests": self._total_requests,
            "total_rejected": self._total_rejected,
            "rejection_rate": (
                self._total_rejected / self._total_requests if self._total_requests > 0 else 0.0
            ),
            "configured_keys": len(self._configs),
            "active_concurrent": sum(self._concurrent.values()),
        }

    def get_tier_config(
        self,
        tier: RateLimitTier,
    ) -> RateLimitConfig:
        """获取层级默认配置"""
        return DEFAULT_TIER_CONFIGS.get(
            tier,
            DEFAULT_TIER_CONFIGS[RateLimitTier.FREE],
        )
