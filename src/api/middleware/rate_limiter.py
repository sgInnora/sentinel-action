"""
Redis速率限制中间件

基于Redis实现的API速率限制，支持：
- 租户级限流
- 端点级限流
- 标准速率限制响应头
- Redis不可用时graceful降级（放行请求）
"""

import hashlib
import logging
import time
from typing import Any, Optional

import redis.asyncio as aioredis
from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse


logger = logging.getLogger(__name__)


class RateLimiter:
    """基于Redis的速率限制器"""

    def __init__(
        self,
        redis_url: str = "redis://localhost:6380",
        default_limit: int = 100,
        default_window: int = 60,
    ):
        self.redis_url = redis_url
        self.default_limit = default_limit
        self.default_window = default_window
        self._redis: Optional[aioredis.Redis] = None

    async def get_redis(self) -> aioredis.Redis:
        """获取Redis连接"""
        if self._redis is None:
            self._redis = aioredis.from_url(self.redis_url)
        return self._redis

    async def close(self) -> None:
        """关闭Redis连接"""
        if self._redis:
            await self._redis.close()

    def _get_client_key(self, request: Request) -> str:
        """获取客户端唯一标识 (限流桶 key).

        安全: 绝不使用客户端可伪造的 X-Tenant-ID header — 否则攻击者可
        (a) 冒用任意 tenant_id 消耗他人配额, 或 (b) 轮换 header 值绕过自身限额.
        限流身份只能来自不可伪造的凭证: API Key (持有即证明) 或来源 IP.
        """
        # API Key 是 B2B 调用的真实凭证, 持有即身份, 无法伪造他人配额.
        # 用 SHA-256 摘要而非明文 key 作 Redis key, 避免凭证泄露到 Redis keyspace.
        api_key = request.headers.get("X-API-Key")
        if api_key:
            digest = hashlib.sha256(api_key.encode()).hexdigest()[:32]
            return f"rate_limit:api_key:{digest}"

        # 无 API Key 的请求 (匿名/公开端点) 按来源 IP 限流.
        client_ip = request.client.host if request.client else "unknown"
        return f"rate_limit:ip:{client_ip}"

    def _get_endpoint_key(self, request: Request) -> str:
        """获取端点标识"""
        return f"{request.method}:{request.url.path}"

    async def check_rate_limit(
        self, request: Request, limit: Optional[int] = None, window: Optional[int] = None
    ) -> tuple[bool, dict]:
        """
        检查速率限制

        Returns:
            (是否允许, 限流信息字典)
        """
        limit = limit or self.default_limit
        window = window or self.default_window

        now = int(time.time())
        reset_time = ((now // window) + 1) * window

        try:
            redis = await self.get_redis()

            client_key = self._get_client_key(request)
            endpoint_key = self._get_endpoint_key(request)

            # 组合key
            full_key = f"{client_key}:{endpoint_key}"

            # 使用滑动窗口计数器
            window_key = f"{full_key}:{now // window}"

            # 增加计数
            count = await redis.incr(window_key)

            # 设置过期时间
            if count == 1:
                await redis.expire(window_key, window)

        except (ConnectionError, OSError, Exception) as e:
            # Redis不可用时降级：放行请求，不限流
            logger.warning(f"Redis不可用，速率限制降级放行: {e}")
            return True, {
                "limit": limit,
                "remaining": limit,
                "reset": reset_time,
                "x_rate_limit_limit": str(limit),
                "x_rate_limit_remaining": str(limit),
                "x_rate_limit_reset": str(reset_time),
            }

        # 获取剩余允许次数
        remaining = max(0, limit - count)

        # 速率限制信息
        rate_limit_info = {
            "limit": limit,
            "remaining": remaining,
            "reset": reset_time,
            "x_rate_limit_limit": str(limit),
            "x_rate_limit_remaining": str(remaining),
            "x_rate_limit_reset": str(reset_time),
        }

        # 检查是否超限
        is_allowed = count <= limit

        return is_allowed, rate_limit_info


# 全局限流器实例
_rate_limiter: Optional[RateLimiter] = None


async def get_rate_limiter() -> RateLimiter:
    """获取全局限流器实例"""
    global _rate_limiter
    if _rate_limiter is None:
        import os

        redis_url = os.getenv("REDIS_URL", "redis://localhost:6380")
        _rate_limiter = RateLimiter(redis_url=redis_url)
    return _rate_limiter


async def rate_limit_middleware(request: Request, call_next: Any) -> Any:
    """速率限制中间件"""
    # 跳过健康检查和根路径
    if request.url.path in ["/", "/health", "/docs", "/openapi.json"]:
        return await call_next(request)

    limiter = await get_rate_limiter()

    # 检查速率限制
    is_allowed, rate_info = await limiter.check_rate_limit(request)

    # 超限时立即拒绝，不执行后续处理
    if not is_allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "error": "rate_limit_exceeded",
                "message": "请求频率超限，请稍后再试",
                "retry_after": rate_info["reset"] - int(time.time()),
            },
            headers={
                "Retry-After": str(rate_info["reset"] - int(time.time())),
                "X-RateLimit-Limit": rate_info["x_rate_limit_limit"],
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": rate_info["x_rate_limit_reset"],
            },
        )

    # 允许通过，添加速率限制响应头
    response = await call_next(request)
    response.headers["X-RateLimit-Limit"] = rate_info["x_rate_limit_limit"]
    response.headers["X-RateLimit-Remaining"] = rate_info["x_rate_limit_remaining"]
    response.headers["X-RateLimit-Reset"] = rate_info["x_rate_limit_reset"]

    return response
