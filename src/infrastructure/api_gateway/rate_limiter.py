"""
API 速率限制中间件
基于租户订阅层级的滑动窗口限流
支持 Redis（生产）和内存（开发）两种后端
"""

import asyncio
import hashlib
import logging
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response


logger = logging.getLogger(__name__)


class RateLimitBackend(Enum):
    """限流后端类型"""

    MEMORY = "memory"
    REDIS = "redis"


@dataclass
class RateLimitConfig:
    """速率限制配置"""

    requests_per_minute: int = 60
    requests_per_hour: int = 1000
    burst_size: int = 10
    window_seconds: int = 60


@dataclass
class RateLimitResult:
    """限流检查结果"""

    allowed: bool
    remaining: int
    limit: int
    reset_at: float
    retry_after: Optional[int] = None


# 租户层级默认限流配置
TIER_LIMITS: Dict[str, RateLimitConfig] = {
    "free": RateLimitConfig(requests_per_minute=20, requests_per_hour=200, burst_size=5),
    "basic": RateLimitConfig(requests_per_minute=60, requests_per_hour=1000, burst_size=10),
    "professional": RateLimitConfig(requests_per_minute=300, requests_per_hour=5000, burst_size=30),
    "enterprise": RateLimitConfig(
        requests_per_minute=1200, requests_per_hour=20000, burst_size=100
    ),
    "custom": RateLimitConfig(requests_per_minute=9999, requests_per_hour=99999, burst_size=999),
}

# 不限流的路径
EXEMPT_PATHS = {
    "/health",
    "/healthz",
    "/ready",
    "/metrics",
    "/docs",
    "/redoc",
    "/openapi.json",
}


class MemoryRateLimiter:
    """基于内存的滑动窗口限流器（开发环境）"""

    def __init__(self) -> None:
        self._windows: Dict[str, list] = defaultdict(list)
        self._lock = asyncio.Lock()
        logger.info("MemoryRateLimiter initialized")

    async def check_rate_limit(self, key: str, config: RateLimitConfig) -> RateLimitResult:
        """
        检查速率限制

        Args:
            key: 客户端标识键
            config: 限流配置

        Returns:
            RateLimitResult: 限流检查结果
        """
        async with self._lock:
            now = time.time()
            window_start = now - config.window_seconds

            # 清理过期记录
            self._windows[key] = [t for t in self._windows[key] if t > window_start]

            current_count = len(self._windows[key])

            if current_count >= config.requests_per_minute:
                oldest = self._windows[key][0] if self._windows[key] else now
                reset_at = oldest + config.window_seconds
                retry_after = max(1, int(reset_at - now))
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    limit=config.requests_per_minute,
                    reset_at=reset_at,
                    retry_after=retry_after,
                )

            self._windows[key].append(now)
            return RateLimitResult(
                allowed=True,
                remaining=config.requests_per_minute - current_count - 1,
                limit=config.requests_per_minute,
                reset_at=now + config.window_seconds,
            )

    async def cleanup(self) -> None:
        """清理所有过期的窗口数据"""
        async with self._lock:
            now = time.time()
            expired_keys = []
            for key, timestamps in self._windows.items():
                self._windows[key] = [t for t in timestamps if t > now - 3600]
                if not self._windows[key]:
                    expired_keys.append(key)
            for key in expired_keys:
                del self._windows[key]

            if expired_keys:
                logger.debug(f"Cleaned up {len(expired_keys)} expired rate limit windows")


class RedisRateLimiter:
    """基于Redis的滑动窗口限流器（生产环境）"""

    def __init__(self, redis_url: str = "redis://localhost:6379/1") -> None:
        self._redis_url = redis_url
        self._redis = None
        logger.info(f"RedisRateLimiter initialized with URL: {redis_url}")

    async def _get_redis(self) -> None:
        """获取Redis连接（延迟初始化）"""
        if self._redis is None:
            try:
                import redis.asyncio as aioredis

                self._redis = aioredis.from_url(
                    self._redis_url, decode_responses=True, encoding="utf-8"
                )
                await self._redis.ping()
                logger.info("Redis connection established successfully")
            except ImportError:
                logger.warning(
                    "redis package not installed, rate limiter will not function properly"
                )
                return None
            except Exception as e:
                logger.error(f"Failed to connect to Redis: {e}")
                return None
        return self._redis

    async def check_rate_limit(self, key: str, config: RateLimitConfig) -> RateLimitResult:
        """
        检查速率限制（使用Redis有序集合实现滑动窗口）

        Args:
            key: 客户端标识键
            config: 限流配置

        Returns:
            RateLimitResult: 限流检查结果
        """
        redis = await self._get_redis()
        if redis is None:
            # Fallback: 如果Redis不可用，允许所有请求
            logger.warning("Redis unavailable, allowing request without rate limiting")
            return RateLimitResult(
                allowed=True,
                remaining=config.requests_per_minute,
                limit=config.requests_per_minute,
                reset_at=time.time() + 60,
            )

        now = time.time()
        window_key = f"ratelimit:{key}"
        window_start = now - config.window_seconds

        try:
            pipe = redis.pipeline()
            # 移除窗口外的记录
            pipe.zremrangebyscore(window_key, 0, window_start)
            # 计算当前窗口内的请求数
            pipe.zcard(window_key)
            # 添加当前请求
            pipe.zadd(window_key, {f"{now}:{id(key)}": now})
            # 设置过期时间
            pipe.expire(window_key, config.window_seconds + 10)

            results = await pipe.execute()
            current_count = results[1]

            if current_count >= config.requests_per_minute:
                # 获取最早的请求时间
                earliest = await redis.zrange(window_key, 0, 0, withscores=True)
                reset_at = (earliest[0][1] if earliest else now) + config.window_seconds
                retry_after = max(1, int(reset_at - now))

                # 移除刚才添加的记录（已超限）
                await redis.zremrangebyscore(window_key, now, now)

                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    limit=config.requests_per_minute,
                    reset_at=reset_at,
                    retry_after=retry_after,
                )

            return RateLimitResult(
                allowed=True,
                remaining=config.requests_per_minute - current_count - 1,
                limit=config.requests_per_minute,
                reset_at=now + config.window_seconds,
            )
        except Exception as e:
            logger.error(f"Redis rate limit check failed: {e}")
            # 失败时允许请求
            return RateLimitResult(
                allowed=True,
                remaining=config.requests_per_minute,
                limit=config.requests_per_minute,
                reset_at=time.time() + 60,
            )

    async def close(self) -> None:
        """关闭Redis连接"""
        if self._redis:
            await self._redis.close()
            logger.info("Redis connection closed")


def _extract_tenant_info(request: Request) -> tuple:
    """
    从请求中提取租户信息和API密钥

    Args:
        request: Starlette Request对象

    Returns:
        tuple: (tenant_id, tier, api_key)
    """
    # 1. 从Header提取API密钥
    api_key = request.headers.get("X-API-Key")
    if not api_key:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            api_key = auth_header[7:]

    # 2. 从Header提取租户信息
    tenant_id = request.headers.get("X-Tenant-ID")
    tier = request.headers.get("X-Tenant-Tier", "basic")

    # 3. 从请求状态提取（如果前面的中间件已经解析）
    if hasattr(request.state, "tenant_id"):
        tenant_id = str(request.state.tenant_id)
    if hasattr(request.state, "subscription_tier"):
        tier = request.state.subscription_tier

    return tenant_id, tier, api_key


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    FastAPI 速率限制中间件

    基于租户订阅层级实现滑动窗口限流
    支持Redis（生产）和内存（开发）两种后端

    Usage:
        app = FastAPI()
        app.add_middleware(
            RateLimitMiddleware,
            backend="memory",  # 或 "redis"
            redis_url="redis://localhost:6379/1",
            custom_key_func=None  # 可选的自定义键生成函数
        )
    """

    def __init__(
        self,
        app: Any,
        backend: str = "memory",
        redis_url: str = "redis://localhost:6379/1",
        custom_key_func: Optional[Callable] = None,
    ):
        super().__init__(app)

        if backend == "redis":
            self._limiter = RedisRateLimiter(redis_url)
        else:
            self._limiter = MemoryRateLimiter()

        self._custom_key_func = custom_key_func
        logger.info(f"RateLimitMiddleware initialized with {backend} backend")

    def _get_client_key(self, request: Request) -> str:
        """
        生成客户端标识键

        优先级:
        1. 自定义键函数
        2. 租户ID
        3. API密钥
        4. IP地址

        Args:
            request: Starlette Request对象

        Returns:
            str: 客户端标识键
        """
        if self._custom_key_func:
            return self._custom_key_func(request)

        tenant_id, _, api_key = _extract_tenant_info(request)

        # 优先使用租户ID
        if tenant_id:
            return f"tenant:{tenant_id}"

        # 其次使用API密钥
        if api_key:
            key_hash = hashlib.sha256(api_key.encode()).hexdigest()[:16]
            return f"apikey:{key_hash}"

        # 最后使用IP
        client_ip = request.client.host if request.client else "unknown"
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()
        return f"ip:{client_ip}"

    def _get_config(self, request: Request) -> RateLimitConfig:
        """
        根据租户层级获取限流配置

        Args:
            request: Starlette Request对象

        Returns:
            RateLimitConfig: 限流配置
        """
        _, tier, _ = _extract_tenant_info(request)
        config = TIER_LIMITS.get(tier.lower(), TIER_LIMITS["basic"])
        return config

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        """
        中间件主处理逻辑

        Args:
            request: Starlette Request对象
            call_next: 下一个中间件或路由处理器

        Returns:
            Response: HTTP响应
        """
        # 跳过豁免路径
        if request.url.path in EXEMPT_PATHS:
            return await call_next(request)

        # 跳过OPTIONS请求（CORS预检）
        if request.method == "OPTIONS":
            return await call_next(request)

        client_key = self._get_client_key(request)
        config = self._get_config(request)

        result = await self._limiter.check_rate_limit(client_key, config)

        if not result.allowed:
            logger.warning(
                f"Rate limit exceeded for {client_key}: {result.limit} requests per minute"
            )
            return JSONResponse(
                status_code=429,
                content={
                    "error": "rate_limit_exceeded",
                    "message": "Too many requests. Please try again later.",
                    "retry_after": result.retry_after,
                    "limit": result.limit,
                },
                headers={
                    "X-RateLimit-Limit": str(result.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(result.reset_at)),
                    "Retry-After": str(result.retry_after),
                },
            )

        # 执行请求
        response = await call_next(request)

        # 添加限流头
        response.headers["X-RateLimit-Limit"] = str(result.limit)
        response.headers["X-RateLimit-Remaining"] = str(result.remaining)
        response.headers["X-RateLimit-Reset"] = str(int(result.reset_at))

        return response


class APIKeyMiddleware(BaseHTTPMiddleware):
    """
    API密钥验证中间件

    验证请求中的API密钥并设置租户上下文
    支持两种API密钥格式:
    1. X-API-Key Header
    2. Authorization: Bearer <api_key> Header

    Usage:
        app = FastAPI()
        app.add_middleware(
            APIKeyMiddleware,
            verify_func=verify_api_key_function,  # 异步验证函数
            public_paths={'/api/v1/auth/login', '/health'}
        )
    """

    def __init__(
        self, app: Any, verify_func: Optional[Callable] = None, public_paths: Optional[set] = None
    ):
        super().__init__(app)
        self._verify_func = verify_func
        self._public_paths = public_paths or EXEMPT_PATHS | {
            "/api/v1/auth/login",
            "/api/v1/auth/register",
            "/api/v1/auth/refresh",
        }
        logger.info(f"APIKeyMiddleware initialized with {len(self._public_paths)} public paths")

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        """
        中间件主处理逻辑

        Args:
            request: Starlette Request对象
            call_next: 下一个中间件或路由处理器

        Returns:
            Response: HTTP响应
        """
        # 跳过公开路径
        if request.url.path in self._public_paths:
            return await call_next(request)

        if request.method == "OPTIONS":
            return await call_next(request)

        # 提取API密钥
        api_key = request.headers.get("X-API-Key")
        if not api_key:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[7:]
                # 区分JWT和API密钥（API密钥通常以sk_开头）
                if token.startswith("sk_"):
                    api_key = token

        if api_key and self._verify_func:
            try:
                tenant_info = await self._verify_func(api_key)
                if tenant_info:
                    request.state.tenant_id = tenant_info.get("tenant_id")
                    request.state.subscription_tier = tenant_info.get("tier", "basic")
                    request.state.api_key_permissions = tenant_info.get("permissions", {})
                    logger.debug(f"API key verified for tenant {request.state.tenant_id}")
                else:
                    logger.warning(f"Invalid API key attempted: {api_key[:8]}...")
                    return JSONResponse(
                        status_code=401,
                        content={
                            "error": "invalid_api_key",
                            "message": "Invalid or expired API key",
                        },
                    )
            except Exception as e:
                logger.error(f"API key verification error: {e}", exc_info=True)
                return JSONResponse(
                    status_code=500,
                    content={"error": "auth_error", "message": "Authentication service error"},
                )
        elif not api_key and request.url.path not in self._public_paths:
            # 如果需要API密钥但未提供（且不是公开路径）
            logger.warning(f"Missing API key for protected path: {request.url.path}")
            return JSONResponse(
                status_code=401,
                content={
                    "error": "missing_api_key",
                    "message": "API key required. Please provide X-API-Key header or Authorization: Bearer <key>",
                },
            )

        return await call_next(request)
