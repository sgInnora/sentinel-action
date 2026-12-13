"""
Redis VSS Cache 模块
"""

from .cache import (
    CacheEntry,
    CacheKeyFormat,
    RedisCacheConfig,
    SentinelCache,
    get_redis_vss_cache,
    get_sentinel_cache,
)


__all__ = [
    "SentinelCache",
    "RedisCacheConfig",
    "CacheEntry",
    "CacheKeyFormat",
    "get_redis_vss_cache",
    "get_sentinel_cache",
    # 向后兼容
    "RedisVSSCache",
    "VSSConfig",
]
