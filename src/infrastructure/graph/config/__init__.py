"""
配置模块
-------

提供各种系统组件的配置管理功能。
"""

from typing import Any

from .cache_config import CacheConfig


# 保持向后兼容性
def get_memory_cache_config() -> Any:
    """获取内存缓存配置，向后兼容"""
    config = CacheConfig()
    return {
        "max_size": config.memory_cache_max_size,
        "default_ttl": config.memory_cache_ttl,
        "policy_type": "LRU",
        "persistence_filepath": None,
    }


def get_redis_cache_config() -> Any:
    """获取Redis缓存配置，向后兼容"""
    config = CacheConfig()
    return {
        "redis_url": config.redis_url,
        "key_prefix": config.key_prefix,
        "default_ttl": config.default_ttl,
        "serializer": config.serializer_type,
        "invalidation_channel": config.invalidation_channel,
        "sync_on_start": config.sync_on_start,
        "connection_pool": config.connection_pool_kwargs,
    }


def is_redis_cache_enabled() -> Any:
    """检查Redis缓存是否启用，向后兼容"""
    config = CacheConfig()
    return config.enable_redis


__all__ = [
    "CacheConfig",
    "get_memory_cache_config",
    "get_redis_cache_config",
    "is_redis_cache_enabled",
]
