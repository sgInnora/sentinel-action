"""
缓存配置模块
----------

定义缓存系统的配置参数，支持从环境变量读取配置，提供灵活的缓存设置选项。
"""

import logging
import os
from typing import Any, Dict, List, Optional, Union


# 配置日志
logger = logging.getLogger(__name__)


class CacheConfig:
    """缓存配置类"""

    def __init__(self) -> None:
        """初始化缓存配置"""
        # Redis配置
        self.enable_redis = self._get_bool_env("ENABLE_REDIS_CACHE", True)
        self.redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
        self.key_prefix = os.environ.get("REDIS_CACHE_PREFIX", "kgcache:")
        self.default_ttl = int(os.environ.get("REDIS_CACHE_TTL", "3600"))
        self.invalidation_channel = os.environ.get(
            "REDIS_INVALIDATION_CHANNEL", "kgcache_invalidation"
        )
        self.sync_on_start = self._get_bool_env("REDIS_SYNC_ON_START", True)
        self.serializer_type = os.environ.get("REDIS_SERIALIZER", "pickle")

        # 连接池配置
        self.connection_pool_kwargs = {
            "max_connections": int(os.environ.get("REDIS_MAX_CONNECTIONS", "10")),
            "socket_timeout": float(os.environ.get("REDIS_SOCKET_TIMEOUT", "5.0")),
            "socket_connect_timeout": float(os.environ.get("REDIS_CONNECT_TIMEOUT", "2.0")),
            "health_check_interval": int(os.environ.get("REDIS_HEALTH_CHECK_INTERVAL", "30")),
        }

        # 内存缓存配置
        self.memory_cache_max_size = int(os.environ.get("MEMORY_CACHE_MAX_SIZE", "10000"))
        self.memory_cache_ttl = int(os.environ.get("MEMORY_CACHE_TTL", "600"))

        # 缓存策略
        self.entity_type_mapping_ttl = int(os.environ.get("ENTITY_TYPE_MAPPING_TTL", "86400"))
        self.auto_invalidate_on_write = self._get_bool_env("AUTO_INVALIDATE_ON_WRITE", True)

        logger.info(f"缓存配置初始化，Redis: {'启用' if self.enable_redis else '禁用'}")

    def _get_bool_env(self, key: str, default: bool) -> bool:
        """
        从环境变量获取布尔值

        Args:
            key: 环境变量名
            default: 默认值

        Returns:
            布尔值
        """
        value = os.environ.get(key)
        if value is None:
            return default

        return value.lower() in ("true", "1", "yes", "on", "t")

    def to_dict(self) -> Dict[str, Any]:
        """
        将配置转换为字典

        Returns:
            配置字典
        """
        return {
            "enable_redis": self.enable_redis,
            "redis_url": self.redis_url,
            "key_prefix": self.key_prefix,
            "default_ttl": self.default_ttl,
            "invalidation_channel": self.invalidation_channel,
            "sync_on_start": self.sync_on_start,
            "serializer_type": self.serializer_type,
            "connection_pool_kwargs": self.connection_pool_kwargs,
            "memory_cache_max_size": self.memory_cache_max_size,
            "memory_cache_ttl": self.memory_cache_ttl,
            "entity_type_mapping_ttl": self.entity_type_mapping_ttl,
            "auto_invalidate_on_write": self.auto_invalidate_on_write,
        }

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "CacheConfig":
        """
        从字典创建配置对象

        Args:
            config_dict: 配置字典

        Returns:
            配置对象
        """
        config = cls()

        # 更新属性
        for key, value in config_dict.items():
            if hasattr(config, key):
                setattr(config, key, value)

        return config
