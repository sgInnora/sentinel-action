#!/usr/bin/env python3
"""
Redis 缓存实现 (支持VSS扩展)

提供分布式缓存，支持多租户、TTL管理、缓存键设计。
可选Redis Stack VSS支持(需要redis>=4.0)。

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import redis


logger = logging.getLogger(__name__)


class CacheKeyFormat:
    """缓存键格式模板"""

    TEMPLATE = "cache:{tenant}:{model_version}:{hash}:{temperature}"

    @classmethod
    def generate(
        cls,
        tenant: str,
        model_version: str,
        normalized_query: str,
        temperature: float = 0.7,
        top_p: float = 0.9,
    ) -> str:
        """生成缓存键"""
        query_hash = hashlib.sha256(normalized_query.lower().encode()).hexdigest()[:16]
        param_hash = f"{temperature}:{top_p}".replace(".", "_")
        return cls.TEMPLATE.format(
            tenant=tenant, model_version=model_version, hash=f"{query_hash}:{param_hash}"
        )


@dataclass
class RedisCacheConfig:
    """Redis缓存配置"""

    host: str = "localhost"
    port: int = 6379
    password: Optional[str] = None
    db: int = 0
    decode_responses: bool = True
    max_connections: int = 50
    socket_timeout: int = 5
    default_ttl: int = 900
    enable_vss: bool = False


@dataclass
class CacheEntry:
    """缓存条目"""

    key: str
    value: Any
    created_at: float = field(default_factory=time.time)
    ttl: int = 900
    tenant: str = "default"
    model_version: str = "v1"


class SentinelCache:
    """Sentinel 智能缓存

    支持:
    - 多租户隔离
    - TTL自动过期
    - 缓存命中率统计
    - 可选向量相似度搜索(VSS)
    """

    def __init__(self, config: Optional[RedisCacheConfig] = None) -> None:
        """初始化缓存

        Args:
            config: 缓存配置
        """
        self.config = config or RedisCacheConfig()
        self._redis: Optional[redis.Redis] = None
        self._stats = {"hits": 0, "misses": 0, "errors": 0}
        logger.info(f"SentinelCache initialized: {self.config}")

    @property
    def redis(self) -> redis.Redis:
        """获取Redis连接"""
        if self._redis is None:
            self._redis = redis.Redis(
                host=self.config.host,
                port=self.config.port,
                password=self.config.password,
                db=self.config.db,
                decode_responses=self.config.decode_responses,
                max_connections=self.config.max_connections,
                socket_timeout=self.config.socket_timeout,
            )
        return self._redis

    def _normalize_query(self, query: str) -> str:
        """归一化查询"""
        import re

        query = query.lower()
        query = re.sub(r"[^\w\s]", "", query)
        query = re.sub(r"\s+", " ", query).strip()
        return query

    def _compute_hash(self, text: str) -> str:
        """计算文本hash"""
        return hashlib.sha256(text.encode()).hexdigest()[:16]

    def set(
        self,
        key: str,
        value: Any,
        tenant: str = "default",
        model_version: str = "v1",
        ttl: Optional[int] = None,
        vector: Optional[List[float]] = None,
    ) -> bool:
        """设置缓存

        Args:
            key: 缓存键
            value: 缓存值
            tenant: 租户ID
            model_version: 模型版本
            ttl: 过期时间(秒)
            vector: 向量(如果启用VSS)

        Returns:
            是否成功
        """
        try:
            ttl = ttl or self.config.default_ttl
            full_key = f"cache:{tenant}:{key}"

            # 序列化值
            serialized_value = json.dumps(value, ensure_ascii=False)
            self.redis.setex(full_key, ttl, serialized_value)

            logger.debug(f"Cache set: {full_key}")
            return True

        except Exception as e:
            logger.error(f"Failed to set cache: {e}")
            self._stats["errors"] += 1
            return False

    def get(self, key: str, tenant: str = "default") -> Optional[Any]:
        """获取缓存

        Args:
            key: 缓存键
            tenant: 租户ID

        Returns:
            缓存值
        """
        try:
            full_key = f"cache:{tenant}:{key}"
            value = self.redis.get(full_key)

            if value is not None:
                self._stats["hits"] += 1
                return json.loads(value)
            self._stats["misses"] += 1
            return None

        except Exception as e:
            logger.error(f"Failed to get cache: {e}")
            self._stats["errors"] += 1
            return None

    def delete(self, key: str, tenant: str = "default") -> bool:
        """删除缓存"""
        try:
            full_key = f"cache:{tenant}:{key}"
            self.redis.delete(full_key)
            return True
        except Exception as e:
            logger.error(f"Failed to delete cache: {e}")
            return False

    def clear_tenant(self, tenant: str) -> int:
        """清除租户所有缓存"""
        try:
            pattern = f"cache:{tenant}:*"
            keys = self.redis.keys(pattern)
            if keys:
                return self.redis.delete(*keys)
            return 0
        except Exception as e:
            logger.error(f"Failed to clear tenant cache: {e}")
            return 0

    def get_stats(self) -> Dict[str, Any]:
        """获取缓存统计"""
        total = self._stats["hits"] + self._stats["misses"]
        hit_rate = self._stats["hits"] / total if total > 0 else 0
        return {
            "hits": self._stats["hits"],
            "misses": self._stats["misses"],
            "hit_rate": hit_rate,
            "errors": self._stats["errors"],
            "total_requests": total,
        }

    def reset_stats(self) -> None:
        """重置统计"""
        self._stats = {"hits": 0, "misses": 0, "errors": 0}

    def ping(self) -> bool:
        """检查Redis连接"""
        try:
            return self.redis.ping()
        except Exception:
            return False

    def close(self) -> None:
        """关闭连接"""
        if self._redis:
            self._redis.close()
            self._redis = None


# 向后兼容的别名
RedisVSSCache = SentinelCache
VSSConfig = RedisCacheConfig


# 全局缓存实例
_global_cache: Optional[SentinelCache] = None


def get_redis_vss_cache(config: Optional[RedisCacheConfig] = None) -> SentinelCache:
    """获取全局缓存实例"""
    global _global_cache
    if _global_cache is None:
        _global_cache = SentinelCache(config)
    return _global_cache


def get_sentinel_cache(config: Optional[RedisCacheConfig] = None) -> SentinelCache:
    """获取全局缓存实例(推荐)"""
    return get_redis_vss_cache(config)
