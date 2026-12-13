"""
Redis二级缓存模块
--------------------

提供Redis二级缓存功能，结合内存缓存实现多级缓存策略，
用于提高知识图谱查询性能和分布式环境下的缓存一致性。
"""

import datetime
import hashlib
import json
import logging
import pickle
import sys
import threading
import time
from collections.abc import Callable
from functools import wraps
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import redis
from redis.exceptions import RedisError

# 导入现有的缓存系统组件
from src.knowledge.knowledge_graph.query_cache import CacheEntry, CacheKey, KnowledgeGraphQueryCache


logger = logging.getLogger(__name__)


class RedisSerializer:
    """Redis缓存数据序列化接口"""

    def serialize(self, data: Any) -> bytes:
        """
        序列化数据为字节序列

        Args:
            data: 要序列化的数据

        Returns:
            序列化后的字节序列
        """
        raise NotImplementedError()

    def deserialize(self, data: bytes) -> Any:
        """
        反序列化字节序列为数据

        Args:
            data: 要反序列化的字节序列

        Returns:
            反序列化后的数据
        """
        raise NotImplementedError()


class PickleRedisSerializer(RedisSerializer):
    """使用Pickle的Redis序列化器"""

    def serialize(self, data: Any) -> bytes:
        """
        使用Pickle序列化数据

        Args:
            data: 要序列化的数据

        Returns:
            序列化后的字节序列
        """
        return pickle.dumps(data)

    def deserialize(self, data: bytes) -> Any:
        """
        使用Pickle反序列化数据

        Args:
            data: 要反序列化的字节序列

        Returns:
            反序列化后的数据
        """
        if data is None:
            return None
        return pickle.loads(data)


class JSONRedisSerializer(RedisSerializer):
    """使用JSON的Redis序列化器"""

    def serialize(self, data: Any) -> bytes:
        """
        使用JSON序列化数据

        Args:
            data: 要序列化的数据

        Returns:
            序列化后的字节序列
        """
        return json.dumps(data).encode("utf-8")

    def deserialize(self, data: bytes) -> Any:
        """
        使用JSON反序列化数据

        Args:
            data: 要反序列化的字节序列

        Returns:
            反序列化后的数据
        """
        if data is None:
            return None
        return json.loads(data.decode("utf-8"))


class RedisCache:
    """Redis缓存管理器"""

    def __init__(
        self,
        redis_url: str,
        key_prefix: str = "kgcache:",
        serializer: Optional[RedisSerializer] = None,
        default_ttl: int = 3600,
        connection_pool_kwargs: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化Redis缓存

        Args:
            redis_url: Redis连接URL (e.g., "redis://localhost:6379/0")
            key_prefix: 缓存键前缀
            serializer: 序列化器，默认使用PickleRedisSerializer
            default_ttl: 默认生存时间（秒）
            connection_pool_kwargs: Redis连接池参数
        """
        self.key_prefix = key_prefix
        self.default_ttl = default_ttl
        self.serializer = serializer or PickleRedisSerializer()
        self.connection_pool_kwargs = connection_pool_kwargs or {}

        # 连接Redis
        try:
            self.redis = redis.from_url(redis_url, **self.connection_pool_kwargs)
            # 测试连接
            self.redis.ping()
            self.is_connected = True
            logger.info(f"已成功连接到Redis: {redis_url}")
        except RedisError as e:
            self.is_connected = False
            logger.error(f"连接Redis失败: {e}")

        # 统计数据
        self.hit_count = 0
        self.miss_count = 0

        # 线程锁，用于统计数据的更新
        self.lock = threading.RLock()

    def _format_key(self, key: str) -> str:
        """
        添加前缀格式化缓存键

        Args:
            key: 原始缓存键

        Returns:
            格式化后的缓存键
        """
        return f"{self.key_prefix}{key}"

    def get(self, key: str) -> Optional[Any]:
        """
        从Redis获取缓存数据

        Args:
            key: 缓存键

        Returns:
            缓存数据或None
        """
        if not self.is_connected:
            return None

        try:
            formatted_key = self._format_key(key)
            raw_data = self.redis.get(formatted_key)

            with self.lock:
                if raw_data is None:
                    self.miss_count += 1
                    return None

                self.hit_count += 1

            # 反序列化并返回数据
            return self.serializer.deserialize(raw_data)
        except RedisError as e:
            logger.error(f"从Redis获取数据失败, key={key}: {e}")
            return None

    def put(self, key: str, data: Any, ttl: Optional[int] = None) -> bool:
        """
        添加数据到Redis缓存

        Args:
            key: 缓存键
            data: 缓存数据
            ttl: 生存时间（秒），None表示使用默认值

        Returns:
            是否成功添加
        """
        if not self.is_connected:
            return False

        try:
            formatted_key = self._format_key(key)

            # 序列化数据
            serialized_data = self.serializer.serialize(data)

            # 计算过期时间
            expiry = ttl if ttl is not None else self.default_ttl

            # 存储数据
            if expiry > 0:
                self.redis.setex(formatted_key, expiry, serialized_data)
            else:
                self.redis.set(formatted_key, serialized_data)

            return True
        except RedisError as e:
            logger.error(f"添加数据到Redis失败, key={key}: {e}")
            return False

    def invalidate(self, key: str) -> bool:
        """
        使缓存条目失效

        Args:
            key: 缓存键

        Returns:
            是否成功使其失效
        """
        if not self.is_connected:
            return False

        try:
            formatted_key = self._format_key(key)
            result = self.redis.delete(formatted_key)
            return result > 0
        except RedisError as e:
            logger.error(f"从Redis删除数据失败, key={key}: {e}")
            return False

    def invalidate_pattern(self, pattern: str) -> int:
        """
        使匹配模式的缓存条目失效

        Args:
            pattern: 键模式（前缀）

        Returns:
            失效条目数
        """
        if not self.is_connected:
            return 0

        try:
            formatted_pattern = self._format_key(f"{pattern}*")
            keys = self.redis.keys(formatted_pattern)

            if not keys:
                return 0

            return self.redis.delete(*keys)
        except RedisError as e:
            logger.error(f"从Redis删除模式数据失败, pattern={pattern}: {e}")
            return 0

    def clear(self) -> bool:
        """
        清空所有前缀匹配的缓存

        Returns:
            是否成功清空
        """
        if not self.is_connected:
            return False

        try:
            # 查找所有匹配前缀的键
            pattern = f"{self.key_prefix}*"
            keys = self.redis.keys(pattern)

            if not keys:
                return True

            # 批量删除
            self.redis.delete(*keys)

            # 重置统计数据
            with self.lock:
                self.hit_count = 0
                self.miss_count = 0

            return True
        except RedisError as e:
            logger.error(f"清空Redis缓存失败: {e}")
            return False

    def has_key(self, key: str) -> bool:
        """
        检查键是否存在

        Args:
            key: 缓存键

        Returns:
            是否存在
        """
        if not self.is_connected:
            return False

        try:
            formatted_key = self._format_key(key)
            return self.redis.exists(formatted_key) > 0
        except RedisError as e:
            logger.error(f"检查Redis键失败, key={key}: {e}")
            return False

    def get_ttl(self, key: str) -> Optional[int]:
        """
        获取键的剩余生存时间

        Args:
            key: 缓存键

        Returns:
            剩余生存时间（秒）或None
        """
        if not self.is_connected:
            return None

        try:
            formatted_key = self._format_key(key)
            ttl = self.redis.ttl(formatted_key)
            return ttl if ttl > 0 else None
        except RedisError as e:
            logger.error(f"获取Redis键TTL失败, key={key}: {e}")
            return None

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息
        """
        if not self.is_connected:
            return {"connected": False, "hit_count": 0, "miss_count": 0, "hit_ratio": 0}

        try:
            # 获取当前数据库中键的数量
            key_count = len(self.redis.keys(f"{self.key_prefix}*"))

            with self.lock:
                total_requests = self.hit_count + self.miss_count
                hit_ratio = self.hit_count / total_requests if total_requests > 0 else 0

                stats = {
                    "connected": True,
                    "entries_count": key_count,
                    "hit_count": self.hit_count,
                    "miss_count": self.miss_count,
                    "hit_ratio": hit_ratio,
                }

            # 获取Redis服务器信息
            info = self.redis.info()
            if info:
                stats["redis_memory_used"] = info.get("used_memory", 0)
                stats["redis_memory_peak"] = info.get("used_memory_peak", 0)
                stats["redis_connected_clients"] = info.get("connected_clients", 0)

            return stats
        except RedisError as e:
            logger.error(f"获取Redis统计信息失败: {e}")
            return {
                "connected": True,
                "hit_count": self.hit_count,
                "miss_count": self.miss_count,
                "error": str(e),
            }

    def get_keys(self) -> List[str]:
        """
        获取所有缓存键

        Returns:
            缓存键列表
        """
        if not self.is_connected:
            return []

        try:
            pattern = f"{self.key_prefix}*"
            keys = self.redis.keys(pattern)

            # 移除前缀
            prefix_len = len(self.key_prefix)
            return [key.decode("utf-8")[prefix_len:] for key in keys]
        except RedisError as e:
            logger.error(f"获取Redis键列表失败: {e}")
            return []

    def publish_invalidation(self, channel: str, key: str) -> bool:
        """
        发布缓存失效消息

        Args:
            channel: 发布频道
            key: 要失效的缓存键

        Returns:
            是否成功发布
        """
        if not self.is_connected:
            return False

        try:
            message = json.dumps({"action": "invalidate", "key": key})
            recipients = self.redis.publish(channel, message)
            return recipients > 0
        except RedisError as e:
            logger.error(f"发布Redis消息失败, channel={channel}, key={key}: {e}")
            return False

    def subscribe_invalidation(self, channel: str, callback: Callable[[str], None]) -> bool:
        """
        订阅缓存失效消息

        Args:
            channel: 订阅频道
            callback: 收到消息时的回调函数

        Returns:
            是否成功订阅
        """
        if not self.is_connected:
            return False

        try:
            pubsub = self.redis.pubsub()
            pubsub.subscribe(**{channel: lambda message: self._handle_message(message, callback)})
            pubsub.run_in_thread(sleep_time=0.01)
            return True
        except RedisError as e:
            logger.error(f"订阅Redis频道失败, channel={channel}: {e}")
            return False

    def _handle_message(self, message: Dict[str, Any], callback: Callable[[str], None]) -> None:
        """
        处理Redis订阅消息

        Args:
            message: 消息数据
            callback: 回调函数
        """
        try:
            if message["type"] == "message":
                data = json.loads(message["data"].decode("utf-8"))
                if data.get("action") == "invalidate" and "key" in data:
                    callback(data["key"])
        except Exception as e:
            logger.error(f"处理Redis消息失败: {e}")


class TieredCache:
    """多级缓存管理器，结合内存缓存和Redis缓存"""

    def __init__(
        self,
        memory_cache: KnowledgeGraphQueryCache,
        redis_cache: Optional[RedisCache] = None,
        redis_url: Optional[str] = None,
        invalidation_channel: str = "kgcache_invalidation",
        sync_on_start: bool = True,
    ):
        """
        初始化多级缓存管理器

        Args:
            memory_cache: 内存缓存对象
            redis_cache: Redis缓存对象
            redis_url: Redis连接URL，如果未提供redis_cache则使用此URL创建
            invalidation_channel: 缓存失效通知频道
            sync_on_start: 是否在启动时同步缓存
        """
        self.memory_cache = memory_cache
        self.redis_cache = redis_cache
        self.invalidation_channel = invalidation_channel

        # 如果未提供Redis缓存但提供了URL，则创建一个
        if self.redis_cache is None and redis_url:
            self.redis_cache = RedisCache(redis_url=redis_url)

        # 标记是否启用二级缓存
        self.redis_enabled = self.redis_cache is not None and self.redis_cache.is_connected

        # 如果启用了Redis缓存，订阅失效消息
        if self.redis_enabled:
            self._setup_invalidation_subscription()

            # 如果需要在启动时同步缓存
            if sync_on_start:
                self._sync_from_redis()

        logger.info(f"初始化多级缓存系统, Redis缓存: {'启用' if self.redis_enabled else '禁用'}")

    def _setup_invalidation_subscription(self) -> None:
        """设置缓存失效订阅"""
        if not self.redis_enabled:
            return

        self.redis_cache.subscribe_invalidation(
            self.invalidation_channel, self._handle_invalidation_message
        )

    def _handle_invalidation_message(self, key: str) -> None:
        """
        处理缓存失效消息

        Args:
            key: 要失效的缓存键
        """
        # 只使本地内存缓存失效，不触发Redis操作
        self.memory_cache.invalidate(key)
        logger.debug(f"已通过Redis消息使本地缓存键失效: {key}")

    def _sync_from_redis(self) -> None:
        """从Redis同步缓存到内存"""
        if not self.redis_enabled:
            return

        try:
            # 获取Redis中的所有键
            redis_keys = self.redis_cache.get_keys()

            # 对于每个键，如果内存缓存中不存在，则从Redis加载
            for key in redis_keys:
                if not self.memory_cache.has_key(key):
                    data = self.redis_cache.get(key)
                    ttl = self.redis_cache.get_ttl(key)

                    if data is not None:
                        # 计算过期时间
                        expiry = None
                        if ttl is not None:
                            expiry = time.time() + ttl

                        # 添加到内存缓存
                        self.memory_cache.put(key, data, ttl=ttl)

            logger.info(f"从Redis同步了{len(redis_keys)}个缓存条目到内存")
        except Exception as e:
            logger.error(f"从Redis同步缓存失败: {e}")

    def get(self, key: str) -> Optional[Any]:
        """
        从多级缓存获取数据

        Args:
            key: 缓存键

        Returns:
            缓存数据或None
        """
        # 首先尝试从内存缓存获取
        data = self.memory_cache.get(key)
        if data is not None:
            return data

        # 如果内存缓存未命中，且启用了Redis，尝试从Redis获取
        if self.redis_enabled:
            data = self.redis_cache.get(key)
            if data is not None:
                # 获取剩余TTL
                ttl = self.redis_cache.get_ttl(key)

                # 添加到内存缓存
                self.memory_cache.put(key, data, ttl=ttl)
                return data

        return None

    def put(self, key: str, data: Any, ttl: Optional[int] = None) -> bool:
        """
        添加数据到多级缓存

        Args:
            key: 缓存键
            data: 缓存数据
            ttl: 生存时间（秒）

        Returns:
            是否成功添加
        """
        # 添加到内存缓存
        memory_result = self.memory_cache.put(key, data, ttl=ttl)

        # 如果启用了Redis，也添加到Redis
        redis_result = True
        if self.redis_enabled:
            redis_result = self.redis_cache.put(key, data, ttl=ttl)

        return memory_result and redis_result

    def invalidate(self, key: str) -> bool:
        """
        使缓存条目失效

        Args:
            key: 缓存键

        Returns:
            是否成功使其失效
        """
        # 使内存缓存失效
        memory_result = self.memory_cache.invalidate(key)

        # 如果启用了Redis，同时使Redis缓存失效
        redis_result = True
        if self.redis_enabled:
            redis_result = self.redis_cache.invalidate(key)

            # 发布失效消息，通知其他实例
            self.redis_cache.publish_invalidation(self.invalidation_channel, key)

        return memory_result or redis_result

    def invalidate_pattern(self, pattern: str) -> int:
        """
        使匹配模式的缓存条目失效

        Args:
            pattern: 键模式（前缀）

        Returns:
            失效条目数
        """
        # 使内存缓存失效
        memory_count = self.memory_cache.invalidate_pattern(pattern)

        # 如果启用了Redis，同时使Redis缓存失效
        redis_count = 0
        if self.redis_enabled:
            redis_count = self.redis_cache.invalidate_pattern(pattern)

            # 获取匹配的键并单独发布失效消息
            redis_keys = self.redis_cache.get_keys()
            matching_keys = [k for k in redis_keys if k.startswith(pattern)]

            for key in matching_keys:
                self.redis_cache.publish_invalidation(self.invalidation_channel, key)

        return max(memory_count, redis_count)

    def clear(self) -> None:
        """清空缓存"""
        # 清空内存缓存
        self.memory_cache.clear()

        # 如果启用了Redis，同时清空Redis缓存
        if self.redis_enabled:
            self.redis_cache.clear()

            # 发布清空消息
            self.redis_cache.publish_invalidation(self.invalidation_channel, "*")

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息
        """
        # 获取内存缓存统计
        memory_stats = self.memory_cache.get_stats()
        stats = {"memory_cache": memory_stats, "redis_enabled": self.redis_enabled}

        # 如果启用了Redis，同时获取Redis统计
        if self.redis_enabled:
            redis_stats = self.redis_cache.get_stats()
            stats["redis_cache"] = redis_stats

        return stats

    def has_key(self, key: str) -> bool:
        """
        检查键是否存在于任一缓存中

        Args:
            key: 缓存键

        Returns:
            是否存在
        """
        # 检查内存缓存
        if self.memory_cache.has_key(key):
            return True

        # 如果启用了Redis，同时检查Redis缓存
        if self.redis_enabled:
            return self.redis_cache.has_key(key)

        return False


def tiered_cached_query(
    tiered_cache: TieredCache, key_func: Callable, ttl: Optional[int] = None
) -> Callable:
    """
    多级缓存查询装饰器

    Args:
        tiered_cache: 多级缓存对象
        key_func: 缓存键生成函数
        ttl: 缓存生存时间（秒）

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 生成缓存键
            cache_key = key_func(*args, **kwargs)

            # 尝试从缓存获取
            cached_result = tiered_cache.get(cache_key)
            if cached_result is not None:
                return cached_result

            # 执行原函数
            result = func(*args, **kwargs)

            # 存入缓存
            tiered_cache.put(cache_key, result, ttl=ttl)

            return result

        return wrapper

    return decorator
