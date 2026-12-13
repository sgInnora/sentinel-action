"""
知识图谱查询缓存机制
-----------------

提供知识图谱查询的缓存系统，以减少重复计算，提高查询性能。
支持多种缓存策略、失效机制和性能监控。
"""

import datetime
import hashlib
import json
import logging
import os
import pickle
import sys
import threading
import time
from collections.abc import Callable
from functools import wraps
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


class CacheKey:
    """缓存键构建器，生成唯一标识符"""

    @staticmethod
    def from_query(query_type: str, params: Dict[str, Any]) -> str:
        """
        从查询参数构建缓存键

        Args:
            query_type: 查询类型
            params: 查询参数

        Returns:
            缓存键
        """
        # 根据查询类型和参数构建唯一键
        param_str = json.dumps(params, sort_keys=True)
        hash_key = hashlib.md5(f"{query_type}:{param_str}".encode()).hexdigest()  # nosec B324
        return f"{query_type}:{hash_key}"

    @staticmethod
    def from_path(source_id: str, target_id: str, max_depth: int) -> str:
        """
        从路径查询构建缓存键

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度

        Returns:
            缓存键
        """
        hash_key = hashlib.md5(f"{source_id}:{target_id}:{max_depth}".encode()).hexdigest()  # nosec B324
        return f"path:{hash_key}"

    @staticmethod
    def from_neighborhood(entity_id: str, depth: int, rel_types: Optional[List[str]]) -> str:
        """
        从邻域查询构建缓存键

        Args:
            entity_id: 实体ID
            depth: 深度
            rel_types: 关系类型列表

        Returns:
            缓存键
        """
        rel_types_str = ",".join(sorted(rel_types)) if rel_types else "all"
        hash_key = hashlib.md5(f"{entity_id}:{depth}:{rel_types_str}".encode()).hexdigest()  # nosec B324
        return f"neighborhood:{hash_key}"

    @staticmethod
    def from_cypher(query: str, params: Dict[str, Any]) -> str:
        """
        从Cypher查询构建缓存键

        Args:
            query: Cypher查询
            params: 查询参数

        Returns:
            缓存键
        """
        # 规范化查询字符串（删除多余空格）
        normalized_query = " ".join(query.split())
        param_str = json.dumps(params, sort_keys=True)
        hash_key = hashlib.md5(f"{normalized_query}:{param_str}".encode()).hexdigest()  # nosec B324
        return f"cypher:{hash_key}"


class CacheEntry:
    """缓存条目，存储缓存数据和元数据"""

    def __init__(
        self, data: Any, expiry: Optional[float] = None, metadata: Optional[Dict[str, Any]] = None
    ):
        """
        初始化缓存条目

        Args:
            data: 缓存数据
            expiry: 过期时间戳
            metadata: 元数据
        """
        self.data = data
        self.created_at = time.time()
        self.last_accessed = self.created_at
        self.access_count = 0
        self.expiry = expiry
        self.metadata = metadata or {}
        self.size = sys.getsizeof(pickle.dumps(data))

    def is_expired(self) -> bool:
        """
        检查是否已过期

        Returns:
            是否已过期
        """
        if self.expiry is None:
            return False
        return time.time() > self.expiry

    def touch(self) -> None:
        """更新访问时间和计数"""
        self.last_accessed = time.time()
        self.access_count += 1

    def get_age(self) -> float:
        """
        获取条目年龄（秒）

        Returns:
            条目年龄
        """
        return time.time() - self.created_at

    def get_idle_time(self) -> float:
        """
        获取闲置时间（秒）

        Returns:
            闲置时间
        """
        return time.time() - self.last_accessed

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            条目字典表示
        """
        return {
            "created_at": datetime.datetime.fromtimestamp(self.created_at).isoformat(),
            "last_accessed": datetime.datetime.fromtimestamp(self.last_accessed).isoformat(),
            "access_count": self.access_count,
            "expiry": (
                datetime.datetime.fromtimestamp(self.expiry).isoformat() if self.expiry else None
            ),
            "size_bytes": self.size,
            "metadata": self.metadata,
        }


class CachePolicy:
    """缓存策略基类"""

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        raise NotImplementedError()


class LRUCachePolicy(CachePolicy):
    """最近最少使用缓存策略"""

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        根据LRU策略确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        # 按最后访问时间排序
        sorted_entries = sorted(entries.items(), key=lambda x: x[1].last_accessed)

        # 计算当前缓存大小
        current_size = sum(entry.size for entry in entries.values())

        # 如果未超过最大大小，不淘汰
        if current_size <= max_size:
            return []

        # 否则淘汰最旧的条目，直到大小足够
        evict_keys = []
        for key, entry in sorted_entries:
            evict_keys.append(key)
            current_size -= entry.size
            if current_size <= max_size:
                break

        return evict_keys


class TTLCachePolicy(CachePolicy):
    """基于时间的缓存策略"""

    def __init__(self, ttl: int = 3600) -> None:
        """
        初始化TTL缓存策略

        Args:
            ttl: 生存时间（秒）
        """
        self.ttl = ttl

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        根据TTL策略确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        now = time.time()
        evict_keys = [key for key, entry in entries.items() if now - entry.created_at > self.ttl]

        # 如果TTL淘汰后仍超过大小限制，使用LRU策略
        if evict_keys:
            # 计算淘汰后的大小
            remaining_entries = {k: v for k, v in entries.items() if k not in evict_keys}
            remaining_size = sum(entry.size for entry in remaining_entries.values())

            # 如果仍超过限制
            if remaining_size > max_size:
                # 按最后访问时间排序
                sorted_entries = sorted(remaining_entries.items(), key=lambda x: x[1].last_accessed)

                # 淘汰最旧的条目，直到大小足够
                for key, entry in sorted_entries:
                    evict_keys.append(key)
                    remaining_size -= entry.size
                    if remaining_size <= max_size:
                        break

        return evict_keys


class LFUCachePolicy(CachePolicy):
    """最不经常使用缓存策略"""

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        根据LFU策略确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        # 按访问次数排序
        sorted_entries = sorted(entries.items(), key=lambda x: x[1].access_count)

        # 计算当前缓存大小
        current_size = sum(entry.size for entry in entries.values())

        # 如果未超过最大大小，不淘汰
        if current_size <= max_size:
            return []

        # 否则淘汰最不常用的条目，直到大小足够
        evict_keys = []
        for key, entry in sorted_entries:
            evict_keys.append(key)
            current_size -= entry.size
            if current_size <= max_size:
                break

        return evict_keys


class CachePersistence:
    """缓存持久化接口"""

    def save(self, cache_data: Dict[str, Any], filepath: str) -> bool:
        """
        保存缓存数据

        Args:
            cache_data: 缓存数据
            filepath: 文件路径

        Returns:
            是否成功保存
        """
        raise NotImplementedError()

    def load(self, filepath: str) -> Dict[str, Any]:
        """
        加载缓存数据

        Args:
            filepath: 文件路径

        Returns:
            缓存数据
        """
        raise NotImplementedError()


class PicklePersistence(CachePersistence):
    """使用Pickle的缓存持久化"""

    def save(self, cache_data: Dict[str, Any], filepath: str) -> bool:
        """
        保存缓存数据到Pickle文件

        Args:
            cache_data: 缓存数据
            filepath: 文件路径

        Returns:
            是否成功保存
        """
        try:
            with open(filepath, "wb") as f:
                pickle.dump(cache_data, f)
            return True
        except Exception as e:
            logger.error(f"保存缓存到{filepath}失败: {e}")
            return False

    def load(self, filepath: str) -> Dict[str, Any]:
        """
        从Pickle文件加载缓存数据

        Args:
            filepath: 文件路径

        Returns:
            缓存数据
        """
        try:
            if os.path.exists(filepath):
                with open(filepath, "rb") as f:
                    return pickle.load(f)
            return {}
        except Exception as e:
            logger.error(f"从{filepath}加载缓存失败: {e}")
            return {}


class KnowledgeGraphQueryCache:
    """知识图谱查询缓存系统"""

    def __init__(
        self,
        max_size: int = 100 * 1024 * 1024,  # 默认100MB
        default_ttl: int = 3600,  # 默认1小时
        policy_type: str = "lru",
        persistence_filepath: Optional[str] = None,
    ):
        """
        初始化查询缓存

        Args:
            max_size: 最大缓存大小（字节）
            default_ttl: 默认生存时间（秒）
            policy_type: 缓存策略类型，可选："lru", "ttl", "lfu"
            persistence_filepath: 持久化文件路径
        """
        self.max_size = max_size
        self.default_ttl = default_ttl
        self.entries: Dict[str, CacheEntry] = {}
        self.current_size = 0
        self.hit_count = 0
        self.miss_count = 0
        self.lock = threading.RLock()

        # 设置缓存策略
        if policy_type == "lru":
            self.policy = LRUCachePolicy()
        elif policy_type == "ttl":
            self.policy = TTLCachePolicy(default_ttl)
        elif policy_type == "lfu":
            self.policy = LFUCachePolicy()
        else:
            logger.warning(f"未知的缓存策略类型: {policy_type}，使用默认的LRU")
            self.policy = LRUCachePolicy()

        # 设置持久化
        self.persistence = PicklePersistence()
        self.persistence_filepath = persistence_filepath

        # 如果指定了持久化文件，尝试加载
        if persistence_filepath:
            self._load_cache()

        logger.info(
            f"初始化知识图谱查询缓存系统，策略: {policy_type}, 最大大小: {max_size / (1024 * 1024):.2f}MB"
        )

    def _load_cache(self) -> None:
        """从持久化文件加载缓存"""
        if not self.persistence_filepath:
            return

        try:
            cached_data = self.persistence.load(self.persistence_filepath)

            with self.lock:
                # 清空当前缓存
                self.entries = {}
                self.current_size = 0

                # 加载缓存条目
                for key, entry_data in cached_data.items():
                    # 检查是否已过期
                    if entry_data.get("expiry") and time.time() > entry_data["expiry"]:
                        continue

                    self.entries[key] = CacheEntry(
                        data=entry_data["data"],
                        expiry=entry_data.get("expiry"),
                        metadata=entry_data.get("metadata", {}),
                    )
                    self.current_size += self.entries[key].size

                # 如果加载后超过最大大小，执行清理
                self._enforce_size_limit()

            logger.info(f"从{self.persistence_filepath}加载了{len(self.entries)}个缓存条目")
        except Exception as e:
            logger.error(f"加载缓存失败: {e}")

    def _save_cache(self) -> None:
        """保存缓存到持久化文件"""
        if not self.persistence_filepath:
            return

        try:
            # 准备要保存的数据
            cache_data = {}

            with self.lock:
                for key, entry in self.entries.items():
                    # 不保存已过期的条目
                    if entry.is_expired():
                        continue

                    cache_data[key] = {
                        "data": entry.data,
                        "expiry": entry.expiry,
                        "metadata": entry.metadata,
                    }

            # 保存数据
            self.persistence.save(cache_data, self.persistence_filepath)
            logger.info(f"保存了{len(cache_data)}个缓存条目到{self.persistence_filepath}")
        except Exception as e:
            logger.error(f"保存缓存失败: {e}")

    def get(self, key: str) -> Optional[Any]:
        """
        获取缓存数据

        Args:
            key: 缓存键

        Returns:
            缓存数据或None
        """
        with self.lock:
            entry = self.entries.get(key)

            # 如果不存在或已过期
            if not entry or entry.is_expired():
                self.miss_count += 1

                # 如果过期，删除
                if entry and entry.is_expired():
                    self._remove_entry(key)

                return None

            # 更新访问统计
            entry.touch()
            self.hit_count += 1

            return entry.data

    def put(
        self,
        key: str,
        data: Any,
        ttl: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        添加缓存数据

        Args:
            key: 缓存键
            data: 缓存数据
            ttl: 生存时间（秒），None表示使用默认值
            metadata: 元数据

        Returns:
            是否成功添加
        """
        with self.lock:
            # 计算过期时间
            expiry = None
            if ttl is not None:
                expiry = time.time() + ttl
            elif self.default_ttl:
                expiry = time.time() + self.default_ttl

            # 创建缓存条目
            new_entry = CacheEntry(data, expiry, metadata)

            # 如果已存在，更新后返回
            if key in self.entries:
                old_size = self.entries[key].size
                self.current_size = self.current_size - old_size + new_entry.size
                self.entries[key] = new_entry

                # 大小变化过大时触发持久化
                if abs(new_entry.size - old_size) > 1024 * 1024:  # 大小变化超过1MB
                    self._save_cache()

                return True

            # 添加新条目
            self.entries[key] = new_entry
            self.current_size += new_entry.size

            # 检查是否超过大小限制
            self._enforce_size_limit()

            # 新增条目时触发持久化
            self._save_cache()

            return True

    def _enforce_size_limit(self) -> None:
        """强制执行大小限制"""
        # 首先，移除所有过期条目
        expired_keys = [key for key, entry in self.entries.items() if entry.is_expired()]

        for key in expired_keys:
            self._remove_entry(key)

        # 如果仍超过限制，使用策略淘汰
        if self.current_size > self.max_size:
            evict_keys = self.policy.should_evict(self.entries, self.max_size)

            for key in evict_keys:
                self._remove_entry(key)

    def _remove_entry(self, key: str) -> None:
        """
        移除缓存条目

        Args:
            key: 缓存键
        """
        if key in self.entries:
            self.current_size -= self.entries[key].size
            del self.entries[key]

    def invalidate(self, key: str) -> bool:
        """
        使缓存条目失效

        Args:
            key: 缓存键

        Returns:
            是否成功使其失效
        """
        with self.lock:
            if key in self.entries:
                self._remove_entry(key)
                return True
            return False

    def invalidate_pattern(self, pattern: str) -> int:
        """
        使匹配模式的缓存条目失效

        Args:
            pattern: 键模式（前缀）

        Returns:
            失效条目数
        """
        with self.lock:
            keys_to_remove = [key for key in self.entries.keys() if key.startswith(pattern)]

            for key in keys_to_remove:
                self._remove_entry(key)

            return len(keys_to_remove)

    def clear(self) -> None:
        """清空缓存"""
        with self.lock:
            self.entries = {}
            self.current_size = 0
            self.hit_count = 0
            self.miss_count = 0

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息
        """
        with self.lock:
            total_requests = self.hit_count + self.miss_count
            hit_ratio = self.hit_count / total_requests if total_requests > 0 else 0

            expired_count = sum(1 for entry in self.entries.values() if entry.is_expired())

            return {
                "entries_count": len(self.entries),
                "current_size_bytes": self.current_size,
                "max_size_bytes": self.max_size,
                "usage_ratio": self.current_size / self.max_size if self.max_size > 0 else 0,
                "hit_count": self.hit_count,
                "miss_count": self.miss_count,
                "hit_ratio": hit_ratio,
                "expired_entries": expired_count,
            }

    def get_keys(self) -> List[str]:
        """
        获取所有缓存键

        Returns:
            缓存键列表
        """
        with self.lock:
            return list(self.entries.keys())

    def get_entry_info(self, key: str) -> Optional[Dict[str, Any]]:
        """
        获取缓存条目信息

        Args:
            key: 缓存键

        Returns:
            条目信息或None
        """
        with self.lock:
            entry = self.entries.get(key)
            if not entry:
                return None

            return entry.to_dict()

    def has_key(self, key: str) -> bool:
        """
        检查键是否存在且未过期

        Args:
            key: 缓存键

        Returns:
            是否存在且未过期
        """
        with self.lock:
            entry = self.entries.get(key)
            return entry is not None and not entry.is_expired()


def cached_query(cache: KnowledgeGraphQueryCache, key_func: Callable) -> Callable:
    """
    查询缓存装饰器

    Args:
        cache: 缓存对象
        key_func: 缓存键生成函数

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 生成缓存键
            cache_key = key_func(*args, **kwargs)

            # 尝试从缓存获取
            cached_result = cache.get(cache_key)
            if cached_result is not None:
                return cached_result

            # 执行原函数
            result = func(*args, **kwargs)

            # 存入缓存
            cache.put(cache_key, result)

            return result

        return wrapper

    return decorator
