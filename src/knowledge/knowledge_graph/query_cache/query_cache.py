#!/usr/bin/env python3

"""
知识图谱查询缓存模块
------------------

提供高性能的查询缓存机制，用于优化知识图谱查询性能。
"""

import logging
import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .cache_entry import CacheEntry
from .cache_key import CacheKey
from .cache_persistence import CachePersistence, PicklePersistence
from .cache_policy import CachePolicy, LFUCachePolicy, LRUCachePolicy, TTLCachePolicy


logger = logging.getLogger(__name__)


class KnowledgeGraphQueryCache:
    """知识图谱查询缓存，提供高性能缓存机制"""

    def __init__(
        self,
        max_size: int = 100 * 1024 * 1024,  # 默认100MB
        default_ttl: int = 3600,  # 默认1小时
        policy_type: str = "lru",  # 默认LRU策略
        persistence_filepath: Optional[str] = None,
    ):
        """
        初始化缓存

        Args:
            max_size: 最大缓存大小（字节）
            default_ttl: 默认缓存生存时间（秒）
            policy_type: 缓存策略类型（"lru", "ttl", "lfu"）
            persistence_filepath: 缓存持久化文件路径，None则不持久化
        """
        self.max_size = max_size
        self.default_ttl = default_ttl
        self.current_size = 0

        # 创建缓存存储和锁
        self._cache: Dict[str, CacheEntry] = {}
        self._lock = threading.RLock()

        # 创建策略实例
        if policy_type == "lru":
            self._policy = LRUCachePolicy(max_size)
        elif policy_type == "ttl":
            self._policy = TTLCachePolicy(max_size, default_ttl)
        elif policy_type == "lfu":
            self._policy = LFUCachePolicy(max_size)
        else:
            logger.warning(f"未知缓存策略类型: {policy_type}，使用默认LRU策略")
            self._policy = LRUCachePolicy(max_size)

        # 初始化统计数据
        self._stats = {
            "hits": 0,
            "misses": 0,
            "evictions": 0,
            "invalidations": 0,
            "size_bytes": 0,
            "entries_count": 0,
            "created_at": time.time(),
            "last_cleanup": time.time(),
        }

        # 设置持久化
        self.persistence_filepath = persistence_filepath
        if persistence_filepath:
            self._persistence = PicklePersistence(persistence_filepath)
            # 尝试加载持久化数据
            self._load_from_persistence()
        else:
            self._persistence = None

    def get(self, key: str) -> Optional[Any]:
        """
        获取缓存项

        Args:
            key: 缓存键

        Returns:
            缓存的值，如果不存在或已过期则返回None
        """
        with self._lock:
            entry = self._cache.get(key)

            if entry is None:
                self._stats["misses"] += 1
                return None

            # 检查是否过期
            if entry.is_expired():
                self._remove_entry(key)
                self._stats["misses"] += 1
                return None

            # 更新访问信息
            entry.accessed()
            self._policy.on_access(key)

            self._stats["hits"] += 1
            return entry.value

    def put(
        self,
        key: str,
        value: Any,
        ttl: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        添加或更新缓存项

        Args:
            key: 缓存键
            value: 要缓存的值
            ttl: 生存时间（秒），None则使用默认值
            metadata: 元数据

        Returns:
            是否成功添加
        """
        with self._lock:
            try:
                # 如果键已存在，先移除
                if key in self._cache:
                    self._remove_entry(key)

                # 创建新的缓存项
                ttl = ttl if ttl is not None else self.default_ttl
                entry = CacheEntry(value, ttl=ttl, metadata=metadata)
                entry_size = entry.get_size()

                # 如果单个条目大于最大缓存大小，则拒绝缓存
                if entry_size > self.max_size:
                    logger.warning(
                        f"缓存项大小 ({entry_size} 字节) 超过最大缓存大小 ({self.max_size} 字节)"
                    )
                    return False

                # 如果添加此项会超过最大大小，进行淘汰
                while self.current_size + entry_size > self.max_size and self._cache:
                    self._evict_entries()

                # 添加到缓存
                self._cache[key] = entry
                self.current_size += entry_size
                self._policy.on_add(key, entry_size)

                # 更新统计
                self._stats["size_bytes"] = self.current_size
                self._stats["entries_count"] = len(self._cache)

                # 持久化
                self._persist_if_needed()

                return True
            except Exception as e:
                logger.error(f"添加缓存项时出错: {e}")
                return False

    def invalidate(self, key: str) -> bool:
        """
        使缓存项失效

        Args:
            key: 缓存键

        Returns:
            是否成功使项失效
        """
        with self._lock:
            if key in self._cache:
                self._remove_entry(key)
                self._stats["invalidations"] += 1
                return True
            return False

    def invalidate_pattern(self, pattern: str) -> int:
        """
        使匹配模式的所有缓存项失效

        Args:
            pattern: 键模式（前缀）

        Returns:
            失效的缓存项数量
        """
        with self._lock:
            count = 0
            keys_to_remove = [k for k in self._cache.keys() if k.startswith(pattern)]

            for key in keys_to_remove:
                self._remove_entry(key)
                count += 1

            self._stats["invalidations"] += count

            # 持久化
            if count > 0 and self._persistence:
                self._persistence.save(self._cache)

            return count

    def clear(self) -> None:
        """清空所有缓存项"""
        with self._lock:
            self._cache.clear()
            self.current_size = 0
            self._policy.clear()

            # 更新统计
            self._stats["size_bytes"] = 0
            self._stats["entries_count"] = 0
            self._stats["invalidations"] += 1
            self._stats["last_cleanup"] = time.time()

            # 持久化
            if self._persistence:
                self._persistence.save(self._cache)

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息字典
        """
        with self._lock:
            # 复制统计数据，添加一些计算值
            stats = dict(self._stats)

            # 计算命中率
            total_requests = stats["hits"] + stats["misses"]
            hit_rate = stats["hits"] / total_requests if total_requests > 0 else 0
            stats["hit_rate"] = hit_rate

            # 添加内存使用信息
            stats["memory_usage_pct"] = (
                (self.current_size / self.max_size) * 100 if self.max_size > 0 else 0
            )
            stats["size_mb"] = self.current_size / (1024 * 1024)
            stats["max_size_mb"] = self.max_size / (1024 * 1024)

            # 添加缓存时间信息
            stats["uptime_seconds"] = time.time() - stats["created_at"]
            stats["time_since_cleanup"] = time.time() - stats["last_cleanup"]

            # 添加策略信息
            stats["policy"] = self._policy.__class__.__name__

            return stats

    def _remove_entry(self, key: str) -> None:
        """
        从缓存中移除项

        Args:
            key: 缓存键
        """
        if key in self._cache:
            entry = self._cache[key]
            entry_size = entry.get_size()

            del self._cache[key]
            self.current_size -= entry_size
            self._policy.on_remove(key)

    def _evict_entries(self) -> int:
        """
        根据策略淘汰缓存项

        Returns:
            淘汰的项数
        """
        count = 0

        # 获取要淘汰的键
        evict_keys = self._policy.get_eviction_candidates(count=min(10, len(self._cache)))

        for key in evict_keys:
            if key in self._cache:
                self._remove_entry(key)
                count += 1
                self._stats["evictions"] += 1

        return count

    def _load_from_persistence(self) -> bool:
        """
        从持久化存储加载

        Returns:
            是否成功加载
        """
        if not self._persistence:
            return False

        try:
            loaded_cache = self._persistence.load()
            if loaded_cache:
                with self._lock:
                    # 清空当前缓存
                    self._cache.clear()
                    self.current_size = 0

                    # 添加加载的项
                    now = time.time()
                    for key, entry in loaded_cache.items():
                        # 检查是否过期
                        if entry.expiry_time and entry.expiry_time < now:
                            continue

                        # 添加到缓存
                        self._cache[key] = entry
                        self.current_size += entry.get_size()

                    # 重建策略状态
                    self._policy.rebuild(self._cache)

                    # 更新统计
                    self._stats["size_bytes"] = self.current_size
                    self._stats["entries_count"] = len(self._cache)
                    self._stats["last_cleanup"] = time.time()

                    logger.info(
                        f"从 {self.persistence_filepath} 加载了 {len(self._cache)} 个缓存项"
                    )
                    return True
        except Exception as e:
            logger.error(f"加载缓存时出错: {e}")

        return False

    def _persist_if_needed(self) -> None:
        """如果需要且可用，则执行持久化"""
        if self._persistence:
            # 可以实现批量或定时持久化策略
            # 这里使用简单的立即持久化
            self._persistence.save(self._cache)

    def cleanup_expired(self) -> int:
        """
        清理所有过期的缓存项

        Returns:
            清理的项数
        """
        with self._lock:
            count = 0
            now = time.time()

            # 找出所有过期的键
            expired_keys = [
                key
                for key, entry in self._cache.items()
                if entry.expiry_time and entry.expiry_time < now
            ]

            # 删除过期项
            for key in expired_keys:
                self._remove_entry(key)
                count += 1

            if count > 0:
                # 更新统计
                self._stats["size_bytes"] = self.current_size
                self._stats["entries_count"] = len(self._cache)
                self._stats["last_cleanup"] = time.time()

                # 持久化
                if self._persistence:
                    self._persistence.save(self._cache)

            return count
