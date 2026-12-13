#!/usr/bin/env python3

"""
缓存策略模块
----------

定义不同的缓存淘汰策略。
"""

import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from typing import Any, Dict, List, Set

from .cache_entry import CacheEntry


class CachePolicy(ABC):
    """缓存策略抽象基类"""

    def __init__(self, max_size: int) -> None:
        """
        初始化策略

        Args:
            max_size: 最大缓存大小（字节）
        """
        self.max_size = max_size

    @abstractmethod
    def on_access(self, key: str) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
        """
        pass

    @abstractmethod
    def on_add(self, key: str, size: int) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            size: 缓存项大小
        """
        pass

    @abstractmethod
    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        pass

    @abstractmethod
    def get_eviction_candidates(self, count: int = 1) -> List[str]:
        """
        获取应该淘汰的缓存项键

        Args:
            count: 淘汰数量

        Returns:
            应该淘汰的键列表
        """
        pass

    @abstractmethod
    def clear(self) -> None:
        """清空策略状态"""
        pass

    @abstractmethod
    def rebuild(self, cache: Dict[str, CacheEntry]) -> None:
        """
        从缓存重建策略状态

        Args:
            cache: 缓存字典
        """
        pass


class LRUCachePolicy(CachePolicy):
    """最近最少使用（LRU）策略"""

    def __init__(self, max_size: int) -> None:
        """
        初始化LRU策略

        Args:
            max_size: 最大缓存大小（字节）
        """
        super().__init__(max_size)
        self._access_order = OrderedDict()  # 按访问顺序排序的键

    def on_access(self, key: str) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
        """
        # 将键移到末尾（最近使用）
        if key in self._access_order:
            self._access_order.move_to_end(key)

    def on_add(self, key: str, size: int) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            size: 缓存项大小
        """
        # 添加到末尾
        self._access_order[key] = time.time()

    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        # 从访问顺序中移除
        self._access_order.pop(key, None)

    def get_eviction_candidates(self, count: int = 1) -> List[str]:
        """
        获取应该淘汰的缓存项键

        Args:
            count: 淘汰数量

        Returns:
            应该淘汰的键列表
        """
        # 返回最早使用的键
        return list(self._access_order.keys())[:count]

    def clear(self) -> None:
        """清空策略状态"""
        self._access_order.clear()

    def rebuild(self, cache: Dict[str, CacheEntry]) -> None:
        """
        从缓存重建策略状态

        Args:
            cache: 缓存字典
        """
        self.clear()

        # 按最后访问时间排序
        items = [(k, v.last_access_time) for k, v in cache.items()]
        items.sort(key=lambda x: x[1])

        # 重建访问顺序
        self._access_order = OrderedDict()
        for key, _ in items:
            self._access_order[key] = None


class TTLCachePolicy(CachePolicy):
    """生存时间（TTL）策略"""

    def __init__(self, max_size: int, default_ttl: int = 3600) -> None:
        """
        初始化TTL策略

        Args:
            max_size: 最大缓存大小（字节）
            default_ttl: 默认生存时间（秒）
        """
        super().__init__(max_size)
        self.default_ttl = default_ttl
        self._expiry_times = {}  # 键到过期时间的映射

    def on_access(self, key: str) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
        """
        # TTL策略不需要在访问时做任何事
        pass

    def on_add(self, key: str, size: int) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            size: 缓存项大小
        """
        # 设置过期时间
        self._expiry_times[key] = time.time() + self.default_ttl

    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        # 移除过期时间
        self._expiry_times.pop(key, None)

    def get_eviction_candidates(self, count: int = 1) -> List[str]:
        """
        获取应该淘汰的缓存项键

        Args:
            count: 淘汰数量

        Returns:
            应该淘汰的键列表
        """
        now = time.time()

        # 首先淘汰已过期的项
        expired_keys = [k for k, v in self._expiry_times.items() if v <= now]
        if expired_keys:
            return expired_keys[:count]

        # 如果没有过期项，按过期时间早的顺序淘汰
        sorted_keys = sorted(self._expiry_times.items(), key=lambda x: x[1])
        return [k for k, _ in sorted_keys[:count]]

    def clear(self) -> None:
        """清空策略状态"""
        self._expiry_times.clear()

    def rebuild(self, cache: Dict[str, CacheEntry]) -> None:
        """
        从缓存重建策略状态

        Args:
            cache: 缓存字典
        """
        self.clear()

        # 重建过期时间映射
        for key, entry in cache.items():
            if entry.expiry_time:
                self._expiry_times[key] = entry.expiry_time
            else:
                # 如果没有过期时间，使用默认TTL
                self._expiry_times[key] = time.time() + self.default_ttl


class LFUCachePolicy(CachePolicy):
    """最不经常使用（LFU）策略"""

    def __init__(self, max_size: int) -> None:
        """
        初始化LFU策略

        Args:
            max_size: 最大缓存大小（字节）
        """
        super().__init__(max_size)
        self._access_counts = {}  # 键到访问次数的映射
        self._access_times = {}  # 键到最后访问时间的映射

    def on_access(self, key: str) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
        """
        # 增加访问次数
        if key in self._access_counts:
            self._access_counts[key] += 1

        # 更新最后访问时间
        self._access_times[key] = time.time()

    def on_add(self, key: str, size: int) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            size: 缓存项大小
        """
        # 初始化访问计数
        self._access_counts[key] = 0
        self._access_times[key] = time.time()

    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        # 移除访问计数
        self._access_counts.pop(key, None)
        self._access_times.pop(key, None)

    def get_eviction_candidates(self, count: int = 1) -> List[str]:
        """
        获取应该淘汰的缓存项键

        Args:
            count: 淘汰数量

        Returns:
            应该淘汰的键列表
        """
        # 按访问次数排序，次数相同的按最后访问时间排序
        sorted_keys = sorted(
            self._access_counts.items(), key=lambda x: (x[1], self._access_times.get(x[0], 0))
        )

        return [k for k, _ in sorted_keys[:count]]

    def clear(self) -> None:
        """清空策略状态"""
        self._access_counts.clear()
        self._access_times.clear()

    def rebuild(self, cache: Dict[str, CacheEntry]) -> None:
        """
        从缓存重建策略状态

        Args:
            cache: 缓存字典
        """
        self.clear()

        # 重建访问计数和时间
        for key, entry in cache.items():
            self._access_counts[key] = entry.access_count
            self._access_times[key] = entry.last_access_time
