#!/usr/bin/env python3

"""
缓存条目模块
----------

定义缓存条目类，用于存储缓存值和相关元数据。
"""

import pickle
import sys
import time
from typing import Any, Dict, Optional


class CacheEntry:
    """缓存条目，存储缓存值和元数据"""

    def __init__(
        self, value: Any, ttl: int = 3600, metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        初始化缓存条目

        Args:
            value: 缓存值
            ttl: 生存时间（秒）
            metadata: 元数据
        """
        self.value = value
        self.creation_time = time.time()
        self.last_access_time = self.creation_time
        self.access_count = 0
        self.metadata = metadata or {}

        # 计算过期时间
        self.expiry_time = self.creation_time + ttl if ttl > 0 else None

        # 缓存值的估计大小（字节）
        self._size = self._estimate_size(value)

    def accessed(self) -> None:
        """更新访问信息"""
        self.last_access_time = time.time()
        self.access_count += 1

    def is_expired(self) -> bool:
        """
        检查是否过期

        Returns:
            是否过期
        """
        if self.expiry_time is None:
            return False
        return time.time() > self.expiry_time

    def get_size(self) -> int:
        """
        获取条目大小（字节）

        Returns:
            条目大小
        """
        return self._size

    def get_age(self) -> float:
        """
        获取条目年龄（秒）

        Returns:
            条目年龄
        """
        return time.time() - self.creation_time

    def time_since_last_access(self) -> float:
        """
        获取上次访问后的时间（秒）

        Returns:
            上次访问后的时间
        """
        return time.time() - self.last_access_time

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        return {
            "value": self.value,
            "creation_time": self.creation_time,
            "last_access_time": self.last_access_time,
            "access_count": self.access_count,
            "expiry_time": self.expiry_time,
            "size": self._size,
            "metadata": self.metadata,
        }

    def _estimate_size(self, obj: Any) -> int:
        """
        估计对象大小（字节）

        Args:
            obj: 要估计大小的对象

        Returns:
            估计大小
        """
        try:
            # 尝试使用pickle序列化来估计大小
            return len(pickle.dumps(obj, protocol=pickle.HIGHEST_PROTOCOL))
        except Exception:
            # 如果对象不可序列化，使用sys.getsizeof估计
            try:
                return sys.getsizeof(obj)
            except Exception:
                # 如果都失败了，返回一个默认值
                return 1024  # 1KB
