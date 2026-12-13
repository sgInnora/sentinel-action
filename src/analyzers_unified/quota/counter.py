#!/usr/bin/env python3

"""
额度计数服务模块 v0.3.8

实时计数与TTL重置，支持并发扣减。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Optional


logger = logging.getLogger("quota_management.counter")


@dataclass
class CounterSnapshot:
    """计数器快照"""

    user_id: str
    action: str
    count: int
    window_start: datetime
    window_end: datetime
    created_at: datetime = field(default_factory=datetime.now)


class QuotaCounter:
    """
    额度计数器

    支持:
    - 滑动窗口计数
    - TTL自动重置
    - 并发安全
    - 回调通知
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化计数器

        Args:
            config: 配置字典
                - window_size: 窗口大小(秒)
                - max_count: 最大计数
                - on_limit: 达到限制时的回调
        """
        self.config = config or {}
        self._window_size = self.config.get("window_size", 86400)  # 默认24小时
        self._max_count = self.config.get("max_count", 50)
        self._on_limit = self.config.get("on_limit")

        # 计数器存储: {user_id: {action: [timestamps]}}
        self._counters: Dict[str, Dict[str, list]] = {}
        self._lock = threading.RLock()

    def _get_window_start(self) -> float:
        """获取窗口起始时间戳"""
        return time.time() - self._window_size

    def _cleanup_old_entries(self, user_id: str, action: str) -> None:
        """清理过期记录"""
        window_start = self._get_window_start()

        if user_id not in self._counters or action not in self._counters[user_id]:
            # 确保有列表
            if user_id not in self._counters:
                self._counters[user_id] = {}
            self._counters[user_id][action] = []
            return

        timestamps = self._counters[user_id][action]

        # 过滤出窗口内的记录
        valid_timestamps = [ts for ts in timestamps if ts > window_start]

        # 始终保留列表（即使是空的）
        self._counters[user_id][action] = valid_timestamps

    def increment(self, user_id: str, action: str = "default", amount: int = 1) -> int:
        """
        增加计数

        Args:
            user_id: 用户ID
            action: 操作类型
            amount: 增加数量

        Returns:
            int: 当前窗口内计数
        """
        with self._lock:
            # 初始化用户计数器
            if user_id not in self._counters:
                self._counters[user_id] = {}

            if action not in self._counters[user_id]:
                self._counters[user_id][action] = []

            # 清理过期记录并确保列表存在
            self._cleanup_old_entries(user_id, action)

            # 确保列表存在
            if action not in self._counters[user_id]:
                self._counters[user_id][action] = []

            # 添加新时间戳
            now = time.time()
            for _ in range(amount):
                self._counters[user_id][action].append(now)

            current_count = len(self._counters[user_id][action])

            # 检查是否达到限制
            if current_count >= self._max_count and self._on_limit:
                try:
                    self._on_limit(user_id, action, current_count)
                except Exception as e:
                    logger.error(f"Limit callback error: {e}")

            logger.debug(
                f"Counter incremented: user={user_id}, action={action}, count={current_count}"
            )

            return current_count

    def get_count(self, user_id: str, action: str = "default") -> int:
        """
        获取当前计数

        Args:
            user_id: 用户ID
            action: 操作类型

        Returns:
            int: 当前窗口内计数
        """
        with self._lock:
            # 初始化空计数器
            if user_id not in self._counters:
                self._counters[user_id] = {}
            if action not in self._counters[user_id]:
                self._counters[user_id][action] = []

            # 清理过期记录
            self._cleanup_old_entries(user_id, action)

            return len(self._counters[user_id].get(action, []))

    def get_remaining(self, user_id: str, action: str = "default") -> int:
        """
        获取剩余可用次数

        Args:
            user_id: 用户ID
            action: 操作类型

        Returns:
            int: 剩余次数
        """
        current = self.get_count(user_id, action)
        return max(0, self._max_count - current)

    def is_allowed(self, user_id: str, action: str = "default") -> bool:
        """
        检查是否允许操作

        Args:
            user_id: 用户ID
            action: 操作类型

        Returns:
            bool: 是否允许
        """
        return self.get_count(user_id, action) < self._max_count

    def reset(self, user_id: str, action: Optional[str] = None) -> None:
        """
        重置计数器

        Args:
            user_id: 用户ID
            action: 操作类型 (None表示全部)
        """
        with self._lock:
            if user_id not in self._counters:
                return

            if action is None:
                # 重置用户所有计数器
                self._counters.pop(user_id, None)
                logger.info(f"Counter reset for user {user_id}")
            else:
                # 重置指定计数器
                self._counters[user_id].pop(action, None)
                logger.info(f"Counter reset for user {user_id}, action {action}")

    def get_snapshot(self, user_id: str, action: str = "default") -> CounterSnapshot:
        """
        获取计数器快照

        Args:
            user_id: 用户ID
            action: 操作类型

        Returns:
            CounterSnapshot: 快照
        """
        count = self.get_count(user_id, action)
        now = datetime.now()

        return CounterSnapshot(
            user_id=user_id,
            action=action,
            count=count,
            window_start=now - timedelta(seconds=self._window_size),
            window_end=now,
        )

    def get_all_counts(self, user_id: str) -> Dict[str, int]:
        """
        获取用户所有计数器

        Args:
            user_id: 用户ID

        Returns:
            Dict[str, int]: action -> count
        """
        with self._lock:
            if user_id not in self._counters:
                return {}

            result = {}
            for action in self._counters[user_id]:
                self._cleanup_old_entries(user_id, action)
                result[action] = len(self._counters[user_id].get(action, []))

            return result


class ConcurrentQuotaCounter(QuotaCounter):
    """
    并发安全计数器

    使用Redis-like的原子操作实现高并发支持
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(config)
        # 线程安全的计数器
        self._atomic_counters: Dict[str, threading.Lock] = {}

    def _get_atomic_lock(self, key: str) -> threading.Lock:
        """获取原子锁"""
        if key not in self._atomic_counters:
            self._atomic_counters[key] = threading.Lock()
        return self._atomic_counters[key]

    def increment_atomic(self, user_id: str, action: str = "default", amount: int = 1) -> int:
        """
        原子增加计数

        Args:
            user_id: 用户ID
            action: 操作类型
            amount: 增加数量

        Returns:
            int: 当前计数
        """
        key = f"{user_id}:{action}"
        lock = self._get_atomic_lock(key)

        with lock:
            return self.increment(user_id, action, amount)


# 便捷函数
def create_counter(config: Optional[Dict[str, Any]] = None) -> QuotaCounter:
    """创建计数器"""
    return QuotaCounter(config)


def create_concurrent_counter(config: Optional[Dict[str, Any]] = None) -> ConcurrentQuotaCounter:
    """创建并发计数器"""
    return ConcurrentQuotaCounter(config)


def check_and_increment(user_id: str, action: str = "default", limit: int = 50) -> tuple[bool, int]:
    """
    检查并增加计数便捷函数

    Returns:
        tuple[allowed, remaining]
    """
    counter = QuotaCounter({"max_count": limit})
    count = counter.increment(user_id, action)
    remaining = max(0, limit - count)
    return count <= limit, remaining
