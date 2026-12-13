#!/usr/bin/env python3
"""
自适应重试模块

提供自适应重试管理器和装饰器，根据错误类型、历史成功率、网络状况等动态调整重试策略。

作者: Claude
日期: 2025-04-15
"""

import asyncio
import functools
import logging
import random
import time
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Type, Union

from .strategies import BackoffStrategy, ExponentialBackoffStrategy


# 配置日志
logger = logging.getLogger("AdaptiveRetry")


class ErrorProfile:
    """错误概况分析类，用于跟踪和分析错误模式"""

    def __init__(self, max_history: int = 100) -> None:
        """
        初始化错误概况对象

        Args:
            max_history: 保留的历史错误记录数量
        """
        self.error_counts = defaultdict(int)  # 按类型统计错误次数
        self.error_history = deque(maxlen=max_history)  # 错误历史记录
        self.total_retries = 0  # 总重试次数
        self.successful_retries = 0  # 成功的重试次数
        self.last_errors = {}  # 最近一次错误

    def record_error(self, error: Exception, retry_count: int, timestamp: float = None) -> None:
        """
        记录错误

        Args:
            error: 发生的异常
            retry_count: 重试次数
            timestamp: 时间戳，默认为当前时间
        """
        if timestamp is None:
            timestamp = time.time()

        error_type = type(error).__name__
        self.error_counts[error_type] += 1
        self.error_history.append(
            {
                "type": error_type,
                "message": str(error),
                "retry_count": retry_count,
                "timestamp": timestamp,
            }
        )
        self.last_errors[error_type] = {
            "message": str(error),
            "retry_count": retry_count,
            "timestamp": timestamp,
        }
        self.total_retries += 1

    def record_success(self, retry_count: int, timestamp: float = None) -> None:
        """
        记录成功

        Args:
            retry_count: 重试次数
            timestamp: 时间戳，默认为当前时间
        """
        if timestamp is None:
            timestamp = time.time()

        self.successful_retries += 1
        self.error_history.append(
            {
                "type": "Success",
                "message": "Succeeded after retries",
                "retry_count": retry_count,
                "timestamp": timestamp,
            }
        )
        self.total_retries += 1

    def get_success_rate(self) -> float:
        """
        获取重试成功率

        Returns:
            成功率（0-1）
        """
        if self.total_retries == 0:
            return 1.0
        return self.successful_retries / self.total_retries

    def get_most_common_errors(self, limit: int = 5) -> List[Tuple[str, int]]:
        """
        获取最常见的错误类型

        Args:
            limit: 返回的错误类型数量

        Returns:
            (错误类型, 次数) 元组列表
        """
        return sorted(self.error_counts.items(), key=lambda x: x[1], reverse=True)[:limit]

    def get_error_frequency(self, error_type: str, window_seconds: float = 3600) -> int:
        """
        获取特定时间窗口内特定类型错误的频率

        Args:
            error_type: 错误类型
            window_seconds: 时间窗口（秒）

        Returns:
            错误次数
        """
        now = time.time()
        return sum(
            1
            for e in self.error_history
            if e["type"] == error_type and now - e["timestamp"] <= window_seconds
        )

    def is_persistent_error(
        self, error_type: str, min_count: int = 3, window_seconds: float = 300
    ) -> bool:
        """
        检查是否为持续性错误

        Args:
            error_type: 错误类型
            min_count: 最小出现次数
            window_seconds: 时间窗口（秒）

        Returns:
            是否为持续性错误
        """
        return self.get_error_frequency(error_type, window_seconds) >= min_count

    def get_retry_statistics(self) -> Dict[str, Any]:
        """
        获取重试统计信息

        Returns:
            包含统计信息的字典
        """
        if not self.error_history:
            return {
                "retry_count": 0,
                "success_rate": 1.0,
                "error_types": [],
                "persistence_score": 0.0,
            }

        # 计算平均重试次数
        retry_counts = [e["retry_count"] for e in self.error_history]
        avg_retry_count = sum(retry_counts) / len(retry_counts) if retry_counts else 0

        # 计算错误类型占比
        error_type_counts = defaultdict(int)
        for e in self.error_history:
            if e["type"] != "Success":
                error_type_counts[e["type"]] += 1

        error_types = [
            {
                "type": error_type,
                "count": count,
                "percentage": (count / self.total_retries) * 100 if self.total_retries else 0,
            }
            for error_type, count in error_type_counts.items()
        ]

        # 计算错误持续性得分 (0-1)
        now = time.time()
        recent_errors = [
            e for e in self.error_history if e["type"] != "Success" and now - e["timestamp"] <= 3600
        ]

        if not recent_errors:
            persistence_score = 0.0
        else:
            error_timespan = max(e["timestamp"] for e in recent_errors) - min(
                e["timestamp"] for e in recent_errors
            )
            error_density = len(recent_errors) / (error_timespan if error_timespan > 0 else 1)
            persistence_score = min(1.0, error_density / 10)  # 标准化到0-1范围

        return {
            "retry_count": len(self.error_history),
            "success_rate": self.get_success_rate(),
            "avg_retry_count": avg_retry_count,
            "error_types": error_types,
            "persistence_score": persistence_score,
        }


class AdaptiveRetryManager:
    """自适应重试管理器"""

    def __init__(
        self,
        default_strategy: Optional[BackoffStrategy] = None,
        max_retries: int = 3,
        error_profiles: Optional[Dict[str, ErrorProfile]] = None,
    ):
        """
        初始化自适应重试管理器

        Args:
            default_strategy: 默认退避策略
            max_retries: 默认最大重试次数
            error_profiles: 按操作名称索引的错误概况字典
        """
        self.default_strategy = default_strategy or ExponentialBackoffStrategy()
        self.max_retries = max_retries
        self.error_profiles = error_profiles or {}
        self.operation_stats = defaultdict(dict)  # 操作统计信息
        self.global_stats = {
            "total_calls": 0,
            "successful_calls": 0,
            "failed_calls": 0,
            "retried_calls": 0,
            "total_retry_count": 0,
        }

    def get_error_profile(self, operation_name: str) -> ErrorProfile:
        """
        获取或创建操作的错误概况

        Args:
            operation_name: 操作名称

        Returns:
            ErrorProfile对象
        """
        if operation_name not in self.error_profiles:
            self.error_profiles[operation_name] = ErrorProfile()
        return self.error_profiles[operation_name]

    def update_stats(
        self, operation_name: str, success: bool, retried: bool, retry_count: int
    ) -> None:
        """
        更新统计信息

        Args:
            operation_name: 操作名称
            success: 是否成功
            retried: 是否进行了重试
            retry_count: 重试次数
        """
        # 更新全局统计
        self.global_stats["total_calls"] += 1
        if success:
            self.global_stats["successful_calls"] += 1
        else:
            self.global_stats["failed_calls"] += 1

        if retried:
            self.global_stats["retried_calls"] += 1
            self.global_stats["total_retry_count"] += retry_count

        # 更新操作特定统计
        op_stats = self.operation_stats[operation_name]
        op_stats["total_calls"] = op_stats.get("total_calls", 0) + 1
        op_stats["successful_calls"] = op_stats.get("successful_calls", 0) + (1 if success else 0)
        op_stats["failed_calls"] = op_stats.get("failed_calls", 0) + (0 if success else 1)

        if retried:
            op_stats["retried_calls"] = op_stats.get("retried_calls", 0) + 1
            op_stats["total_retry_count"] = op_stats.get("total_retry_count", 0) + retry_count

    def should_retry(
        self,
        error: Exception,
        retry_count: int,
        operation_name: str,
        context: Dict[str, Any] = None,
    ) -> bool:
        """
        判断是否应该重试

        Args:
            error: 发生的异常
            retry_count: 当前重试次数
            operation_name: 操作名称
            context: 上下文信息

        Returns:
            是否应该重试
        """
        # 检查已达到最大重试次数
        if retry_count >= self.max_retries:
            return False

        # 获取错误类型
        error_type = type(error).__name__
        profile = self.get_error_profile(operation_name)

        # 检查是否为已知需跳过的错误类型
        skip_retry_errors = ["ValueError", "KeyError", "AttributeError", "TypeError"]
        if error_type in skip_retry_errors:
            return False

        # 检查是否为持续性错误
        if profile.is_persistent_error(error_type):
            # 持续性错误通常重试意义不大，但网络类错误可能仍然需要重试
            if not any(
                network_err in error_type for network_err in ["Connection", "Timeout", "Network"]
            ):
                return random.random() < 0.3  # 30%概率重试持续性错误

        # 检查成功率
        success_rate = profile.get_success_rate()
        if success_rate < 0.3 and retry_count > 1:
            # 如果成功率低于30%且已重试多次，降低继续重试的概率
            return random.random() < 0.5  # 50%概率继续重试

        # 其他情况允许重试
        return True

    def calculate_retry_delay(
        self,
        retry_count: int,
        operation_name: str,
        error: Optional[Exception] = None,
        context: Dict[str, Any] = None,
    ) -> float:
        """
        计算重试延迟

        Args:
            retry_count: 当前重试次数
            operation_name: 操作名称
            error: 发生的异常
            context: 上下文信息

        Returns:
            延迟时间（秒）
        """
        profile = self.get_error_profile(operation_name)

        # 准备计算所需的上下文
        kwargs = {
            "error": error,
            "context": context or {},
            "adaptive": True,
            "operation_name": operation_name,
        }

        # 根据统计信息调整策略
        stats = profile.get_retry_statistics()
        success_rate = stats.get("success_rate", 1.0)
        persistence_score = stats.get("persistence_score", 0.0)

        # 成功率低且持续性高表明问题严重，延迟应更长
        if success_rate < 0.5 and persistence_score > 0.7:
            kwargs["severity_factor"] = 2.0

        # 计算延迟
        delay = self.default_strategy.calculate_delay(retry_count, self.max_retries, **kwargs)

        return delay

    async def perform_async_with_retry(
        self,
        func: Callable,
        *args: Any,
        operation_name: Optional[str] = None,
        max_retries: Optional[int] = None,
        retry_callback: Optional[Callable] = None,
        **kwargs: Any,
    ) -> Any:
        """
        使用自适应重试执行异步函数

        Args:
            func: 要执行的异步函数
            *args: 函数参数
            operation_name: 操作名称，默认使用函数名
            max_retries: 最大重试次数，默认使用管理器默认值
            retry_callback: 重试回调函数
            **kwargs: 函数关键字参数

        Returns:
            函数执行结果

        Raises:
            最后一次执行的异常
        """
        if max_retries is None:
            max_retries = self.max_retries

        if operation_name is None:
            operation_name = func.__name__

        context = kwargs.pop("_retry_context", {})
        last_error = None
        retried = False
        retry_count = 0

        # 创建或获取错误概况
        profile = self.get_error_profile(operation_name)

        while True:
            try:
                # 第一次或重试执行函数
                result = await func(*args, **kwargs)

                # 记录成功
                if retry_count > 0:
                    profile.record_success(retry_count)

                # 更新统计信息
                self.update_stats(operation_name, True, retried, retry_count)

                return result

            except Exception as e:
                last_error = e
                retry_count += 1
                retried = True

                # 记录错误
                profile.record_error(e, retry_count)

                # 检查是否应该重试
                if retry_count >= max_retries or not self.should_retry(
                    e, retry_count, operation_name, context
                ):
                    # 不再重试，更新统计信息
                    self.update_stats(operation_name, False, retried, retry_count)
                    logger.warning(
                        f"操作 {operation_name} 失败，已重试 {retry_count} 次，放弃: {e}"
                    )
                    raise

                # 计算延迟时间
                delay = self.calculate_retry_delay(retry_count, operation_name, e, context)

                # 调用重试回调
                if retry_callback:
                    try:
                        retry_callback(retry_count, max_retries, delay, e)
                    except Exception as callback_error:
                        logger.warning(f"重试回调执行出错: {callback_error}")

                logger.info(
                    f"操作 {operation_name} 尝试 {retry_count}/{max_retries} 失败: {e}, 延迟 {delay:.2f}秒..."
                )

                # 延迟后重试
                await asyncio.sleep(delay)


def retry_with_adaptive_backoff(
    max_retries: int = 3,
    retry_manager: Optional[AdaptiveRetryManager] = None,
    operation_name: Optional[str] = None,
    error_types: Optional[List[Type[Exception]]] = None,
):
    """
    自适应退避重试装饰器

    Args:
        max_retries: 最大重试次数
        retry_manager: 自适应重试管理器
        operation_name: 操作名称
        error_types: 要重试的异常类型列表

    Returns:
        装饰器函数
    """
    # 创建默认重试管理器
    if retry_manager is None:
        retry_manager = AdaptiveRetryManager(max_retries=max_retries)

    def decorator(func: Any) -> Any:
        nonlocal operation_name
        if operation_name is None:
            operation_name = func.__name__

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 提取自定义重试选项
            retry_context = kwargs.pop("_retry_context", {})
            retry_callback = kwargs.pop("_retry_callback", None)
            custom_max_retries = kwargs.pop("_max_retries", max_retries)

            try:
                return await retry_manager.perform_async_with_retry(
                    func,
                    *args,
                    operation_name=operation_name,
                    max_retries=custom_max_retries,
                    retry_callback=retry_callback,
                    _retry_context=retry_context,
                    **kwargs,
                )
            except Exception as e:
                # 检查是否是指定重试的异常类型
                if error_types and not any(isinstance(e, et) for et in error_types):
                    logger.debug(f"不重试异常类型 {type(e).__name__}，因其不在指定的重试类型列表中")
                    raise
                raise

        return wrapper

    return decorator
