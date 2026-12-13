#!/usr/bin/env python3
"""
退避策略模块

本模块提供多种退避策略实现，用于重试逻辑。

作者: Claude
日期: 2025-04-15
"""

import random
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional


class BackoffStrategy(ABC):
    """退避策略基类"""

    @abstractmethod
    def calculate_delay(self, retry_count: int, max_retries: int, **kwargs: Any) -> float:
        """
        计算重试延迟时间

        Args:
            retry_count: 当前重试次数
            max_retries: 最大重试次数
            **kwargs: 其他参数

        Returns:
            延迟时间（秒）
        """
        pass

    def add_jitter(self, delay: float, jitter_factor: float = 0.3) -> float:
        """
        为延迟添加随机抖动

        Args:
            delay: 计算出的基本延迟
            jitter_factor: 抖动因子（0-1）

        Returns:
            添加抖动后的延迟
        """
        # 计算抖动量
        jitter_range = delay * jitter_factor
        jitter = random.uniform(-jitter_range / 2, jitter_range)

        # 确保最终延迟不为负值
        return max(0.1, delay + jitter)


class ExponentialBackoffStrategy(BackoffStrategy):
    """指数退避策略"""

    def __init__(
        self,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        jitter: bool = True,
        exponent_factor: float = 2.0,
        jitter_factor: float = 0.3,
    ):
        """
        初始化指数退避策略

        Args:
            base_delay: 初始延迟时间（秒）
            max_delay: 最大延迟时间（秒）
            jitter: 是否添加随机抖动
            exponent_factor: 指数因子
            jitter_factor: 抖动因子
        """
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.jitter = jitter
        self.exponent_factor = exponent_factor
        self.jitter_factor = jitter_factor

    def calculate_delay(self, retry_count: int, max_retries: int, **kwargs: Any) -> float:
        """
        计算指数退避延迟

        Args:
            retry_count: 当前重试次数
            max_retries: 最大重试次数
            **kwargs: 其他参数

        Returns:
            延迟时间（秒）
        """
        # 计算基本延迟
        delay = self.base_delay * (self.exponent_factor ** (retry_count - 1))

        # 应用最大延迟限制
        delay = min(delay, self.max_delay)

        # 根据剩余重试次数进行调整 (max_retries - retry_count 越小，越接近失败，延迟越大)
        if kwargs.get("adaptive", False) and max_retries > 1:
            remaining_factor = max(0.1, (max_retries - retry_count) / max_retries)
            inverse_factor = 1.0 - 0.5 * remaining_factor
            delay *= inverse_factor

        # 添加随机抖动
        if self.jitter:
            delay = self.add_jitter(delay, self.jitter_factor)

        return delay


class LinearBackoffStrategy(BackoffStrategy):
    """线性退避策略"""

    def __init__(
        self,
        base_delay: float = 1.0,
        step: float = 2.0,
        max_delay: float = 60.0,
        jitter: bool = True,
        jitter_factor: float = 0.3,
    ):
        """
        初始化线性退避策略

        Args:
            base_delay: 初始延迟时间（秒）
            step: 每次重试增加的延迟时间（秒）
            max_delay: 最大延迟时间（秒）
            jitter: 是否添加随机抖动
            jitter_factor: 抖动因子
        """
        self.base_delay = base_delay
        self.step = step
        self.max_delay = max_delay
        self.jitter = jitter
        self.jitter_factor = jitter_factor

    def calculate_delay(self, retry_count: int, max_retries: int, **kwargs: Any) -> float:
        """
        计算线性退避延迟

        Args:
            retry_count: 当前重试次数
            max_retries: 最大重试次数
            **kwargs: 其他参数

        Returns:
            延迟时间（秒）
        """
        # 计算基本延迟
        delay = self.base_delay + (retry_count - 1) * self.step

        # 应用最大延迟限制
        delay = min(delay, self.max_delay)

        # 添加随机抖动
        if self.jitter:
            delay = self.add_jitter(delay, self.jitter_factor)

        return delay


class FibonacciBackoffStrategy(BackoffStrategy):
    """斐波那契退避策略"""

    def __init__(
        self,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        jitter: bool = True,
        jitter_factor: float = 0.3,
    ):
        """
        初始化斐波那契退避策略

        Args:
            base_delay: 初始延迟时间（秒）
            max_delay: 最大延迟时间（秒）
            jitter: 是否添加随机抖动
            jitter_factor: 抖动因子
        """
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.jitter = jitter
        self.jitter_factor = jitter_factor

    def calculate_delay(self, retry_count: int, max_retries: int, **kwargs: Any) -> float:
        """
        计算斐波那契退避延迟

        Args:
            retry_count: 当前重试次数
            max_retries: 最大重试次数
            **kwargs: 其他参数

        Returns:
            延迟时间（秒）
        """
        # 计算斐波那契数列
        if retry_count <= 0:
            return 0
        if retry_count == 1:
            fib = 1
        else:
            a, b = 0, 1
            for _ in range(retry_count - 1):
                a, b = b, a + b
            fib = b

        # 计算基本延迟
        delay = self.base_delay * fib

        # 应用最大延迟限制
        delay = min(delay, self.max_delay)

        # 添加随机抖动
        if self.jitter:
            delay = self.add_jitter(delay, self.jitter_factor)

        return delay


class ContextAwareStrategy(BackoffStrategy):
    """上下文感知的退避策略"""

    def __init__(
        self, base_strategy: BackoffStrategy, context_analyzers: Dict[str, Any] = None
    ) -> None:
        """
        初始化上下文感知的退避策略

        Args:
            base_strategy: 基础退避策略
            context_analyzers: 上下文分析器字典
        """
        self.base_strategy = base_strategy
        self.context_analyzers = context_analyzers or {}

    def calculate_delay(self, retry_count: int, max_retries: int, **kwargs: Any) -> float:
        """
        计算上下文感知的退避延迟

        Args:
            retry_count: 当前重试次数
            max_retries: 最大重试次数
            **kwargs: 其他参数，包括error（上次失败的异常）和context（上下文信息）

        Returns:
            延迟时间（秒）
        """
        # 获取基本延迟
        delay = self.base_strategy.calculate_delay(retry_count, max_retries, **kwargs)

        # 应用上下文分析
        error = kwargs.get("error")
        context = kwargs.get("context", {})

        # 根据错误类型进行调整
        if error is not None:
            error_type = type(error).__name__

            # 网络错误通常需要更长的延迟
            if "Connection" in error_type or "Timeout" in error_type:
                delay *= 1.5

            # 服务器错误通常需要更长的延迟
            if "ServerError" in error_type or "5" in str(getattr(error, "code", "")):
                delay *= 2.0

            # 限流错误需要更长的延迟
            if "RateLimit" in error_type or "429" in str(getattr(error, "code", "")):
                delay *= 3.0

        # 应用自定义上下文分析器
        for analyzer_name, analyzer in self.context_analyzers.items():
            if callable(analyzer):
                adjustment = analyzer(delay, retry_count, max_retries, error, context)
                if adjustment is not None:
                    delay = adjustment

        return delay
