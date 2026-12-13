#!/usr/bin/env python3
"""
模型API熔断器
------------

提供熔断器机制，在API出现异常时自动降级，保护系统稳定性。
当连续失败次数超过阈值时，熔断器会进入开启状态，拒绝后续请求，
并在一段时间后尝试恢复。

设计原则:
1. 稳定性: 在故障情况下保护系统，防止级联失败
2. 自愈性: 提供故障恢复和自动重试机制
3. 可配置: 支持多种熔断策略和参数调整
4. 可观测: 提供熔断状态和事件的监控能力

作者: Claude
日期: 2025-05-20
"""

import asyncio
import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from enum import Enum
from functools import wraps
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union


# 配置日志
logger = logging.getLogger(__name__)

# 类型变量
T = TypeVar("T")  # 输入类型
R = TypeVar("R")  # 输出类型


class CircuitState(Enum):
    """熔断器状态"""

    CLOSED = "closed"  # 关闭状态(正常)
    OPEN = "open"  # 开启状态(熔断)
    HALF_OPEN = "half_open"  # 半开状态(恢复尝试)


class CircuitBreakerError(Exception):
    """熔断器异常"""

    def __init__(
        self, message: Any, state: Optional[Any] = None, failure_count: Optional[Any] = None
    ) -> None:
        self.message = message
        self.state = state
        self.failure_count = failure_count
        super().__init__(message)

    def __str__(self) -> Any:
        state_info = f", 状态: {self.state}" if self.state else ""
        failure_info = f", 失败次数: {self.failure_count}" if self.failure_count is not None else ""
        return f"{self.message}{state_info}{failure_info}"


@dataclass
class CircuitBreakerConfig:
    """熔断器配置"""

    failure_threshold: int = 5
    """失败阈值，连续失败次数超过此值触发熔断"""

    recovery_timeout: float = 30.0
    """恢复超时时间(秒)，熔断后等待此时间再尝试恢复"""

    half_open_success_threshold: int = 2
    """半开状态成功阈值，连续成功次数超过此值关闭熔断"""

    half_open_max_requests: int = 3
    """半开状态最大请求数，限制半开状态时的请求数量"""

    exception_types: Set[type] = field(default_factory=set)
    """计入失败的异常类型，空集表示所有异常"""

    timeout: Optional[float] = None
    """请求超时时间(秒)，超过此时间视为失败"""

    window_size: int = 10
    """滑动窗口大小，用于计算错误率"""

    error_rate_threshold: float = 0.5
    """错误率阈值，错误率超过此值触发熔断"""

    auto_reset: bool = True
    """是否自动重置失败计数"""

    fallback_fn: Optional[Callable] = None
    """回退函数，在熔断时调用"""


class CircuitBreaker:
    """模型API熔断器"""

    def __init__(self, name: str, config: Optional[CircuitBreakerConfig] = None) -> None:
        """
        初始化熔断器

        Args:
            name: 熔断器名称
            config: 熔断器配置
        """
        self.name = name
        self.config = config or CircuitBreakerConfig()

        # 状态
        self.state = CircuitState.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = 0
        self.last_failure_exception = None
        self.half_open_remaining = self.config.half_open_max_requests

        # 滑动窗口
        self.window = [0] * self.config.window_size  # 0表示成功，1表示失败
        self.window_index = 0

        # 统计信息
        self.stats = {
            "total_requests": 0,
            "successful_requests": 0,
            "failed_requests": 0,
            "open_count": 0,
            "reset_count": 0,
            "last_state_change": time.time(),
            "uptime_ms": 0,
        }

        # 锁
        self.state_lock = threading.RLock()

        # 事件
        self.state_change_callbacks = []

        logger.info(f"已创建熔断器: {name}")

    def is_open(self) -> bool:
        """
        检查熔断器是否开启

        Returns:
            是否处于熔断状态
        """
        with self.state_lock:
            # 如果处于开启状态
            if self.state == CircuitState.OPEN:
                # 检查是否达到恢复时间
                now = time.time()
                if now - self.last_failure_time >= self.config.recovery_timeout:
                    # 转为半开状态尝试恢复
                    self._transition_to_half_open()
                    return False
                return True
            return False

    def _transition_to_open(self, exception: Optional[Exception] = None) -> None:
        """
        转为开启状态

        Args:
            exception: 导致状态转换的异常
        """
        with self.state_lock:
            if self.state != CircuitState.OPEN:
                # 记录当前时间
                now = time.time()

                # 旧状态
                old_state = self.state

                # 更新状态
                self.state = CircuitState.OPEN
                self.last_failure_time = now
                self.last_failure_exception = exception
                self.stats["open_count"] += 1
                self.stats["last_state_change"] = now

                # 触发事件
                event_data = {
                    "from_state": old_state.value,
                    "to_state": CircuitState.OPEN.value,
                    "timestamp": now,
                    "failure_count": self.failure_count,
                    "exception_type": type(exception).__name__ if exception else None,
                    "exception_message": str(exception) if exception else None,
                }

                logger.warning(
                    f"熔断器 {self.name} 开启 (失败次数: {self.failure_count}, "
                    f"异常: {type(exception).__name__ if exception else 'None'})"
                )

                # 调用回调函数
                for callback in self.state_change_callbacks:
                    try:
                        callback(self.name, event_data)
                    except Exception as e:
                        logger.error(f"熔断器状态变更回调函数失败: {e}")

    def _transition_to_half_open(self) -> None:
        """转为半开状态"""
        with self.state_lock:
            if self.state != CircuitState.HALF_OPEN:
                # 记录当前时间
                now = time.time()

                # 旧状态
                old_state = self.state

                # 更新状态
                self.state = CircuitState.HALF_OPEN
                self.half_open_remaining = self.config.half_open_max_requests
                self.success_count = 0
                self.stats["last_state_change"] = now

                # 触发事件
                event_data = {
                    "from_state": old_state.value,
                    "to_state": CircuitState.HALF_OPEN.value,
                    "timestamp": now,
                }

                logger.info(f"熔断器 {self.name} 半开，开始恢复尝试")

                # 调用回调函数
                for callback in self.state_change_callbacks:
                    try:
                        callback(self.name, event_data)
                    except Exception as e:
                        logger.error(f"熔断器状态变更回调函数失败: {e}")

    def _transition_to_closed(self) -> None:
        """转为关闭状态"""
        with self.state_lock:
            if self.state != CircuitState.CLOSED:
                # 记录当前时间
                now = time.time()

                # 旧状态
                old_state = self.state

                # 更新状态
                self.state = CircuitState.CLOSED
                self.failure_count = 0
                self.success_count = 0
                self.half_open_remaining = self.config.half_open_max_requests
                self.stats["reset_count"] += 1
                self.stats["last_state_change"] = now

                # 重置滑动窗口
                self.window = [0] * self.config.window_size

                # 触发事件
                event_data = {
                    "from_state": old_state.value,
                    "to_state": CircuitState.CLOSED.value,
                    "timestamp": now,
                }

                logger.info(f"熔断器 {self.name} 已关闭，恢复正常状态")

                # 调用回调函数
                for callback in self.state_change_callbacks:
                    try:
                        callback(self.name, event_data)
                    except Exception as e:
                        logger.error(f"熔断器状态变更回调函数失败: {e}")

    def _record_success(self) -> None:
        """记录成功请求"""
        with self.state_lock:
            self.stats["total_requests"] += 1
            self.stats["successful_requests"] += 1

            if self.state == CircuitState.CLOSED:
                # 记录成功
                self.success_count += 1
                self.failure_count = 0

                # 更新滑动窗口
                self.window[self.window_index] = 0
                self.window_index = (self.window_index + 1) % self.config.window_size

            elif self.state == CircuitState.HALF_OPEN:
                # 记录成功
                self.success_count += 1
                self.half_open_remaining -= 1

                # 如果连续成功次数达到阈值，关闭熔断器
                if self.success_count >= self.config.half_open_success_threshold:
                    self._transition_to_closed()

                # 如果半开状态请求数用尽，但未达到成功阈值，重新开启熔断
                elif self.half_open_remaining <= 0:
                    self._transition_to_open()

    def _record_failure(self, exception: Optional[Exception] = None) -> None:
        """
        记录失败请求

        Args:
            exception: 导致失败的异常
        """
        with self.state_lock:
            self.stats["total_requests"] += 1
            self.stats["failed_requests"] += 1

            # 检查是否是需要记录的异常类型
            should_count = not self.config.exception_types or any(
                isinstance(exception, exc_type) for exc_type in self.config.exception_types
            )

            if not should_count:
                logger.debug(f"忽略异常类型 {type(exception).__name__}")
                return

            if self.state == CircuitState.CLOSED:
                # 记录失败
                self.failure_count += 1
                self.success_count = 0

                # 更新滑动窗口
                self.window[self.window_index] = 1
                self.window_index = (self.window_index + 1) % self.config.window_size

                # 计算错误率
                error_count = sum(self.window)
                error_rate = error_count / self.config.window_size

                # 如果连续失败次数达到阈值或错误率超过阈值，开启熔断器
                if (
                    self.failure_count >= self.config.failure_threshold
                    or error_rate >= self.config.error_rate_threshold
                ):
                    self._transition_to_open(exception)

            elif self.state == CircuitState.HALF_OPEN:
                # 半开状态下任何失败都会重新开启熔断器
                self._transition_to_open(exception)

    def on_state_change(self, callback: Callable[[str, Dict[str, Any]], None]) -> None:
        """
        注册状态变更回调函数

        Args:
            callback: 回调函数，接收熔断器名称和事件数据
        """
        self.state_change_callbacks.append(callback)

    def reset(self) -> None:
        """重置熔断器"""
        with self.state_lock:
            self._transition_to_closed()

    def get_state(self) -> CircuitState:
        """
        获取当前状态

        Returns:
            熔断器状态
        """
        with self.state_lock:
            return self.state

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息字典
        """
        with self.state_lock:
            stats = self.stats.copy()
            stats.update(
                {
                    "state": self.state.value,
                    "failure_count": self.failure_count,
                    "success_count": self.success_count,
                    "uptime_ms": int((time.time() - stats["last_state_change"]) * 1000),
                    "half_open_remaining": (
                        self.half_open_remaining if self.state == CircuitState.HALF_OPEN else None
                    ),
                    "last_failure_type": (
                        type(self.last_failure_exception).__name__
                        if self.last_failure_exception
                        else None
                    ),
                    "last_failure_message": (
                        str(self.last_failure_exception) if self.last_failure_exception else None
                    ),
                }
            )
            return stats

    def execute(self, func: Callable[..., R], *args: Any, **kwargs: Any) -> R:
        """
        执行函数，应用熔断逻辑

        Args:
            func: 要执行的函数
            *args: 位置参数
            **kwargs: 关键字参数

        Returns:
            函数执行结果

        Raises:
            CircuitBreakerError: 熔断器开启时
        """
        # 检查熔断器状态
        if self.is_open():
            # 如果熔断器开启，调用回退函数或抛出异常
            if self.config.fallback_fn:
                logger.debug(f"熔断器 {self.name} 开启，使用回退函数")
                return self.config.fallback_fn(*args, **kwargs)
            raise CircuitBreakerError(
                f"熔断器 {self.name} 开启", state=self.state.value, failure_count=self.failure_count
            )

        # 执行函数
        try:
            # 如果设置了超时
            if self.config.timeout:
                # 实现超时逻辑
                # 注意：在同步环境中实现超时比较复杂，这里简化处理
                start_time = time.time()
                result = func(*args, **kwargs)

                # 检查是否超时
                if time.time() - start_time > self.config.timeout:
                    raise TimeoutError(f"操作超时 (阈值: {self.config.timeout}秒)")

                # 记录成功
                self._record_success()
                return result
            # 不检查超时直接执行
            result = func(*args, **kwargs)

            # 记录成功
            self._record_success()
            return result

        except Exception as e:
            # 记录失败
            self._record_failure(e)

            # 重新抛出异常
            raise

    async def execute_async(self, func: Callable[..., R], *args: Any, **kwargs: Any) -> R:
        """
        异步执行函数，应用熔断逻辑

        Args:
            func: 要执行的异步函数
            *args: 位置参数
            **kwargs: 关键字参数

        Returns:
            函数执行结果

        Raises:
            CircuitBreakerError: 熔断器开启时
        """
        # 检查熔断器状态
        if self.is_open():
            # 如果熔断器开启，调用回退函数或抛出异常
            if self.config.fallback_fn:
                logger.debug(f"熔断器 {self.name} 开启，使用回退函数")
                if asyncio.iscoroutinefunction(self.config.fallback_fn):
                    return await self.config.fallback_fn(*args, **kwargs)
                return self.config.fallback_fn(*args, **kwargs)
            raise CircuitBreakerError(
                f"熔断器 {self.name} 开启", state=self.state.value, failure_count=self.failure_count
            )

        # 执行函数
        try:
            # 如果设置了超时
            if self.config.timeout:
                try:
                    # 使用asyncio的超时机制
                    result = await asyncio.wait_for(
                        func(*args, **kwargs), timeout=self.config.timeout
                    )

                    # 记录成功
                    self._record_success()
                    return result

                except TimeoutError:
                    # 超时处理
                    raise TimeoutError(f"操作超时 (阈值: {self.config.timeout}秒)")
            else:
                # 不检查超时直接执行
                result = await func(*args, **kwargs)

                # 记录成功
                self._record_success()
                return result

        except Exception as e:
            # 记录失败
            self._record_failure(e)

            # 重新抛出异常
            raise


def circuit_breaker(name: str, **config_kwargs: Any) -> Any:
    """
    熔断器装饰器

    Args:
        name: 熔断器名称
        **config_kwargs: 熔断器配置参数

    Returns:
        装饰函数
    """
    # 创建熔断器
    breaker = CircuitBreaker(name, CircuitBreakerConfig(**config_kwargs))

    def decorator(func: Any) -> Any:
        # 判断是否为异步函数
        is_async = asyncio.iscoroutinefunction(func)

        if is_async:

            @wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                return await breaker.execute_async(func, *args, **kwargs)

            return async_wrapper

        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            return breaker.execute(func, *args, **kwargs)

        return sync_wrapper

    return decorator


# 使用示例
if __name__ == "__main__":
    # 创建熔断器
    breaker = CircuitBreaker(
        name="test_breaker",
        config=CircuitBreakerConfig(
            failure_threshold=3, recovery_timeout=5.0, half_open_success_threshold=1
        ),
    )

    # 模拟函数
    def api_call(succeed: bool = True) -> str:
        """模拟API调用"""
        if succeed:
            return "Success"
        raise ValueError("API call failed")

    # 异步模拟函数
    async def async_api_call(succeed: bool = True) -> str:
        """模拟异步API调用"""
        await asyncio.sleep(0.1)  # 模拟网络延迟
        if succeed:
            return "Async Success"
        raise ValueError("Async API call failed")

    # 使用装饰器
    @circuit_breaker("decorator_test", failure_threshold=2)
    def decorated_api_call(succeed: bool = True) -> str:
        """使用装饰器的API调用"""
        if succeed:
            return "Decorated Success"
        raise ValueError("Decorated API call failed")

    # 测试正常调用
    print("测试正常调用:")
    result = breaker.execute(api_call, True)
    print(f"结果: {result}")

    # 测试失败调用
    print("\n测试失败调用:")
    try:
        breaker.execute(api_call, False)
    except ValueError as e:
        print(f"异常: {e}")

    # 测试熔断
    print("\n测试熔断:")
    stats = breaker.get_stats()
    print(f"状态: {stats['state']}, 失败次数: {stats['failure_count']}")

    # 尝试多次失败触发熔断
    for i in range(5):
        try:
            breaker.execute(api_call, False)
        except Exception as e:
            print(f"尝试 {i + 1}: {type(e).__name__} - {e}")

    # 检查熔断器状态
    stats = breaker.get_stats()
    print(f"\n熔断器状态: {stats['state']}")
    print(f"失败次数: {stats['failure_count']}")
    print(f"总请求数: {stats['total_requests']}")
    print(f"失败请求数: {stats['failed_requests']}")

    # 等待恢复
    print("\n等待恢复...")
    time.sleep(6)  # 等待超过恢复超时时间

    # 尝试恢复
    try:
        result = breaker.execute(api_call, True)
        print(f"恢复后调用结果: {result}")
    except Exception as e:
        print(f"恢复失败: {e}")

    # 检查最终状态
    stats = breaker.get_stats()
    print(f"\n最终状态: {stats['state']}")

    # 测试装饰器
    print("\n测试装饰器:")
    try:
        result = decorated_api_call(True)
        print(f"装饰器调用结果: {result}")
    except Exception as e:
        print(f"装饰器调用失败: {e}")

    # 异步调用测试需要在asyncio事件循环中运行
    async def async_test() -> None:
        print("\n测试异步调用:")
        try:
            result = await breaker.execute_async(async_api_call, True)
            print(f"异步调用结果: {result}")
        except Exception as e:
            print(f"异步调用失败: {e}")

    # 运行异步测试
    asyncio.run(async_test())
