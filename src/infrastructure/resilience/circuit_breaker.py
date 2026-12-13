"""
统一熔断器 (Circuit Breaker) — 替代项目中8个分散实现

5LLM共识方案: 基于共有接口 record_success/record_failure/can_execute
设计遵循标准三态模型: CLOSED → OPEN → HALF_OPEN → CLOSED

8个旧实现位置(均应迁移到此模块):
1. analyzers_unified/core/frida_native/enhanced_frida_manager.py
2. analyzers_unified/dynamic_analyzer/scheduler.py
3. analyzers_unified/binary/sandbox/cape_api_client.py
4. infrastructure/ai_clients/core/smart_router.py
5. infrastructure/ai_clients/core/smart_model_router.py
6. infrastructure/ai_clients/resilience/circuit_breaker.py
7. infrastructure/ai_clients/api/unified_api.py
8. infrastructure/ai_clients/monitoring/circuit_breaker.py
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from enum import Enum, StrEnum
from functools import wraps
from typing import Any, Optional, Type, TypeVar


logger = logging.getLogger(__name__)

T = TypeVar("T")


class CircuitState(StrEnum):
    """熔断器状态"""

    CLOSED = "closed"  # 正常通过
    OPEN = "open"  # 熔断，拒绝请求
    HALF_OPEN = "half_open"  # 试探性放行


class CircuitBreakerError(Exception):
    """熔断器打开时抛出"""

    def __init__(self, breaker_name: str, state: CircuitState, failure_count: int = 0) -> None:
        self.breaker_name = breaker_name
        self.state = state
        self.failure_count = failure_count
        super().__init__(
            f"CircuitBreaker '{breaker_name}' is {state.value} (failures={failure_count})"
        )


class CircuitBreaker:
    """统一熔断器实现

    支持三种使用方式:
    1. 方法调用: breaker.execute(func, *args, **kwargs)
    2. 装饰器:   @breaker.decorator
    3. 上下文管理: with breaker.guard(): ...

    Example:
        breaker = CircuitBreaker("api_client", failure_threshold=5)

        # 方式1: execute
        result = breaker.execute(api_call, param1, param2)

        # 方式2: decorator
        @breaker.decorator
        def api_call(): ...

        # 方式3: 手动记录
        if breaker.can_execute():
            try:
                result = do_something()
                breaker.record_success()
            except Exception:
                breaker.record_failure()
    """

    def __init__(
        self,
        name: str = "default",
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        half_open_max_calls: int = 1,
        expected_exception: Type[Exception] = Exception,
        fallback: Optional[Callable[..., Any]] = None,
        on_state_change: Optional[Callable[[CircuitState, CircuitState], None]] = None,
    ):
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_calls = half_open_max_calls
        self.expected_exception = expected_exception
        self.fallback = fallback
        self.on_state_change = on_state_change

        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._last_failure_time: Optional[float] = None
        self._half_open_calls = 0
        self._lock = threading.RLock()

    @property
    def state(self) -> CircuitState:
        """当前状态(自动检测OPEN→HALF_OPEN转换)"""
        with self._lock:
            if self._state == CircuitState.OPEN and self._last_failure_time:
                if time.time() - self._last_failure_time >= self.recovery_timeout:
                    self._transition_to(CircuitState.HALF_OPEN)
            return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    @property
    def is_closed(self) -> bool:
        return self.state == CircuitState.CLOSED

    @property
    def is_open(self) -> bool:
        return self.state == CircuitState.OPEN

    @property
    def is_half_open(self) -> bool:
        return self.state == CircuitState.HALF_OPEN

    def can_execute(self) -> bool:
        """检查是否允许执行(核心三方法之一)"""
        current = self.state
        if current == CircuitState.CLOSED:
            return True
        if current == CircuitState.HALF_OPEN:
            with self._lock:
                return self._half_open_calls < self.half_open_max_calls
        return False  # OPEN

    def record_success(self) -> None:
        """记录成功(核心三方法之一)"""
        with self._lock:
            self._success_count += 1
            if self._state == CircuitState.HALF_OPEN:
                self._transition_to(CircuitState.CLOSED)
            self._failure_count = 0

    def record_failure(self, exception: Optional[Exception] = None) -> None:
        """记录失败(核心三方法之一)"""
        with self._lock:
            self._failure_count += 1
            self._last_failure_time = time.time()
            if self._state == CircuitState.HALF_OPEN:
                self._transition_to(CircuitState.OPEN)
            elif self._failure_count >= self.failure_threshold:
                self._transition_to(CircuitState.OPEN)

    def execute(self, func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """执行函数并自动记录成功/失败"""
        if not self.can_execute():
            if self.fallback:
                return self.fallback(*args, **kwargs)
            raise CircuitBreakerError(self.name, self._state, self._failure_count)

        with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._half_open_calls += 1

        try:
            result = func(*args, **kwargs)
            self.record_success()
            return result
        except self.expected_exception as e:
            self.record_failure(e)
            raise

    def decorator(self, func: Callable[..., T]) -> Callable[..., T]:
        """装饰器模式"""

        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            return self.execute(func, *args, **kwargs)

        return wrapper

    def reset(self) -> None:
        """重置熔断器状态"""
        with self._lock:
            self._transition_to(CircuitState.CLOSED)
            self._failure_count = 0
            self._success_count = 0
            self._last_failure_time = None
            self._half_open_calls = 0

    def _transition_to(self, new_state: CircuitState) -> None:
        """状态转换(内部方法,已在锁内)"""
        old_state = self._state
        if old_state == new_state:
            return
        self._state = new_state
        if new_state == CircuitState.CLOSED:
            self._failure_count = 0
            self._half_open_calls = 0
        elif new_state == CircuitState.HALF_OPEN:
            self._half_open_calls = 0
        logger.debug(
            "CircuitBreaker '%s': %s → %s (failures=%d)",
            self.name,
            old_state.value,
            new_state.value,
            self._failure_count,
        )
        if self.on_state_change:
            try:
                self.on_state_change(old_state, new_state)
            except Exception:
                logger.warning("on_state_change callback failed for '%s'", self.name)

    def __repr__(self) -> str:
        return (
            f"CircuitBreaker(name={self.name!r}, state={self._state.value}, "
            f"failures={self._failure_count}/{self.failure_threshold})"
        )
