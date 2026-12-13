import enum
import logging
import threading
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple


# 配置日志
logger = logging.getLogger(__name__)


class CircuitState(enum.Enum):
    """熔断器状态枚举"""

    CLOSED = 0  # 闭合状态，正常运行
    OPEN = 1  # 开路状态，快速失败
    HALF_OPEN = 2  # 半开路状态，允许部分请求通过以测试服务是否恢复


class CircuitBreaker:
    """AI服务熔断器实现

    实现熔断器模式，保护AI服务在出现错误时不会持续发送请求，
    并在服务恢复后自动恢复正常请求处理。
    """

    def __init__(
        self,
        name: str,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        half_open_max_calls: int = 1,
        half_open_success_threshold: int = 1,
    ):
        """初始化熔断器

        Args:
            name: 熔断器名称，用于日志和标识
            failure_threshold: 触发熔断的连续失败次数
            recovery_timeout: 熔断后尝试恢复的超时时间（秒）
            half_open_max_calls: 半开路状态下允许的最大请求数
            half_open_success_threshold: 半开路状态下判定为恢复所需的成功次数
        """
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_calls = half_open_max_calls
        self.half_open_success_threshold = half_open_success_threshold

        # 状态和计数器
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._last_failure_time = 0.0
        self._half_open_calls = 0

        # 统计信息
        self._total_success = 0
        self._total_failure = 0
        self._total_short_circuits = 0
        self._last_state_change_time = time.time()

        # 线程同步
        self._lock = threading.RLock()

        logger.info(
            f"熔断器 '{name}' 初始化完成。参数: failure_threshold={failure_threshold}, "
            f"recovery_timeout={recovery_timeout}s, half_open_max_calls={half_open_max_calls}"
        )

    @property
    def state(self) -> CircuitState:
        """获取当前熔断器状态"""
        with self._lock:
            self._check_state_transition()
            return self._state

    @property
    def failure_count(self) -> int:
        """获取当前连续失败次数"""
        with self._lock:
            return self._failure_count

    @property
    def is_closed(self) -> bool:
        """熔断器是否处于闭合状态（允许正常请求）"""
        return self.state == CircuitState.CLOSED

    @property
    def is_open(self) -> bool:
        """熔断器是否处于开路状态（快速失败）"""
        return self.state == CircuitState.OPEN

    @property
    def is_half_open(self) -> bool:
        """熔断器是否处于半开路状态（测试恢复）"""
        return self.state == CircuitState.HALF_OPEN

    def execute(self, func: Callable, *args: Any, **kwargs: Any) -> Any:
        """执行受熔断器保护的函数

        Args:
            func: 要执行的函数
            *args, **kwargs: 传递给函数的参数

        Returns:
            函数的返回值

        Raises:
            CircuitOpenError: 当熔断器处于开路状态时抛出
            其他异常: 函数执行过程中产生的异常
        """
        if not self._allow_request():
            logger.warning(f"熔断器 '{self.name}' 处于开路状态，请求被拒绝")
            raise CircuitOpenError(f"熔断器 '{self.name}' 已开路")

        try:
            result = func(*args, **kwargs)
            self._on_success()
            return result
        except Exception as e:
            self._on_failure(e)
            raise

    async def execute_async(self, func: Callable, *args: Any, **kwargs: Any) -> Any:
        """执行受熔断器保护的异步函数

        Args:
            func: 要执行的异步函数
            *args, **kwargs: 传递给函数的参数

        Returns:
            函数的返回值

        Raises:
            CircuitOpenError: 当熔断器处于开路状态时抛出
            其他异常: 函数执行过程中产生的异常
        """
        if not self._allow_request():
            logger.warning(f"熔断器 '{self.name}' 处于开路状态，异步请求被拒绝")
            raise CircuitOpenError(f"熔断器 '{self.name}' 已开路")

        try:
            result = await func(*args, **kwargs)
            self._on_success()
            return result
        except Exception as e:
            self._on_failure(e)
            raise

    def reset(self) -> None:
        """重置熔断器状态"""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._success_count = 0
            self._half_open_calls = 0
            self._last_state_change_time = time.time()
            logger.info(f"熔断器 '{self.name}' 已重置为闭合状态")

    def force_open(self) -> None:
        """强制打开熔断器"""
        with self._lock:
            previous_state = self._state
            self._state = CircuitState.OPEN
            self._last_failure_time = time.time()
            self._last_state_change_time = time.time()

            if previous_state != CircuitState.OPEN:
                self._total_short_circuits += 1
                logger.warning(f"熔断器 '{self.name}' 被强制打开")

    def get_stats(self) -> Dict[str, Any]:
        """获取熔断器统计信息

        Returns:
            包含熔断器状态和统计信息的字典
        """
        with self._lock:
            self._check_state_transition()

            return {
                "name": self.name,
                "state": self._state.name,
                "failure_count": self._failure_count,
                "success_count": self._success_count,
                "total_success": self._total_success,
                "total_failure": self._total_failure,
                "total_short_circuits": self._total_short_circuits,
                "last_failure_time": self._last_failure_time,
                "last_state_change_time": self._last_state_change_time,
                "state_duration": time.time() - self._last_state_change_time,
                "config": {
                    "failure_threshold": self.failure_threshold,
                    "recovery_timeout": self.recovery_timeout,
                    "half_open_max_calls": self.half_open_max_calls,
                    "half_open_success_threshold": self.half_open_success_threshold,
                },
            }

    def _allow_request(self) -> bool:
        """检查是否允许请求通过

        Returns:
            如果请求应该被允许则为True，否则为False
        """
        with self._lock:
            current_state = self._check_state_transition()

            if current_state == CircuitState.CLOSED:
                return True

            if current_state == CircuitState.OPEN:
                return False

            # Half-open state
            if self._half_open_calls < self.half_open_max_calls:
                self._half_open_calls += 1
                return True

            return False

    def _check_state_transition(self) -> CircuitState:
        """检查并处理状态转换

        Returns:
            转换后的当前状态
        """
        # 只在持有锁的情况下调用此方法

        # 检查是否应该从OPEN转到HALF_OPEN
        if self._state == CircuitState.OPEN:
            if time.time() - self._last_failure_time >= self.recovery_timeout:
                self._state = CircuitState.HALF_OPEN
                self._half_open_calls = 0
                self._success_count = 0
                self._last_state_change_time = time.time()
                logger.info(f"熔断器 '{self.name}' 从开路状态转为半开路状态，开始尝试恢复")

        return self._state

    def _on_success(self) -> None:
        """处理成功的请求"""
        with self._lock:
            self._total_success += 1

            if self._state == CircuitState.CLOSED:
                # 在闭合状态，重置失败计数
                self._failure_count = 0
                return

            if self._state == CircuitState.HALF_OPEN:
                # 在半开路状态，增加成功计数
                self._success_count += 1

                # 检查是否达到恢复阈值
                if self._success_count >= self.half_open_success_threshold:
                    self._state = CircuitState.CLOSED
                    self._failure_count = 0
                    self._last_state_change_time = time.time()
                    logger.info(f"熔断器 '{self.name}' 从半开路状态恢复到闭合状态")

    def _on_failure(self, exception: Exception) -> None:
        """处理失败的请求

        Args:
            exception: 失败的异常
        """
        with self._lock:
            self._total_failure += 1
            self._last_failure_time = time.time()

            if self._state == CircuitState.CLOSED:
                # 在闭合状态，增加失败计数
                self._failure_count += 1

                # 检查是否达到熔断阈值
                if self._failure_count >= self.failure_threshold:
                    self._state = CircuitState.OPEN
                    self._last_state_change_time = time.time()
                    self._total_short_circuits += 1
                    logger.warning(
                        f"熔断器 '{self.name}' 触发熔断，从闭合状态转为开路状态，"
                        f"连续失败次数: {self._failure_count}，最后错误: {exception}"
                    )

            elif self._state == CircuitState.HALF_OPEN:
                # 在半开路状态下失败，立即回到开路状态
                self._state = CircuitState.OPEN
                self._last_state_change_time = time.time()
                self._total_short_circuits += 1
                logger.warning(
                    f"熔断器 '{self.name}' 在半开路状态检测到失败，回到开路状态，错误: {exception}"
                )


class CircuitOpenError(Exception):
    """熔断器开路异常"""

    pass


# 全局熔断器注册表
_circuit_breakers = {}  # 类型: Dict[str, CircuitBreaker]
_registry_lock = threading.RLock()


def get_circuit_breaker(
    name: str,
    failure_threshold: int = 5,
    recovery_timeout: float = 30.0,
    half_open_max_calls: int = 1,
    half_open_success_threshold: int = 1,
) -> CircuitBreaker:
    """获取指定名称的熔断器，如果不存在则创建

    Args:
        name: 熔断器名称
        failure_threshold: 触发熔断的连续失败次数
        recovery_timeout: 熔断后尝试恢复的超时时间（秒）
        half_open_max_calls: 半开路状态下允许的最大请求数
        half_open_success_threshold: 半开路状态下判定为恢复所需的成功次数

    Returns:
        熔断器实例
    """
    with _registry_lock:
        if name not in _circuit_breakers:
            _circuit_breakers[name] = CircuitBreaker(
                name=name,
                failure_threshold=failure_threshold,
                recovery_timeout=recovery_timeout,
                half_open_max_calls=half_open_max_calls,
                half_open_success_threshold=half_open_success_threshold,
            )

        return _circuit_breakers[name]


def reset_all_circuit_breakers() -> None:
    """重置所有熔断器"""
    with _registry_lock:
        for circuit in _circuit_breakers.values():
            circuit.reset()

        logger.info(f"已重置 {len(_circuit_breakers)} 个熔断器")


def get_all_circuit_breakers() -> Dict[str, CircuitBreaker]:
    """获取所有注册的熔断器

    Returns:
        名称与熔断器实例的映射字典
    """
    with _registry_lock:
        return _circuit_breakers.copy()


def get_all_circuit_stats() -> Dict[str, Dict[str, Any]]:
    """获取所有熔断器的统计信息

    Returns:
        包含所有熔断器统计信息的字典
    """
    with _registry_lock:
        return {name: breaker.get_stats() for name, breaker in _circuit_breakers.items()}
