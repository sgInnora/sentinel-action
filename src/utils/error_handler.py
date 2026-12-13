#!/usr/bin/env python3
"""
错误处理模块

提供统一的错误处理机制，包括错误记录、重试机制、恢复策略和上下文管理。
设计用于提高系统的健壮性和可靠性。
"""

import logging
import os
import sys
import time
import traceback
from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Type, Union


# 设置日志记录器
logger = logging.getLogger("sentinel.error_handler")


class ErrorLevel(Enum):
    """错误级别枚举"""

    DEBUG = 10
    INFO = 20
    WARNING = 30
    ERROR = 40
    CRITICAL = 50


class RecoveryAction(Enum):
    """恢复操作枚举"""

    RETRY = "retry"  # 重试操作
    FALLBACK = "fallback"  # 使用替代方案
    SKIP = "skip"  # 跳过错误
    ABORT = "abort"  # 中止操作
    NOTIFY = "notify"  # 仅通知


class ErrorContext:
    """错误上下文类，包含错误相关的所有信息"""

    def __init__(
        self,
        operation: str,
        error: Optional[Exception] = None,
        error_message: Optional[str] = None,
        error_level: ErrorLevel = ErrorLevel.ERROR,
        timestamp: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化错误上下文

        Args:
            operation: 发生错误的操作名称
            error: 实际的异常对象
            error_message: 错误消息
            error_level: 错误级别
            timestamp: 错误发生时间戳
            details: 其他错误详情
        """
        self.operation = operation
        self.error = error
        self.error_message = error_message or (str(error) if error else "Unknown error")
        self.error_level = error_level
        self.timestamp = timestamp or time.time()
        self.details = details or {}
        self.traceback = None

        # 如果有异常，捕获堆栈跟踪
        if error:
            self.traceback = traceback.format_exc()
            self.error_type = type(error).__name__
            self.details["error_type"] = self.error_type
        else:
            self.error_type = "NoException"

        # 记录尝试次数
        self.attempts = 0

        # 记录是否已解决
        self.resolved = False
        self.resolution_time = None
        self.resolution_action = None

    def mark_resolved(self, action: RecoveryAction) -> None:
        """
        标记错误已解决

        Args:
            action: 解决错误的操作
        """
        self.resolved = True
        self.resolution_time = time.time()
        self.resolution_action = action

    def increment_attempts(self) -> int:
        """
        增加尝试次数

        Returns:
            当前尝试次数
        """
        self.attempts += 1
        return self.attempts

    def get_duration(self) -> float:
        """
        获取错误持续时间

        Returns:
            错误持续时间（秒）
        """
        end_time = self.resolution_time if self.resolved else time.time()
        return end_time - self.timestamp

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            错误上下文字典
        """
        return {
            "operation": self.operation,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "error_level": self.error_level.name,
            "timestamp": self.timestamp,
            "datetime": datetime.fromtimestamp(self.timestamp).isoformat(),
            "details": self.details,
            "traceback": self.traceback,
            "attempts": self.attempts,
            "resolved": self.resolved,
            "resolution_time": self.resolution_time,
            "resolution_action": self.resolution_action.name if self.resolution_action else None,
            "duration": self.get_duration(),
        }

    def __str__(self) -> str:
        """字符串表示"""
        status = "已解决" if self.resolved else "未解决"
        return f"错误[{self.error_level.name}]: {self.operation} - {self.error_message} ({status})"


class ErrorHandler:
    """错误处理器，提供统一的错误处理机制"""

    def __init__(
        self,
        max_retries: int = 3,
        retry_delay: float = 1.0,
        error_log_path: Optional[str] = None,
        error_callbacks: Optional[Dict[ErrorLevel, List[Callable]]] = None,
    ):
        """
        初始化错误处理器

        Args:
            max_retries: 最大重试次数
            retry_delay: 重试延迟（秒）
            error_log_path: 错误日志文件路径
            error_callbacks: 错误回调函数字典
        """
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self.error_log_path = error_log_path
        self.error_callbacks = error_callbacks or {}

        # 初始化错误历史
        self.error_history: List[ErrorContext] = []
        self.max_history_size = 1000  # 最大历史记录数

        # 初始化日志文件
        if error_log_path:
            log_dir = os.path.dirname(error_log_path)
            if log_dir and not os.path.exists(log_dir):
                os.makedirs(log_dir, exist_ok=True)

    def handle_error(
        self,
        context: ErrorContext,
        recovery_action: RecoveryAction = RecoveryAction.NOTIFY,
        fallback_value: Any = None,
    ) -> Tuple[bool, Any]:
        """
        处理错误

        Args:
            context: 错误上下文
            recovery_action: 恢复操作
            fallback_value: 回退值（用于FALLBACK操作）

        Returns:
            (处理是否成功, 可能的返回值)
        """
        # 添加到错误历史
        self._add_to_history(context)

        # 记录错误
        self._log_error(context)

        # 调用错误回调
        self._execute_callbacks(context)

        # 执行恢复操作
        result = False
        return_value = None

        if recovery_action == RecoveryAction.RETRY:
            # 重试操作在try_operation方法中处理
            pass
        elif recovery_action == RecoveryAction.FALLBACK:
            # 使用回退值
            result = True
            return_value = fallback_value
            context.mark_resolved(RecoveryAction.FALLBACK)
        elif recovery_action == RecoveryAction.SKIP:
            # 跳过错误
            result = True
            context.mark_resolved(RecoveryAction.SKIP)
        elif recovery_action == RecoveryAction.ABORT:
            # 中止操作
            result = False
            context.mark_resolved(RecoveryAction.ABORT)
        elif recovery_action == RecoveryAction.NOTIFY:
            # 仅通知
            result = False
            context.mark_resolved(RecoveryAction.NOTIFY)

        return result, return_value

    def try_operation(
        self,
        operation: str,
        func: Callable,
        *args: Any,
        max_retries: Optional[int] = None,
        retry_delay: Optional[float] = None,
        error_level: ErrorLevel = ErrorLevel.ERROR,
        fallback_value: Any = None,
        **kwargs: Any,
    ) -> Tuple[bool, Any]:
        """
        尝试执行操作，自动处理重试

        Args:
            operation: 操作名称
            func: 要执行的函数
            *args: 函数参数
            max_retries: 最大重试次数，如果为None则使用默认值
            retry_delay: 重试延迟（秒），如果为None则使用默认值
            error_level: 错误级别
            fallback_value: 发生错误时的回退值
            **kwargs: 函数关键字参数

        Returns:
            (操作是否成功, 返回值或回退值)
        """
        # 使用指定值或默认值
        max_retries = max_retries if max_retries is not None else self.max_retries
        retry_delay = retry_delay if retry_delay is not None else self.retry_delay

        # 尝试执行操作
        attempt = 0
        error_context = None

        while attempt <= max_retries:
            try:
                # 执行操作
                result = func(*args, **kwargs)

                # 如果之前有错误，标记为已解决
                if error_context:
                    error_context.mark_resolved(RecoveryAction.RETRY)
                    self._add_to_history(error_context)

                return True, result

            except Exception as e:
                # 创建或更新错误上下文
                if not error_context:
                    error_context = ErrorContext(
                        operation=operation, error=e, error_level=error_level
                    )

                # 增加尝试次数
                attempt = error_context.increment_attempts()

                # 记录错误
                self._log_error(error_context, is_retry=(attempt > 1))

                # 检查是否还有重试机会
                if attempt <= max_retries:
                    # 等待重试
                    retry_wait = retry_delay * (2 ** (attempt - 1))  # 指数退避
                    logger.warning(
                        f"操作 '{operation}' 失败，{retry_wait:.1f}秒后重试 (尝试 {attempt}/{max_retries})"
                    )
                    time.sleep(retry_wait)

                else:
                    # 没有更多重试，使用回退值
                    self._add_to_history(error_context)
                    self._execute_callbacks(error_context)
                    return False, fallback_value

        # 不应该到达这里，但为安全起见返回失败
        return False, fallback_value

    @contextmanager
    def try_except_context(
        self,
        operation: str,
        error_level: ErrorLevel = ErrorLevel.ERROR,
        max_retries: Optional[int] = None,
        exception_types: Optional[List[Type[Exception]]] = None,
    ):
        """
        创建try-except上下文管理器

        Args:
            operation: 操作名称
            error_level: 错误级别
            max_retries: 最大重试次数（上下文管理器中记录为尝试次数）
            exception_types: 要捕获的异常类型列表，如果为None则捕获所有异常

        Yields:
            布尔值，表示操作是否成功
        """
        max_retries = max_retries if max_retries is not None else self.max_retries

        success = True
        try:
            yield success
        except Exception as e:
            # 检查是否要捕获此异常类型
            if exception_types and not any(isinstance(e, exc_type) for exc_type in exception_types):
                raise

            success = False
            error_context = ErrorContext(operation=operation, error=e, error_level=error_level)

            # 记录重试尝试次数
            for _ in range(max_retries + 1):
                error_context.increment_attempts()

            self._log_error(error_context)
            self._add_to_history(error_context)
            self._execute_callbacks(error_context)

    def _add_to_history(self, context: ErrorContext) -> None:
        """
        添加错误到历史记录

        Args:
            context: 错误上下文
        """
        self.error_history.append(context)

        # 限制历史记录大小
        if len(self.error_history) > self.max_history_size:
            self.error_history = self.error_history[-self.max_history_size :]

    def _log_error(self, context: ErrorContext, is_retry: bool = False) -> None:
        """
        记录错误到日志

        Args:
            context: 错误上下文
            is_retry: 是否为重试操作
        """
        # 选择日志级别
        log_level = {
            ErrorLevel.DEBUG: logging.DEBUG,
            ErrorLevel.INFO: logging.INFO,
            ErrorLevel.WARNING: logging.WARNING,
            ErrorLevel.ERROR: logging.ERROR,
            ErrorLevel.CRITICAL: logging.CRITICAL,
        }.get(context.error_level, logging.ERROR)

        # 构建日志消息
        retry_text = f"(重试 {context.attempts})" if is_retry else ""
        message = f"{context.operation}: {context.error_message} {retry_text}"

        # 记录到系统日志
        if context.traceback:
            logger.log(log_level, message, exc_info=(context.error if not is_retry else None))
        else:
            logger.log(log_level, message)

        # 记录到错误日志文件
        if self.error_log_path:
            try:
                with open(self.error_log_path, "a", encoding="utf-8") as f:
                    timestamp = datetime.fromtimestamp(context.timestamp).isoformat()
                    f.write(f"[{timestamp}] [{context.error_level.name}] {message}\n")

                    if context.traceback and not is_retry:
                        f.write(context.traceback)
                        f.write("\n\n")
            except Exception:
                # 如果无法写入错误日志，记录到系统日志
                logger.error(f"无法写入错误日志文件: {self.error_log_path}")

    def _execute_callbacks(self, context: ErrorContext) -> None:
        """
        执行错误回调函数

        Args:
            context: 错误上下文
        """
        # 获取此错误级别的回调函数
        callbacks = self.error_callbacks.get(context.error_level, [])

        # 执行所有回调
        for callback in callbacks:
            try:
                callback(context)
            except Exception as e:
                logger.error(f"执行错误回调时出错: {e!s}")

    def register_callback(
        self, error_level: ErrorLevel, callback: Callable[[ErrorContext], None]
    ) -> None:
        """
        注册错误回调函数

        Args:
            error_level: 错误级别
            callback: 回调函数
        """
        if error_level not in self.error_callbacks:
            self.error_callbacks[error_level] = []

        self.error_callbacks[error_level].append(callback)

    def get_error_history(
        self,
        operation: Optional[str] = None,
        error_level: Optional[ErrorLevel] = None,
        resolved: Optional[bool] = None,
    ) -> List[ErrorContext]:
        """
        获取错误历史

        Args:
            operation: 筛选特定操作的错误
            error_level: 筛选特定级别的错误
            resolved: 筛选已解决/未解决的错误

        Returns:
            符合条件的错误上下文列表
        """
        filtered_history = self.error_history

        # 应用筛选条件
        if operation:
            filtered_history = [e for e in filtered_history if e.operation == operation]

        if error_level:
            filtered_history = [e for e in filtered_history if e.error_level == error_level]

        if resolved is not None:
            filtered_history = [e for e in filtered_history if e.resolved == resolved]

        return filtered_history

    def get_error_stats(self) -> Dict[str, Any]:
        """
        获取错误统计信息

        Returns:
            错误统计字典
        """
        stats = {
            "total_errors": len(self.error_history),
            "resolved_errors": len([e for e in self.error_history if e.resolved]),
            "unresolved_errors": len([e for e in self.error_history if not e.resolved]),
            "by_level": {},
            "by_operation": {},
            "recent_errors": [],
        }

        # 按错误级别统计
        for level in ErrorLevel:
            count = len([e for e in self.error_history if e.error_level == level])
            stats["by_level"][level.name] = count

        # 按操作统计
        operation_counts = {}
        for error in self.error_history:
            operation_counts[error.operation] = operation_counts.get(error.operation, 0) + 1

        for op, count in sorted(operation_counts.items(), key=lambda x: x[1], reverse=True):
            stats["by_operation"][op] = count

        # 最近错误
        recent_errors = sorted(self.error_history, key=lambda e: e.timestamp, reverse=True)[:5]
        stats["recent_errors"] = [e.to_dict() for e in recent_errors]

        return stats

    def clear_history(self) -> None:
        """清空错误历史"""
        self.error_history.clear()
        logger.info("已清空错误历史")


# 全局错误处理器单例
_global_handler = None


def get_global_handler() -> ErrorHandler:
    """
    获取全局错误处理器实例

    Returns:
        全局错误处理器
    """
    global _global_handler

    if _global_handler is None:
        _global_handler = ErrorHandler(error_log_path="logs/errors.log")

    return _global_handler
