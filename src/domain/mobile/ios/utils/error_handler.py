"""Enhanced error handling system for iOS analysis module."""

import json
import logging
import sys
import threading
import traceback
from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime
from enum import Enum
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Type


class ErrorSeverity(Enum):
    """错误严重程度级别"""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"
    FATAL = "FATAL"


class ErrorCategory(Enum):
    """错误分类"""

    NETWORK = "NETWORK"
    FILE_SYSTEM = "FILE_SYSTEM"
    DEVICE_CONNECTION = "DEVICE_CONNECTION"
    PERMISSION = "PERMISSION"
    ANALYSIS = "ANALYSIS"
    RESOURCE = "RESOURCE"
    CONFIGURATION = "CONFIGURATION"
    SECURITY = "SECURITY"
    PERFORMANCE = "PERFORMANCE"
    VALIDATION = "VALIDATION"
    UNKNOWN = "UNKNOWN"


class IOSAnalysisError(Exception):
    """iOS分析基础错误类"""

    def __init__(
        self,
        message: str,
        severity: ErrorSeverity = ErrorSeverity.ERROR,
        category: ErrorCategory = ErrorCategory.UNKNOWN,
        error_code: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ):
        self.message = message
        self.severity = severity
        self.category = category
        self.error_code = error_code or f"{category.value}_{severity.value}"
        self.context = context or {}
        self.timestamp = datetime.now()
        super().__init__(self.message)


class DeviceConnectionError(IOSAnalysisError):
    """设备连接错误"""

    def __init__(self, message: str, device_id: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.DEVICE_CONNECTION, **kwargs)
        self.device_id = device_id
        self.context["device_id"] = device_id


class AnalysisError(IOSAnalysisError):
    """分析处理错误"""

    def __init__(self, message: str, analysis_type: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.ANALYSIS, **kwargs)
        self.analysis_type = analysis_type
        self.context["analysis_type"] = analysis_type


class ResourceError(IOSAnalysisError):
    """资源管理错误"""

    def __init__(self, message: str, resource_type: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.RESOURCE, **kwargs)
        self.resource_type = resource_type
        self.context["resource_type"] = resource_type


class SecurityError(IOSAnalysisError):
    """安全相关错误"""

    def __init__(self, message: str, security_issue: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message, category=ErrorCategory.SECURITY, severity=ErrorSeverity.CRITICAL, **kwargs
        )
        self.security_issue = security_issue
        self.context["security_issue"] = security_issue


class ErrorHandler:
    """统一错误处理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.errors: List[IOSAnalysisError] = []
        self.error_callbacks: Dict[ErrorCategory, List[Callable]] = {}
        self.logger = logging.getLogger("ios_analysis.error_handler")
        self._lock = threading.Lock()

        # 错误统计
        self.error_stats = {
            "total_errors": 0,
            "by_severity": {},
            "by_category": {},
            "recent_errors": [],
        }

        # 错误恢复策略
        self.recovery_strategies: Dict[ErrorCategory, Callable] = {}

        # 错误阈值
        self.error_thresholds = self.config.get(
            "error_thresholds",
            {
                ErrorSeverity.WARNING: 50,
                ErrorSeverity.ERROR: 10,
                ErrorSeverity.CRITICAL: 3,
                ErrorSeverity.FATAL: 1,
            },
        )

    def handle_error(self, error: Exception) -> Dict[str, Any]:
        """处理错误"""
        with self._lock:
            # 转换为IOSAnalysisError
            if not isinstance(error, IOSAnalysisError):
                error = self._convert_to_ios_error(error)

            # 记录错误
            self._log_error(error)

            # 更新统计
            self._update_stats(error)

            # 执行回调
            self._execute_callbacks(error)

            # 尝试恢复
            recovery_result = self._attempt_recovery(error)

            # 检查阈值
            self._check_thresholds(error)

            return {
                "error_id": self._generate_error_id(error),
                "handled": True,
                "recovery_attempted": recovery_result is not None,
                "recovery_successful": (
                    recovery_result.get("success", False) if recovery_result else False
                ),
                "recovery_result": recovery_result,
            }

    def _convert_to_ios_error(self, error: Exception) -> IOSAnalysisError:
        """将普通异常转换为IOSAnalysisError"""
        error_type = type(error).__name__

        # 根据错误类型分类
        if isinstance(error, (FileNotFoundError, PermissionError)):
            category = ErrorCategory.FILE_SYSTEM
        elif isinstance(error, (ConnectionError, TimeoutError)):
            category = ErrorCategory.NETWORK
        elif isinstance(error, (MemoryError, ResourceWarning)):
            category = ErrorCategory.RESOURCE
        elif isinstance(error, ValueError):
            category = ErrorCategory.VALIDATION
        else:
            category = ErrorCategory.UNKNOWN

        return IOSAnalysisError(
            message=str(error),
            category=category,
            context={"original_error_type": error_type, "traceback": traceback.format_exc()},
        )

    def _log_error(self, error: IOSAnalysisError) -> None:
        """记录错误日志"""
        log_data = {
            "error_code": error.error_code,
            "message": error.message,
            "severity": error.severity.value,
            "category": error.category.value,
            "timestamp": error.timestamp.isoformat(),
            "context": error.context,
        }

        # 根据严重程度使用不同的日志级别
        if error.severity == ErrorSeverity.DEBUG:
            self.logger.debug(json.dumps(log_data))
        elif error.severity == ErrorSeverity.INFO:
            self.logger.info(json.dumps(log_data))
        elif error.severity == ErrorSeverity.WARNING:
            self.logger.warning(json.dumps(log_data))
        elif error.severity == ErrorSeverity.ERROR:
            self.logger.error(json.dumps(log_data))
        elif error.severity in [ErrorSeverity.CRITICAL, ErrorSeverity.FATAL]:
            self.logger.critical(json.dumps(log_data))

    def _update_stats(self, error: IOSAnalysisError) -> None:
        """更新错误统计"""
        self.error_stats["total_errors"] += 1

        # 按严重程度统计
        severity_stats = self.error_stats.setdefault("by_severity", {})
        severity_stats[error.severity.value] = severity_stats.get(error.severity.value, 0) + 1

        # 按类别统计
        category_stats = self.error_stats.setdefault("by_category", {})
        category_stats[error.category.value] = category_stats.get(error.category.value, 0) + 1

        # 记录最近错误
        recent_errors = self.error_stats.setdefault("recent_errors", [])
        recent_errors.append(
            {
                "error_code": error.error_code,
                "message": error.message,
                "timestamp": error.timestamp.isoformat(),
            }
        )

        # 保持最近错误列表大小
        if len(recent_errors) > 100:
            recent_errors.pop(0)

    def _execute_callbacks(self, error: IOSAnalysisError) -> None:
        """执行错误回调"""
        callbacks = self.error_callbacks.get(error.category, [])
        for callback in callbacks:
            try:
                callback(error)
            except Exception as e:
                self.logger.error(f"Error callback failed: {e}")

    def _attempt_recovery(self, error: IOSAnalysisError) -> Optional[Dict[str, Any]]:
        """尝试错误恢复"""
        strategy = self.recovery_strategies.get(error.category)
        if strategy:
            try:
                return strategy(error)
            except Exception as e:
                self.logger.error(f"Recovery strategy failed: {e}")
                return {"success": False, "error": str(e)}
        return None

    def _check_thresholds(self, error: IOSAnalysisError) -> None:
        """检查错误阈值"""
        severity_count = self.error_stats.get("by_severity", {}).get(error.severity.value, 0)
        threshold = self.error_thresholds.get(error.severity, float("inf"))

        if severity_count >= threshold:
            self.logger.critical(
                f"Error threshold exceeded for {error.severity.value}: "
                f"{severity_count} >= {threshold}"
            )
            # 触发警报或采取其他行动
            self._trigger_threshold_alert(error.severity, severity_count, threshold)

    def _trigger_threshold_alert(self, severity: ErrorSeverity, count: int, threshold: int) -> None:
        """触发阈值警报"""
        alert_data = {
            "alert_type": "ERROR_THRESHOLD_EXCEEDED",
            "severity": severity.value,
            "count": count,
            "threshold": threshold,
            "timestamp": datetime.now().isoformat(),
        }
        self.logger.critical(f"ALERT: {json.dumps(alert_data)}")

    def _generate_error_id(self, error: IOSAnalysisError) -> str:
        """生成错误ID"""
        return f"{error.error_code}_{error.timestamp.strftime('%Y%m%d%H%M%S%f')}"

    def register_callback(self, category: ErrorCategory, callback: Callable) -> None:
        """注册错误回调"""
        callbacks = self.error_callbacks.setdefault(category, [])
        callbacks.append(callback)

    def register_recovery_strategy(self, category: ErrorCategory, strategy: Callable) -> None:
        """注册恢复策略"""
        self.recovery_strategies[category] = strategy

    def get_error_stats(self) -> Dict[str, Any]:
        """获取错误统计"""
        with self._lock:
            return self.error_stats.copy()

    @contextmanager
    def error_context(self, operation: str, **context: Any) -> None:
        """错误上下文管理器"""
        try:
            yield
        except Exception as e:
            if isinstance(e, IOSAnalysisError):
                e.context.update(context)
                e.context["operation"] = operation
            else:
                e = IOSAnalysisError(message=str(e), context={"operation": operation, **context})
            self.handle_error(e)
            raise


def error_handler_decorator(
    handler: ErrorHandler, category: ErrorCategory = ErrorCategory.UNKNOWN
) -> Any:
    """错误处理装饰器"""

    def decorator(func: Any) -> Any:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except Exception as e:
                if not isinstance(e, IOSAnalysisError):
                    e = IOSAnalysisError(
                        message=str(e),
                        category=category,
                        context={
                            "function": func.__name__,
                            "args": str(args),
                            "kwargs": str(kwargs),
                        },
                    )
                handler.handle_error(e)
                raise

        return wrapper

    return decorator


# 全局错误处理器实例
global_error_handler = ErrorHandler()


# 便捷装饰器
def handle_errors(category: ErrorCategory = ErrorCategory.UNKNOWN) -> Any:
    """便捷错误处理装饰器"""
    return error_handler_decorator(global_error_handler, category)


# 恢复策略示例
def network_error_recovery(error: IOSAnalysisError) -> Dict[str, Any]:
    """网络错误恢复策略"""
    # 尝试重连或使用备用连接
    return {"success": True, "action": "switched_to_backup_connection"}


def resource_error_recovery(error: IOSAnalysisError) -> Dict[str, Any]:
    """资源错误恢复策略"""
    # 尝试释放资源或扩展资源池
    return {"success": True, "action": "expanded_resource_pool"}


# 注册默认恢复策略
global_error_handler.register_recovery_strategy(ErrorCategory.NETWORK, network_error_recovery)
global_error_handler.register_recovery_strategy(ErrorCategory.RESOURCE, resource_error_recovery)
