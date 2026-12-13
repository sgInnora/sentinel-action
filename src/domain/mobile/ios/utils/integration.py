"""Integration module for error handling and logging systems."""

import functools
from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict, Optional, Type

from .error_handler import (
    AnalysisError,
    DeviceConnectionError,
    ErrorCategory,
    ErrorHandler,
    ErrorSeverity,
    IOSAnalysisError,
    ResourceError,
    SecurityError,
    handle_errors,
)
from .logger import CustomLogger, LogCategory, LoggerManager, LogLevel, get_logger


class IOSAnalysisSystem:
    """iOS分析系统集成类"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

        # 初始化错误处理器
        self.error_handler = ErrorHandler(self.config.get("error_handler", {}))

        # 初始化日志管理器
        self.logger_manager = LoggerManager(self.config.get("logger", {}))

        # 系统日志器
        self.logger = get_logger("ios_analysis_system", LogCategory.SYSTEM)

        # 设置错误回调
        self._setup_error_callbacks()

        # 设置错误恢复策略
        self._setup_recovery_strategies()

        self.logger.info_with_context(
            "iOS Analysis System initialized", context={"config": self.config}
        )

    def _setup_error_callbacks(self) -> None:
        """设置错误回调"""

        # 设备连接错误回调
        def device_error_callback(error: IOSAnalysisError) -> None:
            self.logger.error_with_context(
                f"Device connection error: {error.message}",
                context=error.context,
                tags=["device", "error"],
            )

        self.error_handler.register_callback(ErrorCategory.DEVICE_CONNECTION, device_error_callback)

        # 安全错误回调
        def security_error_callback(error: IOSAnalysisError) -> None:
            self.logger.critical_with_context(
                f"Security error: {error.message}",
                context=error.context,
                tags=["security", "critical"],
            )
            # 可以发送警报或触发其他安全响应

        self.error_handler.register_callback(ErrorCategory.SECURITY, security_error_callback)

    def _setup_recovery_strategies(self) -> Any:
        """设置错误恢复策略"""

        # 设备连接恢复策略
        def device_recovery(error: IOSAnalysisError) -> Dict[str, Any]:
            self.logger.info_with_context(
                "Attempting device connection recovery",
                context={"device_id": error.context.get("device_id")},
            )

            # 尝试重连设备
            # 这里应该调用实际的设备重连逻辑

            return {"success": True, "action": "device_reconnected", "retry_count": 1}

        self.error_handler.register_recovery_strategy(
            ErrorCategory.DEVICE_CONNECTION, device_recovery
        )

        # 资源错误恢复策略
        def resource_recovery(error: IOSAnalysisError) -> Dict[str, Any]:
            self.logger.info_with_context(
                "Attempting resource recovery",
                context={"resource_type": error.context.get("resource_type")},
            )

            # 清理资源或扩展资源池
            # 这里应该调用实际的资源管理逻辑

            return {
                "success": True,
                "action": "resources_cleaned_or_expanded",
                "freed_memory": "100MB",
            }

        self.error_handler.register_recovery_strategy(ErrorCategory.RESOURCE, resource_recovery)


def with_error_handling(
    category: ErrorCategory = ErrorCategory.UNKNOWN, severity: ErrorSeverity = ErrorSeverity.ERROR
):
    """错误处理装饰器（带日志集成）"""

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            logger = get_logger(func.__module__, LogCategory.SYSTEM)

            try:
                # 记录函数调用
                logger.debug_with_context(
                    f"Calling function: {func.__name__}",
                    context={
                        "args": str(args)[:100],  # 限制长度
                        "kwargs": str(kwargs)[:100],
                    },
                )

                result = func(*args, **kwargs)

                # 记录成功完成
                logger.debug_with_context(
                    f"Function completed: {func.__name__}", metrics={"success": True}
                )

                return result

            except Exception as e:
                # 转换为IOSAnalysisError
                if not isinstance(e, IOSAnalysisError):
                    e = IOSAnalysisError(
                        message=str(e),
                        category=category,
                        severity=severity,
                        context={
                            "function": func.__name__,
                            "module": func.__module__,
                            "args": str(args)[:100],
                            "kwargs": str(kwargs)[:100],
                        },
                    )

                # 记录错误
                logger.error_with_context(
                    f"Function failed: {func.__name__}",
                    context=e.context,
                    metrics={"success": False},
                    exc_info=True,
                )

                # 处理错误
                global_system.error_handler.handle_error(e)

                raise

        return wrapper

    return decorator


def with_operation_logging(operation_name: str, category: LogCategory = LogCategory.SYSTEM) -> Any:
    """操作日志装饰器"""

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            logger = get_logger(func.__module__, category)

            with logger.operation_context(
                operation_name, function=func.__name__, module=func.__module__
            ):
                return func(*args, **kwargs)

        return wrapper

    return decorator


# 创建全局系统实例
global_system = IOSAnalysisSystem()


# 便捷函数
def log_error(error: Exception, category: ErrorCategory = ErrorCategory.UNKNOWN) -> Any:
    """记录并处理错误"""
    return global_system.error_handler.handle_error(error)


def get_error_stats() -> Dict[str, Any]:
    """获取错误统计"""
    return global_system.error_handler.get_error_stats()


def get_log_stats() -> Dict[str, Any]:
    """获取日志统计"""
    return global_system.logger_manager.get_stats()


def cleanup_logs(days: int = 30) -> None:
    """清理旧日志"""
    global_system.logger_manager.cleanup_old_logs(days)


# 集成到现有组件的示例
class EnhancedIOSComponent:
    """增强的iOS组件基类（带错误处理和日志）"""

    def __init__(self, name: str, category: LogCategory = LogCategory.SYSTEM) -> None:
        self.name = name
        self.logger = get_logger(name, category)
        self.error_handler = global_system.error_handler

        self.logger.info_with_context(
            f"Component initialized: {name}", context={"type": self.__class__.__name__}
        )

    @with_error_handling(category=ErrorCategory.ANALYSIS)
    @with_operation_logging("analyze", category=LogCategory.ANALYSIS)
    def analyze(self, data: Any) -> Dict[str, Any]:
        """分析方法示例"""
        # 实际的分析逻辑
        if not data:
            raise AnalysisError("No data provided for analysis")

        result = {"status": "completed", "data_size": len(str(data))}

        self.logger.info_with_context(
            "Analysis completed", metrics={"data_size": result["data_size"]}
        )

        return result

    @with_error_handling(category=ErrorCategory.RESOURCE)
    def manage_resources(self) -> None:
        """资源管理方法示例"""
        with self.logger.operation_context("resource_management"):
            # 检查资源使用
            if self._check_resource_usage() > 0.8:
                raise ResourceError("Resource usage too high", resource_type="memory")

            # 清理资源
            self._cleanup_resources()

    def _check_resource_usage(self) -> float:
        """检查资源使用率"""
        # 实际的资源检查逻辑
        return 0.7

    def _cleanup_resources(self) -> None:
        """清理资源"""
        self.logger.debug_with_context("Cleaning up resources", context={"component": self.name})


# 工具函数
def setup_component_logging(
    component: Any, name: Optional[str] = None, category: LogCategory = LogCategory.SYSTEM
):
    """为现有组件设置日志"""
    if not name:
        name = component.__class__.__name__

    component.logger = get_logger(name, category)

    # 添加便捷方法
    component.log_debug = component.logger.debug_with_context
    component.log_info = component.logger.info_with_context
    component.log_warning = component.logger.warning_with_context
    component.log_error = component.logger.error_with_context
    component.log_critical = component.logger.critical_with_context


def setup_component_error_handling(component: Any) -> None:
    """为现有组件设置错误处理"""
    component.error_handler = global_system.error_handler

    # 添加便捷方法
    component.handle_error = component.error_handler.handle_error
    component.register_error_callback = component.error_handler.register_callback
    component.register_recovery_strategy = component.error_handler.register_recovery_strategy
