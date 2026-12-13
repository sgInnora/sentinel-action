"""Enhanced logging system for iOS analysis module."""

import gzip
import json
import logging
import logging.handlers
import os
import queue
import shutil
import sys
import threading
from contextlib import contextmanager
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


class LogLevel(Enum):
    """日志级别"""

    DEBUG = logging.DEBUG
    INFO = logging.INFO
    WARNING = logging.WARNING
    ERROR = logging.ERROR
    CRITICAL = logging.CRITICAL


class LogFormat(Enum):
    """日志格式"""

    JSON = "json"
    TEXT = "text"
    STRUCTURED = "structured"


class LogCategory(Enum):
    """日志分类"""

    ANALYSIS = "analysis"
    DEVICE = "device"
    NETWORK = "network"
    SECURITY = "security"
    PERFORMANCE = "performance"
    SYSTEM = "system"
    USER = "user"
    AUDIT = "audit"


class CustomJsonFormatter(logging.Formatter):
    """自定义JSON格式化器"""

    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": datetime.fromtimestamp(record.created).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "thread": record.thread,
            "thread_name": record.threadName,
            "process": record.process,
            "process_name": record.processName,
        }

        # 添加额外字段
        if hasattr(record, "category"):
            log_data["category"] = record.category

        if hasattr(record, "context"):
            log_data["context"] = record.context

        if hasattr(record, "metrics"):
            log_data["metrics"] = record.metrics

        if hasattr(record, "tags"):
            log_data["tags"] = record.tags

        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_data, ensure_ascii=False)


class StructuredFormatter(logging.Formatter):
    """结构化日志格式化器"""

    def format(self, record: logging.LogRecord) -> str:
        # 基础格式
        base_format = (
            f"[{datetime.fromtimestamp(record.created).isoformat()}] "
            f"[{record.levelname:8}] "
            f"[{record.name}] "
        )

        # 添加分类
        if hasattr(record, "category"):
            base_format += f"[{record.category}] "

        # 添加消息
        base_format += record.getMessage()

        # 添加上下文
        if hasattr(record, "context"):
            base_format += f" | Context: {json.dumps(record.context)}"

        # 添加指标
        if hasattr(record, "metrics"):
            base_format += f" | Metrics: {json.dumps(record.metrics)}"

        # 添加标签
        if hasattr(record, "tags"):
            base_format += f" | Tags: {record.tags}"

        # 添加位置信息
        base_format += f" | ({record.module}.{record.funcName}:{record.lineno})"

        # 添加异常信息
        if record.exc_info:
            base_format += f"\nException: {self.formatException(record.exc_info)}"

        return base_format


class AsyncRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """异步旋转文件处理器"""

    def __init__(
        self,
        filename: str,
        mode: str = "a",
        maxBytes: int = 0,
        backupCount: int = 0,
        encoding: Optional[str] = None,
        delay: bool = False,
        compress: bool = True,
    ):
        super().__init__(filename, mode, maxBytes, backupCount, encoding, delay)
        self.compress = compress
        self.queue = queue.Queue(-1)
        self.thread = threading.Thread(target=self._process_queue)
        self.thread.daemon = True
        self.thread.start()

    def emit(self, record: logging.LogRecord) -> None:
        """异步写入日志"""
        self.queue.put(record)

    def _process_queue(self) -> None:
        """处理日志队列"""
        while True:
            try:
                record = self.queue.get()
                if record is None:
                    break
                super().emit(record)
            except Exception:
                # 忽略错误，避免影响主线程
                pass

    def doRollover(self) -> None:
        """执行日志滚动"""
        super().doRollover()

        # 压缩旧日志文件
        if self.compress and self.backupCount > 0:
            for i in range(self.backupCount - 1, 0, -1):
                sfn = f"{self.baseFilename}.{i}"
                dfn = f"{self.baseFilename}.{i}.gz"

                if os.path.exists(sfn) and not os.path.exists(dfn):
                    with open(sfn, "rb") as f_in:
                        with gzip.open(dfn, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out)
                    os.remove(sfn)

    def close(self) -> None:
        """关闭处理器"""
        self.queue.put(None)
        self.thread.join()
        super().close()


class LoggerManager:
    """日志管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.loggers: Dict[str, logging.Logger] = {}
        self.handlers: Dict[str, logging.Handler] = {}
        self._lock = threading.Lock()

        # 默认配置
        self.default_config = {
            "root_level": LogLevel.INFO,
            "log_format": LogFormat.STRUCTURED,
            "log_dir": Path("logs/ios_analysis"),
            "max_bytes": 100 * 1024 * 1024,  # 100MB
            "backup_count": 10,
            "enable_console": True,
            "enable_file": True,
            "enable_compression": True,
            "categories": list(LogCategory),
        }

        # 合并配置
        self.config = {**self.default_config, **self.config}

        # 初始化
        self._setup_logging()

    def _setup_logging(self) -> None:
        """设置日志系统"""
        # 创建日志目录
        log_dir = Path(self.config["log_dir"])
        log_dir.mkdir(parents=True, exist_ok=True)

        # 设置根日志器
        root_logger = logging.getLogger()
        root_logger.setLevel(self.config["root_level"].value)

        # 清除现有处理器
        root_logger.handlers.clear()

        # 添加控制台处理器
        if self.config["enable_console"]:
            console_handler = self._create_console_handler()
            root_logger.addHandler(console_handler)
            self.handlers["console"] = console_handler

        # 添加文件处理器
        if self.config["enable_file"]:
            # 主日志文件
            main_file_handler = self._create_file_handler("main.log")
            root_logger.addHandler(main_file_handler)
            self.handlers["main_file"] = main_file_handler

            # 错误日志文件
            error_file_handler = self._create_file_handler("error.log", LogLevel.ERROR)
            root_logger.addHandler(error_file_handler)
            self.handlers["error_file"] = error_file_handler

            # 分类日志文件
            for category in self.config["categories"]:
                category_handler = self._create_file_handler(
                    f"{category.value}.log", category=category
                )
                self.handlers[f"{category.value}_file"] = category_handler

    def _create_console_handler(self) -> logging.StreamHandler:
        """创建控制台处理器"""
        handler = logging.StreamHandler(sys.stdout)
        handler.setLevel(logging.INFO)

        if self.config["log_format"] == LogFormat.JSON:
            handler.setFormatter(CustomJsonFormatter())
        else:
            handler.setFormatter(StructuredFormatter())

        return handler

    def _create_file_handler(
        self,
        filename: str,
        level: Optional[LogLevel] = None,
        category: Optional[LogCategory] = None,
    ) -> logging.Handler:
        """创建文件处理器"""
        file_path = Path(self.config["log_dir"]) / filename

        handler = AsyncRotatingFileHandler(
            filename=str(file_path),
            maxBytes=self.config["max_bytes"],
            backupCount=self.config["backup_count"],
            encoding="utf-8",
            compress=self.config["enable_compression"],
        )

        if level:
            handler.setLevel(level.value)
        else:
            handler.setLevel(self.config["root_level"].value)

        if self.config["log_format"] == LogFormat.JSON:
            handler.setFormatter(CustomJsonFormatter())
        else:
            handler.setFormatter(StructuredFormatter())

        # 添加过滤器以处理分类
        if category:
            handler.addFilter(lambda record: getattr(record, "category", None) == category.value)

        return handler

    def get_logger(self, name: str, category: Optional[LogCategory] = None) -> "StructuredLogger":
        """获取日志器"""
        with self._lock:
            if name not in self.loggers:
                logger = StructuredLogger(name, self, category)
                self.loggers[name] = logger
            return self.loggers[name]

    def update_log_level(self, level: LogLevel, logger_name: Optional[str] = None) -> None:
        """更新日志级别"""
        with self._lock:
            if logger_name:
                if logger_name in self.loggers:
                    self.loggers[logger_name].setLevel(level.value)
            else:
                logging.getLogger().setLevel(level.value)
                for logger in self.loggers.values():
                    logger.setLevel(level.value)

    def add_handler(self, handler: logging.Handler, logger_name: Optional[str] = None) -> None:
        """添加处理器"""
        with self._lock:
            if logger_name:
                if logger_name in self.loggers:
                    self.loggers[logger_name].addHandler(handler)
            else:
                logging.getLogger().addHandler(handler)

    def remove_handler(self, handler_name: str) -> None:
        """移除处理器"""
        with self._lock:
            if handler_name in self.handlers:
                handler = self.handlers[handler_name]
                logging.getLogger().removeHandler(handler)
                handler.close()
                del self.handlers[handler_name]

    def get_stats(self) -> Dict[str, Any]:
        """获取日志统计"""
        stats = {
            "total_loggers": len(self.loggers),
            "total_handlers": len(self.handlers),
            "handlers": list(self.handlers.keys()),
            "log_dir": str(self.config["log_dir"]),
            "log_files": [],
        }

        # 获取日志文件信息
        log_dir = Path(self.config["log_dir"])
        if log_dir.exists():
            for file in log_dir.glob("*.log*"):
                stats["log_files"].append(
                    {
                        "name": file.name,
                        "size": file.stat().st_size,
                        "modified": datetime.fromtimestamp(file.stat().st_mtime).isoformat(),
                    }
                )

        return stats

    def cleanup_old_logs(self, days: int = 30) -> None:
        """清理旧日志"""
        log_dir = Path(self.config["log_dir"])
        cutoff_time = datetime.now().timestamp() - (days * 24 * 60 * 60)

        for file in log_dir.glob("*.log*"):
            if file.stat().st_mtime < cutoff_time:
                file.unlink()


class StructuredLogger(logging.Logger):
    """自定义日志器"""

    def __init__(
        self, name: str, manager: LoggerManager, category: Optional[LogCategory] = None
    ) -> None:
        super().__init__(name)
        self.logger_manager = manager  # Renamed to avoid conflict with logging.Logger.manager
        self.category = category
        self._setup_logger()

    def _setup_logger(self) -> None:
        """设置日志器"""
        # 从管理器继承配置
        self.setLevel(self.logger_manager.config["root_level"].value)

        # 添加分类处理器
        if self.category and self.category.value in self.logger_manager.handlers:
            handler_name = f"{self.category.value}_file"
            if handler_name in self.logger_manager.handlers:
                self.addHandler(self.logger_manager.handlers[handler_name])

    def log_with_context(
        self,
        level: int,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        metrics: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        exc_info: bool = False,
    ):
        """带上下文的日志记录"""
        extra = {}

        if self.category:
            extra["category"] = self.category.value

        if context:
            extra["context"] = context

        if metrics:
            extra["metrics"] = metrics

        if tags:
            extra["tags"] = tags

        self.log(level, message, exc_info=exc_info, extra=extra)

    def debug_with_context(self, message: str, **kwargs: Any) -> None:
        """调试日志"""
        self.log_with_context(logging.DEBUG, message, **kwargs)

    def info_with_context(self, message: str, **kwargs: Any) -> None:
        """信息日志"""
        self.log_with_context(logging.INFO, message, **kwargs)

    def warning_with_context(self, message: str, **kwargs: Any) -> None:
        """警告日志"""
        self.log_with_context(logging.WARNING, message, **kwargs)

    def error_with_context(self, message: str, **kwargs: Any) -> None:
        """错误日志"""
        self.log_with_context(logging.ERROR, message, **kwargs)

    def critical_with_context(self, message: str, **kwargs: Any) -> None:
        """严重错误日志"""
        self.log_with_context(logging.CRITICAL, message, **kwargs)

    @contextmanager
    def operation_context(self, operation: str, **context: Any) -> None:
        """操作上下文管理器"""
        start_time = datetime.now()

        self.info_with_context(
            f"Starting operation: {operation}",
            context=context,
            metrics={"start_time": start_time.isoformat()},
        )

        try:
            yield
        except Exception as e:
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            self.error_with_context(
                f"Operation failed: {operation}",
                context={**context, "error": str(e)},
                metrics={"duration": duration, "success": False},
                exc_info=True,
            )
            raise
        else:
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            self.info_with_context(
                f"Operation completed: {operation}",
                context=context,
                metrics={"duration": duration, "success": True},
            )


# 全局日志管理器
global_logger_manager = LoggerManager()


# 便捷函数
def get_logger(name: str, category: Optional[LogCategory] = None) -> StructuredLogger:
    """获取日志器"""
    return global_logger_manager.get_logger(name, category)


# 预定义日志器
analysis_logger = get_logger("ios_analysis", LogCategory.ANALYSIS)
device_logger = get_logger("ios_device", LogCategory.DEVICE)
security_logger = get_logger("ios_security", LogCategory.SECURITY)
performance_logger = get_logger("ios_performance", LogCategory.PERFORMANCE)
audit_logger = get_logger("ios_audit", LogCategory.AUDIT)
