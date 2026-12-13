"""
AutoGDB高级进程管理模块

本模块实现了AutoGDB的高级进程管理功能，基于核心的Binary Analysis Process Manager，
提供了针对GDB调试和分析场景的进程创建、监控和资源管理能力。
模块与AsyncResourceManager无缝集成，支持资源依赖跟踪和安全的并发访问控制。

更新 (2025-04-06):
- 重构了进程管理系统，集成了核心Process Manager
- 增强了异常处理和错误恢复机制
- 优化了资源管理和清理流程
- 添加了进程监控和自动重启能力
"""

import asyncio
import json
import logging
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple, TypeVar, Union

import psutil


# Define OutputCallback type
OutputCallback = Callable[[str, bool], None]
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path


# 导入核心进程管理器
try:
    from src.core.binary_analysis.async_resource_manager import (
        AcquisitionPriority,
        AsyncResourceManager,
        LockMode,
        async_resource_manager,
    )
    from src.core.binary_analysis.async_resource_manager import ResourceType as AsyncResourceType
    from src.core.binary_analysis.process_manager import (
        ProcessInfo,
        ProcessOptions,  # Import ProcessOptions for creating process configurations
        ProcessPriority,
        ProcessType,
    )
    from src.core.binary_analysis.process_manager import ProcessManager as CoreProcessManager
    from src.core.binary_analysis.process_manager import (
        ProcessState as ProcessStatus,  # Renamed import to match expected name
    )
    from src.core.binary_analysis.resource_manager import (
        CleanupPriority,
        ResourceStatus,
        ResourceType,
        register_process_resource,
        resource_manager,
    )
except ImportError:
    # 可选依赖，静默降级
    pass
    CoreProcessManager = None
    ProcessType = None
    ProcessPriority = None
    ProcessInfo = None
    ProcessStatus = None
    ProcessOptions = None
    resource_manager = None
    register_process_resource = None
    ResourceType = None
    ResourceStatus = None
    CleanupPriority = None
    AsyncResourceManager = None
    async_resource_manager = None
    AsyncResourceType = None
    LockMode = None
    AcquisitionPriority = None

# 导入异常类型
from .exceptions import (
    AIAnalysisException,
    AndroidException,
    AutoGDBBaseException,
    ConnectionException,
    DataProcessingException,
    EnvironmentException,
    ProcessException,
    ResourceException,
    TimeoutException,
)


# 配置日志
logger = logging.getLogger(__name__)


def log_event(level: Any, method: Any, message: Any, **context: Any) -> None:
    """统一的日志记录方法

    Args:
        level (str): 日志级别 ("error", "warning", "info", "debug")
        method (str): 调用方法名
        message (str): 日志消息
        **context: 额外上下文信息，将会格式化为JSON字符串
    """
    # 序列化上下文信息
    context_str = ""
    if context:
        try:
            # 对每个上下文值进行预处理，确保可序列化
            sanitized_context = {}
            for key, value in context.items():
                # 如果值是异常，只保留异常消息
                if isinstance(value, Exception):
                    sanitized_context[key] = str(value)
                # 对于其他复杂对象，尝试转换为字符串
                elif not isinstance(value, (str, int, float, bool, type(None), list, dict)):
                    sanitized_context[key] = str(value)
                else:
                    sanitized_context[key] = value

            context_str = f" | Context: {json.dumps(sanitized_context, ensure_ascii=False)}"
        except Exception as e:
            # 更详细的错误信息
            context_str = (
                f" | Context: Error serializing context - {e}. Context keys: {list(context.keys())}"
            )

    # 完整日志消息
    log_message = f"[{method}] {message}{context_str}"

    # 根据级别记录日志
    if level == "error":
        logger.error(log_message)
    elif level == "warning":
        logger.warning(log_message)
    elif level == "info":
        logger.info(log_message)
    elif level == "debug":
        logger.debug(log_message)
    else:
        # 默认为info级别
        logger.info(log_message)


# AutoGDB特定的进程类型扩展
class AutoGDBProcessType(Enum):
    """AutoGDB特定的进程类型"""

    GDB_SERVER = "gdb_server"  # GDB服务器进程
    GDB_CLIENT = "gdb_client"  # GDB客户端进程
    AUTOGDB_SERVER = "autogdb_server"  # AutoGDB服务器进程
    ADB = "adb"  # ADB进程
    ANALYZER = "analyzer"  # 分析器进程
    HELPER = "helper"  # 辅助进程


@dataclass
class GDBProcessConfig:
    """GDB进程配置"""

    # 基本配置
    binary_path: str  # 被分析的二进制文件路径
    output_dir: Optional[str] = None  # 输出目录
    gdb_path: Optional[str] = "gdb"  # GDB可执行文件路径
    timeout: Optional[float] = 600.0  # 超时时间(秒)

    # GDB特定配置
    gdb_script: Optional[str] = None  # GDB脚本文件
    commands: List[str] = field(default_factory=list)  # GDB命令列表

    # 进程管理配置
    auto_restart: bool = False  # 是否自动重启
    priority: Optional["ProcessPriority"] = None  # 进程优先级（默认NORMAL）

    # 环境配置
    env_vars: Dict[str, str] = field(default_factory=dict)  # 环境变量

    # 回调配置
    output_callback: Optional[Callable] = None  # 输出回调函数


class AutoGDBProcessManager:
    """
    AutoGDB进程管理器

    基于核心ProcessManager，提供AutoGDB特定的进程管理功能，
    包括GDB服务器、客户端的启动和监控，以及与AsyncResourceManager的集成。
    """

    def __init__(
        self,
        session_id: Optional[str] = None,
        max_processes: int = 10,
        monitor_interval: float = 2.0,
        stats_interval: float = 10.0,
        auto_cleanup: bool = True,
    ):
        """
        初始化AutoGDB进程管理器

        Args:
            session_id: 会话ID，用于标识资源所属的会话
            max_processes: 最大进程数
            monitor_interval: 进程监控间隔(秒)
            stats_interval: 统计信息收集间隔(秒)
            auto_cleanup: 是否自动清理资源
        """
        # 生成会话ID
        self.session_id = session_id or str(uuid.uuid4())[:8]

        # 初始化核心进程管理器
        if CoreProcessManager is None:
            raise ImportError("CoreProcessManager not available (src.core.binary_analysis deleted)")
        self.core_manager = CoreProcessManager(
            max_processes=max_processes,
            monitor_interval=monitor_interval,
            stats_interval=stats_interval,
        )

        # 初始化进程ID映射表
        self.process_map: Dict[str, str] = {}  # 外部ID -> 内部ID

        # 异步锁和事件循环
        self.lock = threading.RLock()
        self._loop = None

        # 自动清理标志
        self.auto_cleanup = auto_cleanup

        # 统计信息
        self.stats = {
            "created": 0,
            "running": 0,
            "completed": 0,
            "failed": 0,
            "terminated": 0,
            "resource_usage": {},
        }

        log_event(
            "info",
            "AutoGDBProcessManager.__init__",
            "初始化AutoGDB进程管理器",
            session_id=self.session_id,
        )

    def _ensure_loop(self) -> Any:
        """确保有可用的事件循环（Python 3.13兼容）"""
        if self._loop is None:
            try:
                self._loop = asyncio.get_running_loop()
            except RuntimeError:
                self._loop = asyncio.new_event_loop()
                asyncio.set_event_loop(self._loop)
        return self._loop

    def get_stats(self) -> Dict[str, Any]:
        """获取进程管理器统计信息"""
        with self.lock:
            # 更新统计信息
            # Count running processes by checking their state
            running_count = 0
            for proc_id in self.process_map.values():
                proc_info = self.core_manager.get_process(proc_id)
                if proc_info and proc_info.state == ProcessStatus.RUNNING:
                    running_count += 1

            self.stats["running"] = running_count

            # 合并核心管理器的统计信息
            core_stats = self.core_manager.get_statistics()
            for key, value in core_stats.items():
                if key not in self.stats:
                    self.stats[key] = value

            return dict(self.stats)

    async def create_gdb_process(
        self,
        config: GDBProcessConfig,
        process_type: AutoGDBProcessType = AutoGDBProcessType.GDB_CLIENT,
        external_id: Optional[str] = None,
    ) -> str:
        """
        创建并启动GDB进程

        Args:
            config: GDB进程配置
            process_type: 进程类型
            external_id: 外部进程ID，用于后续引用

        Returns:
            进程ID

        Raises:
            ProcessException: 当进程创建失败时
            EnvironmentException: 当环境配置有误时
            ResourceException: 当资源分配失败时
        """
        try:
            # 验证配置
            if not os.path.exists(config.binary_path):
                raise EnvironmentException(f"二进制文件不存在: {config.binary_path}")

            if config.output_dir and not os.path.exists(config.output_dir):
                os.makedirs(config.output_dir, exist_ok=True)
                log_event(
                    "info",
                    "AutoGDBProcessManager.create_gdb_process",
                    "创建输出目录",
                    output_dir=config.output_dir,
                )

            # 准备GDB命令
            gdb_cmd = [config.gdb_path]

            # 添加目标二进制
            gdb_cmd.extend(["--quiet", "--nx", config.binary_path])

            # 添加GDB脚本
            if config.gdb_script:
                if os.path.exists(config.gdb_script):
                    gdb_cmd.extend(["-x", config.gdb_script])
                else:
                    log_event(
                        "warning",
                        "AutoGDBProcessManager.create_gdb_process",
                        "GDB脚本文件不存在",
                        script_path=config.gdb_script,
                    )

            # 准备GDB批处理命令
            if config.commands:
                commands_file = None
                if config.output_dir:
                    commands_file = os.path.join(
                        config.output_dir, f"gdb_commands_{self.session_id}.txt"
                    )
                else:
                    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as f:
                        commands_file = f.name

                # 写入GDB命令
                with open(commands_file, "w", encoding="utf-8") as f:
                    for cmd in config.commands:
                        f.write(f"{cmd}\n")

                # 添加命令文件
                gdb_cmd.extend(["-x", commands_file])

                # 注册资源
                await async_resource_manager.create_resource(
                    resource_id=f"file:{commands_file}",
                    resource_type=AsyncResourceType.FILE,
                    owner=f"autogdb_{self.session_id}",
                    description=f"GDB命令文件: {commands_file}",
                    cleanup_func=lambda f=commands_file: (
                        os.remove(f) if os.path.exists(f) else None
                    ),
                )

            # 确定进程类型
            proc_type = ProcessType.ANALYSIS
            if process_type == AutoGDBProcessType.GDB_SERVER:
                proc_type = ProcessType.SERVER
            elif process_type == AutoGDBProcessType.HELPER:
                proc_type = ProcessType.UTILITY

            # 定义输出回调
            output_callback = config.output_callback
            if output_callback is None:
                # 默认输出回调
                def default_callback(line: Any, is_stderr: bool = False) -> None:
                    level = "info" if not is_stderr else "warning"
                    prefix = "GDB" if not is_stderr else "GDB(stderr)"
                    log_event(
                        level,
                        "GDBOutputCallback",
                        f"{prefix}: {line}",
                        process_type=str(process_type),
                    )

                output_callback = default_callback

            # 创建进程选项
            process_options = ProcessOptions(
                process_type=proc_type,
                priority=config.priority,
                env=config.env_vars or {},
                auto_restart=config.auto_restart,
                timeout=config.timeout,
                cwd=config.output_dir,
                # Note: output_callback would normally be here, but ProcessOptions doesn't support it directly
                # We'll need to modify core_manager to handle this separately
            )

            # 创建进程
            process_id = self.core_manager.create_process(
                command=gdb_cmd, options=process_options, owner=f"autogdb_{self.session_id}"
            )

            # 注册进程映射
            actual_external_id = external_id or f"{process_type.value}_{str(uuid.uuid4())[:8]}"
            with self.lock:
                self.process_map[actual_external_id] = process_id
                self.stats["created"] += 1
                self.stats["running"] += 1

            # 记录进程创建
            log_event(
                "info",
                "AutoGDBProcessManager.create_gdb_process",
                "GDB进程已创建",
                process_id=process_id,
                external_id=actual_external_id,
                process_type=str(process_type),
                binary_path=config.binary_path,
            )

            return actual_external_id

        except Exception as e:
            # 错误处理和日志记录
            log_event(
                "error",
                "AutoGDBProcessManager.create_gdb_process",
                "创建GDB进程失败",
                error=str(e),
                binary_path=config.binary_path,
                process_type=str(process_type),
            )

            # 分类异常
            if isinstance(e, (EnvironmentException, ProcessException, ResourceException)):
                raise

            if "No such file or directory" in str(e):
                raise EnvironmentException(f"找不到GDB可执行文件: {config.gdb_path}")

            raise ProcessException(f"创建GDB进程失败: {e!s}")

    def create_gdb_process_sync(
        self,
        config: GDBProcessConfig,
        process_type: AutoGDBProcessType = AutoGDBProcessType.GDB_CLIENT,
        external_id: Optional[str] = None,
    ) -> str:
        """
        同步版本的create_gdb_process

        Args:
            config: GDB进程配置
            process_type: 进程类型
            external_id: 外部进程ID

        Returns:
            进程ID
        """
        loop = self._ensure_loop()
        return loop.run_until_complete(self.create_gdb_process(config, process_type, external_id))

    async def terminate_process(
        self, process_id: str, force: bool = False, timeout: float = 10.0
    ) -> bool:
        """
        终止进程

        Args:
            process_id: 进程ID(外部ID)
            force: 是否强制终止
            timeout: 等待进程终止的超时时间(秒)

        Returns:
            是否成功终止
        """
        try:
            # 查找内部进程ID
            internal_id = None
            with self.lock:
                if process_id in self.process_map:
                    internal_id = self.process_map[process_id]

            if not internal_id:
                log_event(
                    "warning",
                    "AutoGDBProcessManager.terminate_process",
                    "找不到进程",
                    process_id=process_id,
                )
                return False

            # 终止进程
            result = self.core_manager.terminate_process(
                process_id=internal_id, force=force, timeout=timeout
            )

            # 更新统计信息
            if result:
                with self.lock:
                    self.stats["terminated"] += 1
                    self.stats["running"] -= 1
                    if process_id in self.process_map:
                        del self.process_map[process_id]

                log_event(
                    "info",
                    "AutoGDBProcessManager.terminate_process",
                    "进程已终止",
                    process_id=process_id,
                    internal_id=internal_id,
                )
            else:
                log_event(
                    "warning",
                    "AutoGDBProcessManager.terminate_process",
                    "无法终止进程",
                    process_id=process_id,
                    internal_id=internal_id,
                )

            return result

        except Exception as e:
            log_event(
                "error",
                "AutoGDBProcessManager.terminate_process",
                "终止进程时出错",
                process_id=process_id,
                error=str(e),
            )

            # 处理失败但仍清理映射
            with self.lock:
                if process_id in self.process_map:
                    del self.process_map[process_id]

            if isinstance(e, ProcessException):
                raise

            raise ProcessException(f"终止进程失败: {e!s}")

    def terminate_process_sync(
        self, process_id: str, force: bool = False, timeout: float = 10.0
    ) -> bool:
        """
        同步版本的terminate_process

        Args:
            process_id: 进程ID(外部ID)
            force: 是否强制终止
            timeout: 等待进程终止的超时时间(秒)

        Returns:
            是否成功终止
        """
        loop = self._ensure_loop()
        return loop.run_until_complete(self.terminate_process(process_id, force, timeout))

    def get_process_status(self, process_id: str) -> Optional[str]:
        """
        获取进程状态

        Args:
            process_id: 进程ID(外部ID)

        Returns:
            进程状态字符串，如果进程不存在则返回None
        """
        try:
            # 查找内部进程ID
            internal_id = None
            with self.lock:
                if process_id in self.process_map:
                    internal_id = self.process_map[process_id]

            if not internal_id:
                return None

            # 获取进程信息
            process_info = self.core_manager.get_process(internal_id)

            # 从进程信息中提取状态
            status = process_info.state if process_info else None

            # 转换为字符串
            if status:
                return status.name

            return None

        except Exception as e:
            log_event(
                "error",
                "AutoGDBProcessManager.get_process_status",
                "获取进程状态时出错",
                process_id=process_id,
                error=str(e),
            )
            return None

    def get_process_output(
        self, process_id: str, max_lines: int = 1000
    ) -> Tuple[List[str], List[str]]:
        """
        获取进程输出

        Args:
            process_id: 进程ID(外部ID)
            max_lines: 最大行数

        Returns:
            (stdout_lines, stderr_lines)
        """
        try:
            # 查找内部进程ID
            internal_id = None
            with self.lock:
                if process_id in self.process_map:
                    internal_id = self.process_map[process_id]

            if not internal_id:
                return [], []

            # 获取进程输出
            return self.core_manager.get_process_output(internal_id, max_lines)

        except Exception as e:
            log_event(
                "error",
                "AutoGDBProcessManager.get_process_output",
                "获取进程输出时出错",
                process_id=process_id,
                error=str(e),
            )
            return [], []

    def send_input(self, process_id: str, input_data: str) -> bool:
        """
        向进程发送输入

        Args:
            process_id: 进程ID(外部ID)
            input_data: 输入数据

        Returns:
            是否成功发送
        """
        try:
            # 查找内部进程ID
            internal_id = None
            with self.lock:
                if process_id in self.process_map:
                    internal_id = self.process_map[process_id]

            if not internal_id:
                log_event(
                    "warning",
                    "AutoGDBProcessManager.send_input",
                    "找不到进程",
                    process_id=process_id,
                )
                return False

            # 发送输入
            result = self.core_manager.send_input(internal_id, input_data)

            if result:
                log_event(
                    "debug",
                    "AutoGDBProcessManager.send_input",
                    "已发送输入到进程",
                    process_id=process_id,
                    input_length=len(input_data),
                )
            else:
                log_event(
                    "warning",
                    "AutoGDBProcessManager.send_input",
                    "无法发送输入到进程",
                    process_id=process_id,
                )

            return result

        except Exception as e:
            log_event(
                "error",
                "AutoGDBProcessManager.send_input",
                "向进程发送输入时出错",
                process_id=process_id,
                error=str(e),
            )

            raise ProcessException(f"发送输入失败: {e!s}")

    async def cleanup(self) -> Dict[str, int]:
        """
        清理所有进程和资源

        Returns:
            清理统计信息
        """
        cleanup_stats = {"processes_terminated": 0, "failed_terminations": 0}

        try:
            # 获取所有进程ID
            process_ids = []
            with self.lock:
                process_ids = list(self.process_map.keys())

            # 终止所有进程
            for pid in process_ids:
                try:
                    if await self.terminate_process(pid, force=True):
                        cleanup_stats["processes_terminated"] += 1
                    else:
                        cleanup_stats["failed_terminations"] += 1
                except Exception as e:
                    cleanup_stats["failed_terminations"] += 1
                    log_event(
                        "error",
                        "AutoGDBProcessManager.cleanup",
                        "清理进程时出错",
                        process_id=pid,
                        error=str(e),
                    )

            # 清理核心管理器
            self.core_manager.cleanup_all()

            log_event(
                "info",
                "AutoGDBProcessManager.cleanup",
                "已清理所有进程和资源",
                cleanup_stats=cleanup_stats,
            )

            return cleanup_stats

        except Exception as e:
            log_event("error", "AutoGDBProcessManager.cleanup", "清理时出错", error=str(e))

            raise ProcessException(f"清理失败: {e!s}")

    def cleanup_sync(self) -> Dict[str, int]:
        """
        同步版本的cleanup

        Returns:
            清理统计信息
        """
        loop = self._ensure_loop()
        return loop.run_until_complete(self.cleanup())

    def __del__(self) -> None:
        """析构函数，自动清理资源"""
        try:
            auto_cleanup = getattr(self, "auto_cleanup", False)
            if auto_cleanup:
                # 尝试同步清理
                self.cleanup_sync()
        except Exception as e:
            # 在析构函数中避免使用可能已经被垃圾回收的对象
            # 使用print作为后备方案
            try:
                log_event("error", "AutoGDBProcessManager.__del__", "自动清理时出错", error=str(e))
            except Exception:
                # 如果logger已被垃圾回收，使用print
                print(f"[ERROR] AutoGDBProcessManager.__del__: 自动清理时出错 - {e}")


# 创建全局实例
autogdb_process_manager = AutoGDBProcessManager()
