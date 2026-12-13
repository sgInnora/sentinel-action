"""
AutoGDB专用异步资源管理器

该模块提供了与核心AsyncResourceManager集成的资源锁定和管理功能，
专门为AutoGDB引擎优化，支持对GDB进程、内存资源和文件的安全并发访问。
该实现确保了在高并发环境下AutoGDB引擎能够正确管理和释放资源，避免资源泄漏和死锁。

主要功能：
1. AutoGDBResourceLock类：用于AutoGDB资源的异步锁定控制
2. 资源监控和统计收集
3. 超时和异常处理机制
4. 与核心AsyncResourceManager的无缝集成

作者: AutoGDB Team
日期: 2025-04-06
版本: 1.0.0
"""

import asyncio
import json
import logging
import os
import sys
import time
import traceback
import uuid
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union


# 导入核心异步资源管理器组件
try:
    from src.core.binary_analysis.async_resource_manager import (
        AcquisitionPriority,
        AsyncResourceManager,
        LockMode,
        async_resource_manager,
    )
    from src.core.binary_analysis.async_resource_manager import (
        AsyncResourceLock as CoreAsyncResourceLock,
    )
    from src.core.binary_analysis.resource_manager import ResourceType
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    async_resource_manager = None
    AsyncResourceManager = None
    CoreAsyncResourceLock = None
    LockMode = None
    AcquisitionPriority = None
    ResourceType = None

# 导入异常类
from .exceptions import AutoGDBBaseException, ProcessException, ResourceException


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


class AutoGDBResourceType(Enum):
    """AutoGDB特定资源类型"""

    GDB_PROCESS = "gdb_process"  # GDB进程资源
    AUTOGDB_SERVER = "autogdb_server"  # AutoGDB服务器资源
    MEMORY_MAP = "memory_map"  # 内存映射资源
    CALL_GRAPH = "call_graph"  # 调用图资源
    BINARY_ANALYSIS = "binary_analysis"  # 二进制分析资源
    AI_MODEL = "ai_model"  # AI模型资源


class AutoGDBAsyncResourceLock:
    """
    AutoGDB异步资源锁

    为AutoGDB引擎提供细粒度的资源锁定控制，建立在核心AsyncResourceManager之上，
    但提供了AutoGDB特定的功能和优化。
    """

    def __init__(self, owner_id: Optional[str] = None, session_id: Optional[str] = None) -> None:
        """
        初始化AutoGDB异步资源锁

        Args:
            owner_id: 资源拥有者ID，如果未提供则自动生成
            session_id: 会话ID，用于标记资源所属的工作会话
        """
        self.owner_id = owner_id or f"autogdb_{str(uuid.uuid4())[:8]}"
        self.session_id = session_id or str(uuid.uuid4())[:8]

        # 创建核心资源锁
        self.core_lock = async_resource_manager.create_async_lock()
        self.core_lock.set_owner(self.owner_id)

        # 维护活动锁记录
        self._active_locks: Dict[str, str] = {}  # resource_id -> lock_id

        # 统计信息
        self._stats = {
            "locks_acquired": 0,
            "locks_released": 0,
            "locks_failed": 0,
            "locks_timed_out": 0,
            "total_wait_time": 0.0,
            "total_hold_time": 0.0,
        }

        log_event(
            "debug",
            "AutoGDBAsyncResourceLock.__init__",
            "初始化AutoGDB异步资源锁",
            owner_id=self.owner_id,
            session_id=self.session_id,
        )

    def _get_resource_type(self, type_name: Union[str, AutoGDBResourceType]) -> ResourceType:
        """
        将AutoGDB资源类型转换为核心资源类型

        Args:
            type_name: AutoGDB资源类型名称或枚举

        Returns:
            核心ResourceType枚举
        """
        # 如果已经是枚举，转换为字符串值
        if isinstance(type_name, AutoGDBResourceType):
            type_name = type_name.value

        # 映射AutoGDB资源类型到核心资源类型
        type_map = {
            "gdb_process": ResourceType.PROCESS,
            "autogdb_server": ResourceType.CUSTOM,  # 使用CUSTOM代替不存在的SERVER
            "memory_map": ResourceType.MEMORY,
            "call_graph": ResourceType.CUSTOM,  # 使用CUSTOM代替不存在的ANALYSIS
            "binary_analysis": ResourceType.CUSTOM,  # 使用CUSTOM代替不存在的ANALYSIS
            "ai_model": ResourceType.CUSTOM,  # 使用CUSTOM代替不存在的MODEL
        }

        # 尝试查找映射
        if type_name in type_map:
            return type_map[type_name]

        # 默认返回CUSTOM类型
        return ResourceType.CUSTOM

    @asynccontextmanager
    async def acquire(
        self,
        resource_id: str,
        resource_type: Union[str, AutoGDBResourceType],
        mode: Optional["LockMode"] = None,
        priority: Optional["AcquisitionPriority"] = None,
        operation: str = "",
        description: str = "",
        timeout: Optional[float] = 30.0,
    ):
        """
        获取资源锁的异步上下文管理器

        Args:
            resource_id: 资源ID
            resource_type: 资源类型
            mode: 锁定模式
            priority: 获取优先级
            operation: 操作描述
            description: 详细描述
            timeout: 超时时间(秒)，None表示无限等待

        Yields:
            锁ID

        Raises:
            ResourceException: 资源锁定失败时抛出
        """
        # 设置默认值（如果导入失败，使用字符串作为后备）
        if mode is None:
            mode = LockMode.EXCLUSIVE if LockMode is not None else "exclusive"
        if priority is None:
            priority = AcquisitionPriority.NORMAL if AcquisitionPriority is not None else "normal"

        # 记录开始时间
        start_time = time.time()

        # 转换资源类型
        core_resource_type = self._get_resource_type(resource_type)

        # 资源ID格式化
        if not resource_id.startswith("autogdb:"):
            qualified_resource_id = f"autogdb:{resource_id}"
        else:
            qualified_resource_id = resource_id

        # 添加会话标识
        if self.session_id and not qualified_resource_id.endswith(f":{self.session_id}"):
            qualified_resource_id = f"{qualified_resource_id}:{self.session_id}"

        # 记录锁定尝试
        log_event(
            "debug",
            "AutoGDBAsyncResourceLock.acquire",
            "尝试获取资源锁",
            resource_id=qualified_resource_id,
            resource_type=str(resource_type),
            mode=mode.value if hasattr(mode, "value") else str(mode),
            priority=priority.value if hasattr(priority, "value") else str(priority),
            timeout=timeout,
        )

        try:
            # 使用核心资源锁
            async with self.core_lock.acquire(
                resource_id=qualified_resource_id,
                resource_type=core_resource_type,
                mode=mode,
                priority=priority,
                operation=operation,
                description=description,
                timeout=timeout,
            ) as lock_id:
                # 记录活动锁
                self._active_locks[qualified_resource_id] = lock_id

                # 更新统计信息
                self._stats["locks_acquired"] += 1
                self._stats["total_wait_time"] += time.time() - start_time

                # 记录成功获取锁
                log_event(
                    "debug",
                    "AutoGDBAsyncResourceLock.acquire",
                    "成功获取资源锁",
                    resource_id=qualified_resource_id,
                    lock_id=lock_id,
                    wait_time=time.time() - start_time,
                )

                try:
                    # 生成上下文
                    yield lock_id
                finally:
                    # 记录锁持有时间
                    hold_time = time.time() - start_time
                    self._stats["total_hold_time"] += hold_time

                    # 释放活动锁记录
                    if qualified_resource_id in self._active_locks:
                        del self._active_locks[qualified_resource_id]

                    # 更新统计信息
                    self._stats["locks_released"] += 1

                    # 记录锁释放
                    log_event(
                        "debug",
                        "AutoGDBAsyncResourceLock.acquire",
                        "资源锁已释放",
                        resource_id=qualified_resource_id,
                        lock_id=lock_id,
                        hold_time=hold_time,
                    )

        except TimeoutError:
            # 超时错误处理
            self._stats["locks_timed_out"] += 1

            log_event(
                "warning",
                "AutoGDBAsyncResourceLock.acquire",
                "资源锁获取超时",
                resource_id=qualified_resource_id,
                resource_type=str(resource_type),
                timeout=timeout,
            )

            raise ResourceException(
                f"获取资源锁超时: {qualified_resource_id} ({timeout}秒)",
                code=408,  # 超时状态码
            )

        except Exception as e:
            # 其他错误处理
            self._stats["locks_failed"] += 1

            log_event(
                "error",
                "AutoGDBAsyncResourceLock.acquire",
                "资源锁获取失败",
                resource_id=qualified_resource_id,
                resource_type=str(resource_type),
                error=str(e),
            )

            if isinstance(e, TimeoutError):
                raise ResourceException(
                    f"获取资源锁超时: {qualified_resource_id}", code=408, cause=e
                )
            elif isinstance(e, ResourceException):
                raise
            else:
                raise ResourceException(f"获取资源锁失败: {qualified_resource_id} - {e!s}", cause=e)

    @asynccontextmanager
    async def shared(
        self,
        resource_id: str,
        resource_type: Union[str, AutoGDBResourceType],
        priority: AcquisitionPriority = AcquisitionPriority.NORMAL,
        operation: str = "",
        description: str = "",
        timeout: Optional[float] = 30.0,
    ):
        """
        获取共享资源锁的异步上下文管理器

        Args:
            resource_id: 资源ID
            resource_type: 资源类型
            priority: 获取优先级
            operation: 操作描述
            description: 详细描述
            timeout: 超时时间(秒)，None表示无限等待

        Yields:
            锁ID
        """
        async with self.acquire(
            resource_id=resource_id,
            resource_type=resource_type,
            mode=LockMode.SHARED if LockMode is not None else "shared",
            priority=priority,
            operation=operation,
            description=description,
            timeout=timeout,
        ) as lock_id:
            yield lock_id

    @asynccontextmanager
    async def exclusive(
        self,
        resource_id: str,
        resource_type: Union[str, AutoGDBResourceType],
        priority: AcquisitionPriority = AcquisitionPriority.NORMAL,
        operation: str = "",
        description: str = "",
        timeout: Optional[float] = 30.0,
    ):
        """
        获取排他资源锁的异步上下文管理器

        Args:
            resource_id: 资源ID
            resource_type: 资源类型
            priority: 获取优先级
            operation: 操作描述
            description: 详细描述
            timeout: 超时时间(秒)，None表示无限等待

        Yields:
            锁ID
        """
        async with self.acquire(
            resource_id=resource_id,
            resource_type=resource_type,
            mode=LockMode.EXCLUSIVE if LockMode is not None else "exclusive",
            priority=priority,
            operation=operation,
            description=description,
            timeout=timeout,
        ) as lock_id:
            yield lock_id

    async def get_stats(self) -> Dict[str, Any]:
        """
        获取资源锁统计信息

        Returns:
            统计信息字典
        """
        stats = dict(self._stats)

        # 添加当前活动锁计数
        stats["active_locks"] = len(self._active_locks)

        # 计算平均值
        if stats["locks_acquired"] > 0:
            stats["avg_wait_time"] = stats["total_wait_time"] / stats["locks_acquired"]
        else:
            stats["avg_wait_time"] = 0.0

        if stats["locks_released"] > 0:
            stats["avg_hold_time"] = stats["total_hold_time"] / stats["locks_released"]
        else:
            stats["avg_hold_time"] = 0.0

        # 添加Owner和Session信息
        stats["owner_id"] = self.owner_id
        stats["session_id"] = self.session_id

        return stats

    async def release_all(self) -> int:
        """
        释放所有活动锁

        Returns:
            成功释放的锁数量
        """
        if not self._active_locks:
            return 0

        release_count = 0
        failed_count = 0

        # 复制活动锁列表，避免在迭代过程中修改
        locks_to_release = dict(self._active_locks)

        log_event(
            "info",
            "AutoGDBAsyncResourceLock.release_all",
            "开始释放所有活动锁",
            lock_count=len(locks_to_release),
        )

        for resource_id, lock_id in locks_to_release.items():
            try:
                # 直接使用核心管理器释放锁
                result = await async_resource_manager.release_lock(lock_id)

                if result:
                    release_count += 1
                    # 从活动锁中移除
                    if resource_id in self._active_locks:
                        del self._active_locks[resource_id]
                else:
                    failed_count += 1
                    log_event(
                        "warning",
                        "AutoGDBAsyncResourceLock.release_all",
                        "释放锁失败",
                        resource_id=resource_id,
                        lock_id=lock_id,
                    )

            except Exception as e:
                failed_count += 1
                log_event(
                    "error",
                    "AutoGDBAsyncResourceLock.release_all",
                    "释放锁时出错",
                    resource_id=resource_id,
                    lock_id=lock_id,
                    error=str(e),
                )

        # 更新统计信息
        self._stats["locks_released"] += release_count

        log_event(
            "info",
            "AutoGDBAsyncResourceLock.release_all",
            "完成释放所有活动锁",
            released=release_count,
            failed=failed_count,
        )

        return release_count

    async def cleanup(self) -> Dict[str, int]:
        """
        清理资源，释放所有锁

        Returns:
            清理统计信息
        """
        start_time = time.time()

        # 释放所有锁
        released_count = await self.release_all()

        # 准备清理统计信息
        cleanup_stats = {
            "locks_released": released_count,
            "remaining_locks": len(self._active_locks),
            "cleanup_time": time.time() - start_time,
        }

        log_event("info", "AutoGDBAsyncResourceLock.cleanup", "资源清理完成", stats=cleanup_stats)

        return cleanup_stats

    def __del__(self) -> None:
        """析构函数，确保资源被清理"""
        if hasattr(self, "_active_locks") and self._active_locks:
            # 在同步上下文中尝试清理
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(self.cleanup())
            except Exception:
                # 无法处理的情况下，记录警告但继续
                resource_ids = (
                    list(self._active_locks.keys()) if hasattr(self, "_active_locks") else []
                )
                log_event(
                    "warning",
                    "AutoGDBAsyncResourceLock.__del__",
                    "无法在析构函数中清理资源",
                    active_resources=resource_ids,
                )


# 创建并公开AutoGDB资源锁
autogdb_resource_lock = AutoGDBAsyncResourceLock()
