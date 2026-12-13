#!/usr/bin/env python3
"""
资源管理器模块

此模块提供全面的资源管理功能，包括:
- 临时文件和目录的创建与自动清理
- 进程管理与监控
- 资源锁定与并发控制
- 内存资源跟踪与管理
- 文件句柄和网络连接管理
- 资源依赖关系跟踪
- 自动化资源清理和垃圾回收
"""

import asyncio
import gc
import json
import logging
import os
import shutil
import sys
import tempfile
import threading
import time
import traceback
import uuid
import weakref
from collections.abc import Callable, Coroutine
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Set, TypeVar, Union


logger = logging.getLogger(__name__)


# 资源类型枚举
class ResourceType(Enum):
    """定义可管理的资源类型"""

    FILE = "file"  # 文件资源
    DIRECTORY = "directory"  # 目录资源
    PROCESS = "process"  # 进程资源
    MEMORY = "memory"  # 内存资源
    NETWORK = "network"  # 网络连接资源
    DATABASE = "database"  # 数据库连接资源
    LOCK = "lock"  # 锁资源
    CUSTOM = "custom"  # 自定义资源类型


# 资源清理优先级
class CleanupPriority(Enum):
    """资源清理优先级"""

    CRITICAL = 0  # 必须立即清理（如敏感文件）
    HIGH = 1  # 优先清理（如大块内存分配）
    NORMAL = 2  # 标准优先级
    LOW = 3  # 低优先级
    DEFER = 4  # 仅在最终关闭时清理


# 资源状态
class ResourceStatus(Enum):
    """资源状态"""

    ACTIVE = "active"  # 资源处于活动状态
    IDLE = "idle"  # 已分配但当前未使用
    PENDING_CLEANUP = "pending"  # 标记为待清理
    CLEANED = "cleaned"  # 已经清理
    ERROR = "error"  # 发生错误


# 锁模式
class LockMode(Enum):
    """资源锁定模式"""

    SHARED = "shared"  # 共享模式（多个读取者）
    EXCLUSIVE = "exclusive"  # 排他模式（单个写入者）
    INTENT_EXCLUSIVE = "intent_exclusive"  # 意图排他（计划进行写入）


# 通用类型参数
T = TypeVar("T")  # 用于资源的通用类型


@dataclass
class Resource[T]:
    """表示被管理的资源"""

    # 基本信息
    id: str  # 资源的唯一标识符
    type: ResourceType  # 资源类型
    value: T  # 实际资源对象/句柄
    cleanup_func: Callable[[T], None]  # 清理函数

    # 元数据
    created_at: float = field(default_factory=time.time)  # 创建时间戳
    last_used: float = field(default_factory=time.time)  # 最后使用时间戳
    priority: CleanupPriority = CleanupPriority.NORMAL  # 清理优先级
    status: ResourceStatus = ResourceStatus.ACTIVE  # 当前状态

    # 使用跟踪
    use_count: int = 0  # 使用次数
    owner: str = ""  # 创建资源的组件
    description: str = ""  # 人类可读的描述

    # 依赖关系管理
    dependencies: Set[str] = field(default_factory=set)  # 此资源依赖的资源ID
    dependents: Set[str] = field(default_factory=set)  # 依赖此资源的资源ID

    # 错误跟踪
    error_count: int = 0  # 遇到的错误数
    last_error: Optional[str] = None  # 最后的错误消息

    def mark_used(self) -> None:
        """标记资源为正在使用"""
        self.last_used = time.time()
        self.use_count += 1
        if self.status == ResourceStatus.IDLE:
            self.status = ResourceStatus.ACTIVE

    def mark_idle(self) -> None:
        """标记资源为空闲"""
        self.status = ResourceStatus.IDLE

    def mark_error(self, error_msg: str) -> None:
        """标记资源发生错误"""
        self.error_count += 1
        self.last_error = error_msg
        self.status = ResourceStatus.ERROR

    def mark_pending_cleanup(self) -> None:
        """标记资源为待清理"""
        self.status = ResourceStatus.PENDING_CLEANUP

    def mark_cleaned(self) -> None:
        """标记资源为已清理"""
        self.status = ResourceStatus.CLEANED

    def add_dependency(self, resource_id: str) -> None:
        """添加依赖关系"""
        self.dependencies.add(resource_id)

    def add_dependent(self, resource_id: str) -> None:
        """添加被依赖关系"""
        self.dependents.add(resource_id)

    def remove_dependency(self, resource_id: str) -> None:
        """移除依赖关系"""
        if resource_id in self.dependencies:
            self.dependencies.remove(resource_id)

    def remove_dependent(self, resource_id: str) -> None:
        """移除被依赖关系"""
        if resource_id in self.dependents:
            self.dependents.remove(resource_id)

    def time_since_last_use(self) -> float:
        """获取自上次使用以来的时间（秒）"""
        return time.time() - self.last_used

    def cleanup(self) -> bool:
        """执行清理函数并标记为已清理"""
        try:
            self.cleanup_func(self.value)
            self.mark_cleaned()
            return True
        except Exception as e:
            error_msg = f"清理资源 {self.id} 时出错: {e!s}"
            logger.error(error_msg)
            self.mark_error(error_msg)
            return False


class ResourceManager:
    """资源管理器，处理文件、进程、内存和网络资源"""

    def __init__(self, auto_cleanup_interval: int = 1800) -> None:
        """
        初始化资源管理器

        Args:
            auto_cleanup_interval: 自动清理的间隔（秒）
        """
        # 基本资源跟踪
        self.temp_files = []
        self.temp_dirs = []
        self.processes = {}
        self.cleanup_callbacks = []
        self.locks = {}
        self.creation_time = time.time()

        # 资源存储
        self._resources: Dict[str, Resource] = {}

        # 统计信息
        self._stats = {"created": 0, "cleaned": 0, "errors": 0, "leaked": 0}

        # 按类型分类的集合（便于快速访问）
        self._resources_by_type: Dict[ResourceType, Set[str]] = {
            rtype: set() for rtype in ResourceType
        }

        # 状态跟踪
        self._resources_by_status: Dict[ResourceStatus, Set[str]] = {
            status: set() for status in ResourceStatus
        }

        # 清理处理
        self._cleanup_lock = threading.RLock()
        self._auto_cleanup_interval = auto_cleanup_interval
        self._cleanup_thread = None
        self._shutdown_flag = threading.Event()

        # 启动自动清理（如果间隔 > 0）
        if auto_cleanup_interval > 0:
            self._start_auto_cleanup()

        logger.debug(f"资源管理器初始化完成，清理间隔: {auto_cleanup_interval} 秒")

    def _generate_resource_id(self) -> str:
        """生成资源的唯一ID"""
        return f"res_{uuid.uuid4().hex[:12]}_{int(time.time())}"

    async def create_temp_file(
        self, prefix: str = "innora_", suffix: str = "", content: str = None
    ) -> str:
        """创建临时文件

        Args:
            prefix: 文件前缀
            suffix: 文件后缀
            content: 文件内容

        Returns:
            临时文件路径
        """
        fd, temp_file = tempfile.mkstemp(prefix=prefix, suffix=suffix)

        if content:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        else:
            os.close(fd)

        self.temp_files.append(temp_file)
        logger.debug(f"创建临时文件: {temp_file}")

        # 注册为托管资源
        self.register_file_resource(
            temp_file,
            owner="temp_file_manager",
            description=f"临时文件: {os.path.basename(temp_file)}",
        )

        return temp_file

    async def create_temp_dir(self, prefix: str = "innora_") -> str:
        """创建临时目录

        Args:
            prefix: 目录前缀

        Returns:
            临时目录路径
        """
        temp_dir = tempfile.mkdtemp(prefix=prefix)
        self.temp_dirs.append(temp_dir)
        logger.debug(f"创建临时目录: {temp_dir}")

        # 注册为托管资源
        self.register_directory_resource(
            temp_dir,
            owner="temp_dir_manager",
            description=f"临时目录: {os.path.basename(temp_dir)}",
        )

        return temp_dir

    @asynccontextmanager
    async def acquire_lock(
        self, resource_name: str, timeout: float = 30.0, mode: LockMode = LockMode.EXCLUSIVE
    ):
        """获取资源锁

        Args:
            resource_name: 资源名称
            timeout: 获取锁的超时时间
            mode: 锁模式（共享/排他）

        Yields:
            资源锁
        """
        # 如果锁不存在，创建一个新锁
        if resource_name not in self.locks:
            self.locks[resource_name] = {
                "lock": asyncio.Lock(),
                "readers": 0,
                "mode": None,
                "owner": None,
            }

        lock_info = self.locks[resource_name]
        lock = lock_info["lock"]

        # 检查是否可以获取锁
        can_acquire = False
        if mode == LockMode.SHARED:
            # 共享模式 - 如果没有排他锁或锁已获取为共享模式
            can_acquire = lock_info["mode"] is None or lock_info["mode"] == LockMode.SHARED
        else:
            # 排他模式 - 必须没有其他读取者
            can_acquire = lock_info["readers"] == 0 and lock_info["mode"] is None

        try:
            # 尝试获取锁
            logger.debug(f"尝试获取资源锁: {resource_name} (模式: {mode.value})")
            acquire_task = asyncio.create_task(lock.acquire())
            done, pending = await asyncio.wait([acquire_task], timeout=timeout)

            if acquire_task in pending:
                # 超时
                acquire_task.cancel()
                logger.warning(f"获取资源锁超时: {resource_name}")
                raise TimeoutError(f"获取资源锁超时: {resource_name}")

            # 更新锁状态
            if mode == LockMode.SHARED:
                lock_info["readers"] += 1
            lock_info["mode"] = mode

            logger.debug(f"已获取资源锁: {resource_name} (模式: {mode.value})")

            try:
                yield lock
            finally:
                # 释放锁并更新状态
                if mode == LockMode.SHARED:
                    lock_info["readers"] -= 1
                    # 只有当没有读取者时才完全释放
                    if lock_info["readers"] == 0:
                        lock_info["mode"] = None
                        lock.release()
                else:
                    lock_info["mode"] = None
                    lock.release()

                logger.debug(f"已释放资源锁: {resource_name} (模式: {mode.value})")
        except Exception as e:
            logger.error(f"获取资源锁时出错: {e}")
            raise

    def register(
        self,
        resource_value: Any,
        resource_type: ResourceType,
        cleanup_func: Callable[[Any], None],
        owner: str = "",
        description: str = "",
        priority: CleanupPriority = CleanupPriority.NORMAL,
        dependencies: List[str] = None,
    ) -> str:
        """
        注册新的托管资源

        Args:
            resource_value: 实际的资源对象/句柄
            resource_type: 资源类型
            cleanup_func: 清理资源的函数
            owner: 拥有此资源的组件名称
            description: 人类可读的描述
            priority: 清理优先级
            dependencies: 此资源依赖的资源ID列表

        Returns:
            可用于后续操作的资源ID
        """
        resource_id = self._generate_resource_id()

        resource = Resource(
            id=resource_id,
            type=resource_type,
            value=resource_value,
            cleanup_func=cleanup_func,
            owner=owner,
            description=description,
            priority=priority,
            dependencies=set(dependencies or []),
        )

        # 更新依赖关系
        if dependencies:
            for dep_id in dependencies:
                if dep_id in self._resources:
                    self._resources[dep_id].add_dependent(resource_id)

        # 存储资源
        with self._cleanup_lock:
            self._resources[resource_id] = resource
            self._resources_by_type[resource_type].add(resource_id)
            self._resources_by_status[ResourceStatus.ACTIVE].add(resource_id)
            self._stats["created"] += 1

        logger.debug(f"注册资源 {resource_id}: {description} ({resource_type.value})")
        return resource_id

    async def run_process(self, args: List[str], timeout: float = 30.0) -> Dict[str, Any]:
        """运行子进程

        Args:
            args: 命令参数
            timeout: 命令超时时间

        Returns:
            进程结果
        """
        try:
            process = await asyncio.create_subprocess_exec(
                *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            # 存储进程信息
            process_id = process.pid
            self.processes[process_id] = {
                "process": process,
                "args": args,
                "start_time": asyncio.get_running_loop().time(),
            }

            logger.debug(f"启动进程: {process_id} ({' '.join(args)})")

            # 注册为托管资源
            resource_id = self.register_process_resource(
                process,
                cmd=" ".join(args),
                owner="process_manager",
                description=f"进程: {process_id} ({args[0]})",
                priority=CleanupPriority.HIGH,
            )
            self.processes[process_id]["resource_id"] = resource_id

            try:
                # 等待进程执行完成
                stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)

                # 更新进程状态
                self.processes[process_id]["status"] = "completed"
                self.processes[process_id]["return_code"] = process.returncode
                self.processes[process_id]["end_time"] = asyncio.get_running_loop().time()

                return {
                    "pid": process_id,
                    "returncode": process.returncode,
                    "stdout": stdout.decode("utf-8", errors="replace"),
                    "stderr": stderr.decode("utf-8", errors="replace"),
                    "success": process.returncode == 0,
                }
            except TimeoutError:
                # 如果超时，记录但不终止
                self.processes[process_id]["status"] = "timeout"
                logger.warning(f"进程执行超时: {process_id}")

                return {
                    "pid": process_id,
                    "error": "进程执行超时",
                    "timeout": True,
                    "success": False,
                }
        except Exception as e:
            logger.error(f"运行进程时出错: {e}")
            return {"error": str(e), "success": False}

    async def terminate_process(self, pid: int, force: bool = False) -> bool:
        """终止进程

        Args:
            pid: 进程ID
            force: 是否强制终止

        Returns:
            是否成功终止
        """
        if pid not in self.processes:
            logger.warning(f"进程不存在: {pid}")
            return False

        process = self.processes[pid]["process"]

        try:
            if force:
                process.kill()
            else:
                process.terminate()

            # 等待进程退出
            await process.wait()

            # 更新进程状态
            self.processes[pid]["status"] = "terminated"
            self.processes[pid]["end_time"] = asyncio.get_running_loop().time()

            logger.debug(f"已终止进程: {pid}")
            return True
        except Exception as e:
            logger.error(f"终止进程时出错: {e}")
            return False

    def register_cleanup(self, callback: Callable[[], Coroutine[Any, Any, None]]) -> None:
        """注册清理回调

        Args:
            callback: 异步清理回调函数
        """
        self.cleanup_callbacks.append(callback)

    def get(self, resource_id: str) -> Optional[Resource]:
        """
        通过ID检索资源

        Args:
            resource_id: 要检索的资源ID

        Returns:
            资源对象，如果未找到则为None
        """
        with self._cleanup_lock:
            if resource_id in self._resources:
                resource = self._resources[resource_id]
                if resource.status != ResourceStatus.CLEANED:
                    resource.mark_used()
                return resource
        return None

    def get_value(self, resource_id: str) -> Optional[Any]:
        """
        获取资源的实际值/句柄

        Args:
            resource_id: 资源ID

        Returns:
            资源值，如果未找到则为None
        """
        resource = self.get(resource_id)
        return resource.value if resource else None

    def mark_idle(self, resource_id: str) -> bool:
        """
        标记资源为空闲（当前未使用）

        Args:
            resource_id: 资源ID

        Returns:
            操作是否成功
        """
        with self._cleanup_lock:
            if resource_id in self._resources:
                resource = self._resources[resource_id]

                # 更新状态跟踪
                if resource.status == ResourceStatus.ACTIVE:
                    self._resources_by_status[ResourceStatus.ACTIVE].remove(resource_id)
                    self._resources_by_status[ResourceStatus.IDLE].add(resource_id)

                resource.mark_idle()
                return True
        return False

    def mark_error(self, resource_id: str, error_msg: str) -> bool:
        """
        标记资源发生错误

        Args:
            resource_id: 资源ID
            error_msg: 错误描述

        Returns:
            操作是否成功
        """
        with self._cleanup_lock:
            if resource_id in self._resources:
                resource = self._resources[resource_id]

                # 更新状态跟踪
                old_status = resource.status
                self._resources_by_status[old_status].remove(resource_id)
                self._resources_by_status[ResourceStatus.ERROR].add(resource_id)

                resource.mark_error(error_msg)
                self._stats["errors"] += 1
                return True
        return False

    def cleanup(self, resource_id: str) -> bool:
        """
        清理特定资源

        Args:
            resource_id: 要清理的资源ID

        Returns:
            清理是否成功
        """
        with self._cleanup_lock:
            if resource_id not in self._resources:
                logger.warning(f"尝试清理未知资源: {resource_id}")
                return False

            resource = self._resources[resource_id]

            # 如果已清理，不再重复操作
            if resource.status == ResourceStatus.CLEANED:
                return True

            # 检查是否存在依赖者
            if resource.dependents:
                dependent_ids = list(resource.dependents)
                logger.warning(f"资源 {resource_id} 有依赖者 {dependent_ids}，标记为延迟清理。")
                old_status = resource.status
                resource.mark_pending_cleanup()
                self._resources_by_status[old_status].remove(resource_id)
                self._resources_by_status[ResourceStatus.PENDING_CLEANUP].add(resource_id)
                return False

            # 执行清理
            old_status = resource.status
            success = resource.cleanup()

            # 更新状态集合
            self._resources_by_status[old_status].remove(resource_id)
            new_status = ResourceStatus.CLEANED if success else ResourceStatus.ERROR
            self._resources_by_status[new_status].add(resource_id)

            # 更新统计信息
            if success:
                self._stats["cleaned"] += 1
            else:
                self._stats["errors"] += 1

            # 移除依赖引用
            for dep_id in resource.dependencies:
                if dep_id in self._resources:
                    self._resources[dep_id].remove_dependent(resource_id)

            return success

    def cleanup_by_type(self, resource_type: ResourceType) -> Dict[str, bool]:
        """
        清理特定类型的所有资源

        Args:
            resource_type: 要清理的资源类型

        Returns:
            资源ID到清理成功状态的映射
        """
        result = {}

        # 获取资源ID的副本以避免迭代中的修改
        with self._cleanup_lock:
            resource_ids = list(self._resources_by_type[resource_type])

        # 清理每个资源
        for resource_id in resource_ids:
            result[resource_id] = self.cleanup(resource_id)

        return result

    def cleanup_by_owner(self, owner: str) -> Dict[str, bool]:
        """
        清理与特定所有者关联的所有资源

        Args:
            owner: 所有者标识符

        Returns:
            资源ID到清理成功状态的映射
        """
        result = {}

        # 查找属于所有者的资源
        with self._cleanup_lock:
            owner_resources = [
                res_id
                for res_id, res in self._resources.items()
                if res.owner == owner and res.status != ResourceStatus.CLEANED
            ]

        # 清理每个资源
        for resource_id in owner_resources:
            result[resource_id] = self.cleanup(resource_id)

        return result

    def cleanup_idle(self, max_idle_time: float = 600.0) -> int:
        """
        清理已空闲超过指定时间的资源

        Args:
            max_idle_time: 资源可保持空闲的最长时间（秒）

        Returns:
            成功清理的资源数量
        """
        cleanup_count = 0

        # 获取空闲资源的副本
        with self._cleanup_lock:
            idle_resources = list(self._resources_by_status[ResourceStatus.IDLE])

        current_time = time.time()
        for res_id in idle_resources:
            with self._cleanup_lock:
                if res_id in self._resources:
                    resource = self._resources[res_id]

                    # 检查是否空闲时间过长
                    if (current_time - resource.last_used) > max_idle_time:
                        if self.cleanup(res_id):
                            cleanup_count += 1

        return cleanup_count

    async def cleanup_all_async(self) -> None:
        """清理所有资源（异步版本）"""
        # 执行注册的清理回调
        for callback in self.cleanup_callbacks:
            try:
                await callback()
            except Exception as e:
                logger.error(f"执行清理回调时出错: {e}")

        # 终止所有进程
        for pid in list(self.processes.keys()):
            if self.processes[pid].get("status") not in ["completed", "terminated"]:
                await self.terminate_process(pid, force=True)

        # 清理临时文件
        for temp_file in self.temp_files:
            try:
                if os.path.exists(temp_file):
                    os.unlink(temp_file)
                    logger.debug(f"删除临时文件: {temp_file}")
            except Exception as e:
                logger.warning(f"删除临时文件时出错: {e}")

        # 清理临时目录
        for temp_dir in self.temp_dirs:
            try:
                if os.path.exists(temp_dir):
                    shutil.rmtree(temp_dir)
                    logger.debug(f"删除临时目录: {temp_dir}")
            except Exception as e:
                logger.warning(f"删除临时目录时出错: {e}")

        # 清理所有托管资源
        self.cleanup_all(force=True)

        # 重置列表
        self.temp_files = []
        self.temp_dirs = []
        self.processes = {}
        self.cleanup_callbacks = []

        logger.info("资源清理完成")

    def cleanup_all(self, force: bool = False) -> Dict[str, bool]:
        """
        清理所有资源

        Args:
            force: 如果为True，则忽略依赖关系并清理所有内容

        Returns:
            资源ID到清理成功状态的映射
        """
        result = {}

        # 第一步：按优先级组织资源
        resources_by_priority = {priority: [] for priority in CleanupPriority}

        with self._cleanup_lock:
            for res_id, resource in self._resources.items():
                if resource.status != ResourceStatus.CLEANED:
                    resources_by_priority[resource.priority].append(res_id)

        # 第二步：按优先级顺序清理资源
        for priority in sorted(CleanupPriority, key=lambda p: p.value):
            for res_id in resources_by_priority[priority]:
                if force:
                    # 强制清理 - 暂时清除依赖者
                    with self._cleanup_lock:
                        if res_id in self._resources:
                            resource = self._resources[res_id]
                            dependents = resource.dependents.copy()
                            resource.dependents.clear()

                            # 执行清理
                            result[res_id] = self.cleanup(res_id)

                            # 如果清理失败，恢复依赖者
                            if not result[res_id]:
                                resource.dependents = dependents
                else:
                    # 正常清理，尊重依赖关系
                    result[res_id] = self.cleanup(res_id)

        return result

    def auto_cleanup(self) -> Dict[str, int]:
        """
        根据配置规则执行自动清理

        Returns:
            清理操作的统计信息
        """
        stats = {
            "idle_cleaned": 0,
            "pending_cleaned": 0,
            "errors_cleaned": 0,
            "total_cleaned": 0,
            "failed": 0,
        }

        try:
            # 清理处于待清理状态的资源
            with self._cleanup_lock:
                pending_resources = list(self._resources_by_status[ResourceStatus.PENDING_CLEANUP])

            for res_id in pending_resources:
                if self.cleanup(res_id):
                    stats["pending_cleaned"] += 1
                    stats["total_cleaned"] += 1
                else:
                    stats["failed"] += 1

            # 清理空闲资源
            idle_cleaned = self.cleanup_idle(max_idle_time=300.0)  # 5分钟
            stats["idle_cleaned"] = idle_cleaned
            stats["total_cleaned"] += idle_cleaned

            # 尝试清理错误资源
            with self._cleanup_lock:
                error_resources = list(self._resources_by_status[ResourceStatus.ERROR])

            for res_id in error_resources:
                if self.cleanup(res_id):
                    stats["errors_cleaned"] += 1
                    stats["total_cleaned"] += 1
                else:
                    stats["failed"] += 1

            return stats

        except Exception as e:
            logger.error(f"自动清理过程中出错: {e!s}")
            return stats

    def _auto_cleanup_loop(self) -> None:
        """自动清理线程的后台循环"""
        logger.debug("启动自动资源清理线程")

        while not self._shutdown_flag.is_set():
            try:
                # 休眠配置的间隔时间
                if self._shutdown_flag.wait(timeout=self._auto_cleanup_interval):
                    break  # 如果设置了关闭标志，则退出

                # 执行清理
                cleanup_stats = self.auto_cleanup()

                if cleanup_stats["total_cleaned"] > 0:
                    logger.info(
                        f"自动清理: {cleanup_stats['total_cleaned']} 个资源已清理 "
                        f"({cleanup_stats['idle_cleaned']} 个空闲, {cleanup_stats['pending_cleaned']} 个待清理, "
                        f"{cleanup_stats['errors_cleaned']} 个错误, {cleanup_stats['failed']} 个失败)"
                    )
            except Exception as e:
                logger.error(f"自动清理线程中发生错误: {e!s}")

        logger.info("自动资源清理线程已停止")

    def _start_auto_cleanup(self) -> None:
        """启动自动清理线程"""
        if self._cleanup_thread is None or not self._cleanup_thread.is_alive():
            self._shutdown_flag.clear()
            self._cleanup_thread = threading.Thread(
                target=self._auto_cleanup_loop, daemon=True, name="ResourceManagerCleanup"
            )
            self._cleanup_thread.start()

    def _stop_auto_cleanup(self) -> None:
        """停止自动清理线程"""
        if self._cleanup_thread and self._cleanup_thread.is_alive():
            self._shutdown_flag.set()
            self._cleanup_thread.join(timeout=5.0)

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取资源管理统计信息

        Returns:
            包含资源统计信息的字典
        """
        with self._cleanup_lock:
            # 克隆基本统计信息
            stats = self._stats.copy()

            # 添加当前计数
            stats.update(
                {
                    "active": len(self._resources_by_status[ResourceStatus.ACTIVE]),
                    "idle": len(self._resources_by_status[ResourceStatus.IDLE]),
                    "pending": len(self._resources_by_status[ResourceStatus.PENDING_CLEANUP]),
                    "error": len(self._resources_by_status[ResourceStatus.ERROR]),
                    "total_managed": len(self._resources),
                    "by_type": {
                        rtype.value: len(self._resources_by_type[rtype]) for rtype in ResourceType
                    },
                }
            )

            # 计算潜在泄漏计数
            active_resources = sum(
                1 for res in self._resources.values() if res.status != ResourceStatus.CLEANED
            )
            stats["potential_leaks"] = active_resources

            # 计算清理成功率
            if stats["created"] > 0:
                stats["cleanup_rate"] = (stats["cleaned"] / stats["created"]) * 100.0
            else:
                stats["cleanup_rate"] = 100.0

            return stats

    def scan_for_orphaned_resources(self) -> List[str]:
        """
        扫描孤立资源（没有依赖或被依赖）

        Returns:
            似乎被孤立的资源ID列表
        """
        orphans = []

        with self._cleanup_lock:
            for res_id, resource in self._resources.items():
                if (
                    resource.status != ResourceStatus.CLEANED
                    and not resource.dependencies
                    and not resource.dependents
                    and resource.time_since_last_use() > 1800
                ):  # 30分钟
                    orphans.append(res_id)

        return orphans

    def shutdown(self) -> Any:
        """执行最终清理并关闭资源管理器"""
        logger.info("正在关闭资源管理器...")

        # 停止自动清理线程
        self._stop_auto_cleanup()

        # 获取清理前的最终统计信息
        stats_before = self.get_statistics()

        # 清理所有资源
        cleanup_results = self.cleanup_all(force=True)

        # 计算成功和失败数量
        success_count = sum(1 for success in cleanup_results.values() if success)
        failure_count = sum(1 for success in cleanup_results.values() if not success)

        # 获取清理后的最终统计信息
        stats_after = self.get_statistics()

        logger.info(
            f"资源管理器关闭: "
            f"{success_count} 个资源成功清理, "
            f"{failure_count} 个清理失败。"
            f"最终清理率: {stats_after['cleanup_rate']:.2f}%"
        )

        return {
            "stats_before": stats_before,
            "stats_after": stats_after,
            "success_count": success_count,
            "failure_count": failure_count,
        }


# 帮助函数 - 文件资源
def register_file_resource(
    file_path: str,
    file_handle: Any = None,
    owner: str = "",
    description: str = "",
    priority: CleanupPriority = CleanupPriority.NORMAL,
    dependencies: List[str] = None,
    auto_close: bool = True,
    manager: "ResourceManager" = None,
) -> str:
    """
    注册文件资源

    Args:
        file_path: 文件路径
        file_handle: 文件句柄（如果已打开）
        owner: 拥有此资源的组件
        description: 人类可读的描述
        priority: 清理优先级
        dependencies: 资源依赖
        auto_close: 是否在清理时自动关闭文件
        manager: ResourceManager实例（默认使用全局单例）

    Returns:
        资源ID
    """
    if manager is None:
        # 注意：全局资源管理器在文件末尾定义
        # 这里我们获取模块级别的resource_manager
        import sys

        current_module = sys.modules[__name__]
        manager = getattr(current_module, "resource_manager", None)
        if manager is None:
            manager = ResourceManager()

    def cleanup_file(file_info: Any) -> None:
        """关闭文件句柄并可选择删除文件"""
        fh = file_info.get("handle")
        path = file_info.get("path")

        try:
            if fh and auto_close and hasattr(fh, "close") and callable(fh.close):
                fh.close()
                logger.debug(f"已关闭文件: {path}")
        except Exception as e:
            logger.error(f"关闭文件 {path} 时出错: {e!s}")

    file_info = {"path": file_path, "handle": file_handle}

    return manager.register(
        resource_value=file_info,
        resource_type=ResourceType.FILE,
        cleanup_func=cleanup_file,
        owner=owner,
        description=description or f"文件: {file_path}",
        priority=priority,
        dependencies=dependencies,
    )


# 帮助函数 - 目录资源
def register_directory_resource(
    dir_path: str,
    owner: str = "",
    description: str = "",
    priority: CleanupPriority = CleanupPriority.NORMAL,
    dependencies: List[str] = None,
    auto_delete: bool = False,
    manager: "ResourceManager" = None,
) -> str:
    """
    注册目录资源

    Args:
        dir_path: 目录路径
        owner: 拥有此资源的组件
        description: 人类可读的描述
        priority: 清理优先级
        dependencies: 资源依赖
        auto_delete: 是否在清理时自动删除目录
        manager: ResourceManager实例（默认使用全局单例）

    Returns:
        资源ID
    """
    if manager is None:
        # 注意：全局资源管理器在文件末尾定义
        import sys

        current_module = sys.modules[__name__]
        manager = getattr(current_module, "resource_manager", None)
        if manager is None:
            manager = ResourceManager()

    def cleanup_directory(dir_info: Any) -> None:
        """清理目录（如果启用了auto_delete）"""
        path = dir_info.get("path")

        if auto_delete and path and os.path.exists(path):
            try:
                shutil.rmtree(path)
                logger.debug(f"已删除目录: {path}")
            except Exception as e:
                logger.error(f"删除目录 {path} 时出错: {e!s}")

    dir_info = {
        "path": dir_path,
    }

    return manager.register(
        resource_value=dir_info,
        resource_type=ResourceType.DIRECTORY,
        cleanup_func=cleanup_directory,
        owner=owner,
        description=description or f"目录: {dir_path}",
        priority=priority,
        dependencies=dependencies,
    )


# 帮助函数 - 进程资源
def register_process_resource(
    process: Any,
    cmd: str = "",
    owner: str = "",
    description: str = "",
    priority: CleanupPriority = CleanupPriority.HIGH,
    dependencies: List[str] = None,
    manager: "ResourceManager" = None,
) -> str:
    """
    注册进程资源

    Args:
        process: 进程对象
        cmd: 命令行（用于参考）
        owner: 拥有此资源的组件
        description: 人类可读的描述
        priority: 清理优先级
        dependencies: 资源依赖
        manager: ResourceManager实例（默认使用全局单例）

    Returns:
        资源ID
    """
    if manager is None:
        # 注意：全局资源管理器在文件末尾定义
        import sys

        current_module = sys.modules[__name__]
        manager = getattr(current_module, "resource_manager", None)
        if manager is None:
            manager = ResourceManager()

    def cleanup_process(proc: Any) -> None:
        """终止并清理进程"""
        try:
            if hasattr(proc, "kill") and callable(proc.kill):
                proc.kill()
            elif hasattr(proc, "terminate") and callable(proc.terminate):
                proc.terminate()
            logger.debug(f"已终止进程: {cmd}")
        except Exception as e:
            logger.error(f"终止进程 {cmd} 时出错: {e!s}")

    return manager.register(
        resource_value=process,
        resource_type=ResourceType.PROCESS,
        cleanup_func=cleanup_process,
        owner=owner,
        description=description or f"进程: {cmd}",
        priority=priority,
        dependencies=dependencies,
    )


# 帮助函数 - 内存资源
def register_memory_resource(
    memory_obj: Any,
    size_bytes: int = 0,
    owner: str = "",
    description: str = "",
    priority: CleanupPriority = CleanupPriority.NORMAL,
    dependencies: List[str] = None,
    manager: "ResourceManager" = None,
) -> str:
    """
    注册内存资源

    Args:
        memory_obj: 内存对象（例如大型numpy数组）
        size_bytes: 大小（字节）
        owner: 拥有此资源的组件
        description: 人类可读的描述
        priority: 清理优先级
        dependencies: 资源依赖
        manager: ResourceManager实例（默认使用全局单例）

    Returns:
        资源ID
    """
    if manager is None:
        # 注意：全局资源管理器在文件末尾定义
        import sys

        current_module = sys.modules[__name__]
        manager = getattr(current_module, "resource_manager", None)
        if manager is None:
            manager = ResourceManager()

    def cleanup_memory(obj: Any) -> None:
        """通过删除引用释放内存"""
        # 对象将在引用被移除时被垃圾回收
        pass

    size_desc = f" ({size_bytes / 1024 / 1024:.2f} MB)" if size_bytes > 0 else ""

    return manager.register(
        resource_value=memory_obj,
        resource_type=ResourceType.MEMORY,
        cleanup_func=cleanup_memory,
        owner=owner,
        description=description or f"内存: {size_desc}",
        priority=priority,
        dependencies=dependencies,
    )


# 帮助函数 - 清理资源
def cleanup_resources(
    owner: str = None, resource_type: ResourceType = None, manager: "ResourceManager" = None
) -> Dict[str, bool]:
    """
    按所有者或类型清理资源

    Args:
        owner: 资源所有者（如果指定）
        resource_type: 资源类型（如果指定）
        manager: ResourceManager实例（默认使用全局单例）

    Returns:
        清理结果
    """
    if manager is None:
        # 注意：全局资源管理器在文件末尾定义
        import sys

        current_module = sys.modules[__name__]
        manager = getattr(current_module, "resource_manager", None)
        if manager is None:
            manager = ResourceManager()

    if owner:
        return manager.cleanup_by_owner(owner)
    if resource_type:
        return manager.cleanup_by_type(resource_type)
    return manager.auto_cleanup()


# 创建单例实例
resource_manager = ResourceManager()
