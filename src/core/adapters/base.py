"""
适配器基类模块
------------

提供第三方工具和引擎的适配器基类，定义统一的接口和资源管理功能。
"""

import asyncio
import logging
import os
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, TypeVar, Union


try:
    from src.core.binary_analysis.async_resource_manager import (
        AcquisitionPriority,
        AsyncResourceManager,
        LockMode,
        ResourceType,
    )
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    AsyncResourceManager = None
    LockMode = None
    AcquisitionPriority = None
    ResourceType = None

from .decorators import handle_adapter_exceptions, track_performance
from .exceptions import (
    AdapterException,
    AnalysisException,
    ConfigurationException,
    InitializationException,
    ResourceException,
)
from .metrics import AdapterMetrics
from .resource import AdapterResourceTracker


logger = logging.getLogger(__name__)


class ThirdPartyAdapter(ABC):
    """第三方工具适配器抽象基类"""

    def __init__(
        self, name: str, version: str = "1.0.0", config: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        初始化适配器

        Args:
            name: 适配器名称
            version: 适配器版本
            config: 适配器配置
        """
        self.name = name
        self.version = version
        self.config = config or {}
        self.initialized = False

        # 创建记录器
        self.logger = logging.getLogger(f"adapter.{name}")

        # 创建资源追踪器
        self.resource_tracker = AdapterResourceTracker()

        # 创建性能指标收集器
        self.metrics = AdapterMetrics()

        # 创建异步资源管理器
        self.resource_manager = AsyncResourceManager()

        # 生成唯一标识符
        self.adapter_id = str(uuid.uuid4())[:8]

        # 记录创建时间
        self.created_at = time.time()

        self.logger.info(f"适配器 {name} v{version} 已创建")

    @abstractmethod
    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        pass

    @abstractmethod
    async def analyze(
        self, file_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析文件

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        pass

    @abstractmethod
    async def shutdown(self) -> None:
        """关闭适配器并释放所有资源"""
        pass

    async def register_resource(
        self, resource_id: str, resource_value: Any, cleanup_func: Optional[Callable] = None
    ) -> str:
        """
        注册资源

        Args:
            resource_id: 资源ID
            resource_value: 资源值
            cleanup_func: 清理函数

        Returns:
            注册的资源ID
        """
        return self.resource_tracker.register_resource(
            adapter_name=self.name,
            resource_id=resource_id,
            resource_value=resource_value,
            cleanup_handler=cleanup_func,
        )

    async def get_resource(self, resource_id: str) -> Any:
        """
        获取资源

        Args:
            resource_id: 资源ID

        Returns:
            资源值
        """
        return self.resource_tracker.get_resource(self.name, resource_id)

    async def cleanup_resource(self, resource_id: str) -> bool:
        """
        清理资源

        Args:
            resource_id: 资源ID

        Returns:
            是否成功清理
        """
        return await self.resource_tracker.cleanup_resource_async(self.name, resource_id)

    async def create_temp_file(self, prefix: str = "", suffix: str = "") -> Tuple[str, str]:
        """
        创建临时文件

        Args:
            prefix: 文件名前缀
            suffix: 文件扩展名

        Returns:
            元组 (资源ID, 文件路径)
        """
        return self.resource_tracker.create_temp_file(self.name, prefix, suffix)

    async def create_temp_dir(self, prefix: str = "", suffix: str = "") -> Tuple[str, str]:
        """
        创建临时目录

        Args:
            prefix: 目录名前缀
            suffix: 目录名后缀

        Returns:
            元组 (资源ID, 目录路径)
        """
        return self.resource_tracker.create_temp_dir(self.name, prefix, suffix)

    @handle_adapter_exceptions()
    async def acquire_resource_lock(
        self,
        resource_id: str,
        resource_type: Union[ResourceType, str] = ResourceType.FILE,
        mode: Union[LockMode, str] = LockMode.SHARED,
        priority: Union[AcquisitionPriority, str] = AcquisitionPriority.NORMAL,
        timeout: Optional[float] = 30.0,
    ) -> Optional[str]:
        """
        获取资源锁

        Args:
            resource_id: 资源ID
            resource_type: 资源类型
            mode: 锁定模式
            priority: 获取优先级
            timeout: 超时时间（秒）

        Returns:
            锁ID，如果获取失败则返回None
        """
        # 处理枚举类型参数
        if isinstance(resource_type, str):
            resource_type = ResourceType[resource_type.upper()]

        if isinstance(mode, str):
            mode = LockMode[mode.upper()]

        if isinstance(priority, str):
            priority = AcquisitionPriority[priority.upper()]

        # 获取锁
        return await self.resource_manager.acquire_lock(
            resource_id=resource_id,
            resource_type=resource_type,
            mode=mode,
            priority=priority,
            owner=self.name,
            operation=f"adapter_{self.name}",
            description=f"由适配器 {self.name} 获取的锁",
            timeout=timeout,
        )

    @handle_adapter_exceptions()
    async def release_resource_lock(self, lock_id: str) -> bool:
        """
        释放资源锁

        Args:
            lock_id: 锁ID

        Returns:
            是否成功释放
        """
        return await self.resource_manager.release_lock(lock_id)

    async def __aenter__(self) -> Any:
        """异步上下文管理器入口"""
        if not self.initialized:
            await self.initialize()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """异步上下文管理器退出，确保释放所有资源"""
        await self.shutdown()

    def get_metrics(self, operation_name: Optional[str] = None) -> Dict[str, Any]:
        """
        获取性能指标

        Args:
            operation_name: 操作名称，如果为None则返回所有操作的指标

        Returns:
            指标数据
        """
        if operation_name:
            return self.metrics.get_metrics(self.name, operation_name)
        metrics = self.metrics.get_metrics(self.name)
        return metrics.get(self.name, {})

    def get_metrics_summary(self) -> Dict[str, Any]:
        """
        获取性能指标摘要

        Returns:
            指标摘要
        """
        summary = self.metrics.get_summary(self.name)
        return summary.get(self.name, {})

    async def get_resource_stats(self) -> Dict[str, Any]:
        """
        获取资源统计信息

        Returns:
            资源统计
        """
        stats = self.resource_tracker.get_stats()

        # 添加适配器特定信息
        adapter_stats = {
            "name": self.name,
            "version": self.version,
            "id": self.adapter_id,
            "created_at": self.created_at,
            "uptime": time.time() - self.created_at,
            "initialized": self.initialized,
        }

        # 适配器特定资源计数
        adapter_resource_count = self.resource_tracker.get_resource_count(self.name)

        # 合并统计信息
        return {"adapter": adapter_stats, "resources": {"count": adapter_resource_count, **stats}}
