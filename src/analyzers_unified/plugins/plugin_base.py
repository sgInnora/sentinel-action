#!/usr/bin/env python3

"""
Radare2 插件基础类
================

定义Radare2插件系统的基础类和接口。
支持架构、格式和分析三大类插件。
"""

import asyncio
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class PluginType(Enum):
    """插件类型枚举"""

    ARCHITECTURE = "architecture"  # CPU架构支持插件
    FORMAT = "format"  # 文件格式支持插件
    ANALYSIS = "analysis"  # 分析功能插件


class PluginPriority(Enum):
    """插件优先级"""

    LOW = 0
    MEDIUM = 50
    HIGH = 100
    CRITICAL = 200


@dataclass
class PluginMetadata:
    """插件元数据"""

    name: str
    version: str
    description: str
    author: str
    plugin_type: PluginType
    priority: PluginPriority
    supported_formats: List[str]
    supported_architectures: List[str]
    dependencies: List[str]
    created_at: datetime
    enabled: bool = True


@dataclass
class PluginResult:
    """插件执行结果"""

    success: bool
    data: Dict[str, Any]
    errors: List[str]
    warnings: List[str]
    execution_time: float
    plugin_name: str
    metadata: Dict[str, Any]


class RadarePluginBase(ABC):
    """Radare2插件基础类"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化插件

        Args:
            config: 插件配置
        """
        self.config = config or {}
        self.logger = logging.getLogger(self.__class__.__name__)
        self.initialized = False
        self._execution_stats = {
            "total_runs": 0,
            "successful_runs": 0,
            "failed_runs": 0,
            "average_execution_time": 0.0,
            "last_run": None,
        }

    @property
    @abstractmethod
    def metadata(self) -> PluginMetadata:
        """插件元数据"""
        pass

    async def initialize(self) -> bool:
        """
        初始化插件

        Returns:
            初始化是否成功
        """
        try:
            await self._initialize_plugin()
            self.initialized = True
            self.logger.info(f"插件 {self.metadata.name} 初始化成功")
            return True
        except Exception as e:
            self.logger.error(f"插件 {self.metadata.name} 初始化失败: {e}")
            return False

    @abstractmethod
    async def _initialize_plugin(self) -> None:
        """子类实现的初始化逻辑"""
        pass

    async def execute(self, r2_session: Any, context: Dict[str, Any]) -> PluginResult:
        """
        执行插件分析

        Args:
            r2_session: Radare2会话对象
            context: 执行上下文

        Returns:
            插件执行结果
        """
        start_time = asyncio.get_running_loop().time()
        self._execution_stats["total_runs"] += 1

        try:
            if not self.initialized:
                await self.initialize()

            result_data = await self._execute_analysis(r2_session, context)

            execution_time = asyncio.get_running_loop().time() - start_time
            self._execution_stats["successful_runs"] += 1
            self._update_execution_stats(execution_time)

            return PluginResult(
                success=True,
                data=result_data,
                errors=[],
                warnings=[],
                execution_time=execution_time,
                plugin_name=self.metadata.name,
                metadata={
                    "plugin_type": self.metadata.plugin_type.value,
                    "version": self.metadata.version,
                    "priority": self.metadata.priority.value,
                },
            )

        except Exception as e:
            execution_time = asyncio.get_running_loop().time() - start_time
            self._execution_stats["failed_runs"] += 1
            self._update_execution_stats(execution_time)

            self.logger.error(f"插件 {self.metadata.name} 执行失败: {e}")

            return PluginResult(
                success=False,
                data={},
                errors=[str(e)],
                warnings=[],
                execution_time=execution_time,
                plugin_name=self.metadata.name,
                metadata={
                    "plugin_type": self.metadata.plugin_type.value,
                    "version": self.metadata.version,
                    "priority": self.metadata.priority.value,
                },
            )

    @abstractmethod
    async def _execute_analysis(self, r2_session: Any, context: Dict[str, Any]) -> Dict[str, Any]:
        """子类实现的分析逻辑"""
        pass

    def can_handle(self, file_format: str, architecture: str) -> bool:
        """
        检查插件是否能处理指定的文件格式和架构

        Args:
            file_format: 文件格式
            architecture: CPU架构

        Returns:
            是否能处理
        """
        format_match = not self.metadata.supported_formats or file_format.lower() in [
            f.lower() for f in self.metadata.supported_formats
        ]

        arch_match = not self.metadata.supported_architectures or architecture.lower() in [
            a.lower() for a in self.metadata.supported_architectures
        ]

        return format_match and arch_match

    def get_execution_stats(self) -> Dict[str, Any]:
        """获取插件执行统计信息"""
        return self._execution_stats.copy()

    def _update_execution_stats(self, execution_time: float) -> None:
        """更新执行统计"""
        total_runs = self._execution_stats["total_runs"]
        current_avg = self._execution_stats["average_execution_time"]

        # 计算新的平均执行时间
        self._execution_stats["average_execution_time"] = (
            current_avg * (total_runs - 1) + execution_time
        ) / total_runs
        self._execution_stats["last_run"] = datetime.now()

    async def cleanup(self) -> None:
        """清理插件资源"""
        try:
            await self._cleanup_plugin()
            self.logger.info(f"插件 {self.metadata.name} 清理完成")
        except Exception as e:
            self.logger.error(f"插件 {self.metadata.name} 清理失败: {e}")

    async def _cleanup_plugin(self) -> None:
        """子类实现的清理逻辑"""
        pass

    def validate_dependencies(self) -> Tuple[bool, List[str]]:
        """
        验证插件依赖

        Returns:
            (是否满足依赖, 缺失的依赖列表)
        """
        missing_deps = []

        for dep in self.metadata.dependencies:
            if not self._check_dependency(dep):
                missing_deps.append(dep)

        return len(missing_deps) == 0, missing_deps

    def _check_dependency(self, dependency: str) -> bool:
        """
        检查单个依赖是否满足

        Args:
            dependency: 依赖名称

        Returns:
            是否满足依赖
        """
        # 这里可以实现具体的依赖检查逻辑
        # 例如检查Python包、系统命令等
        try:
            if dependency.startswith("python:"):
                # Python包依赖
                import importlib

                package_name = dependency.replace("python:", "")
                importlib.import_module(package_name)
                return True
            if dependency.startswith("cmd:"):
                # 系统命令依赖
                import shutil

                cmd_name = dependency.replace("cmd:", "")
                return shutil.which(cmd_name) is not None
            # 默认假设满足
            return True
        except ImportError:
            return False
        except Exception:
            return False


class ArchitecturePlugin(RadarePluginBase):
    """CPU架构支持插件基类"""

    @property
    def plugin_type(self) -> PluginType:
        return PluginType.ARCHITECTURE

    @abstractmethod
    async def detect_architecture(
        self, r2_session: Any, file_info: Dict[str, Any]
    ) -> Optional[str]:
        """检测文件的CPU架构"""
        pass

    @abstractmethod
    async def configure_analysis_for_arch(
        self, r2_session: Any, architecture: str
    ) -> Dict[str, Any]:
        """为特定架构配置分析参数"""
        pass


class FormatPlugin(RadarePluginBase):
    """文件格式支持插件基类"""

    @property
    def plugin_type(self) -> PluginType:
        return PluginType.FORMAT

    @abstractmethod
    async def detect_format(self, r2_session: Any, file_path: str) -> Optional[str]:
        """检测文件格式"""
        pass

    @abstractmethod
    async def extract_format_specific_info(self, r2_session: Any, file_path: str) -> Dict[str, Any]:
        """提取格式特定信息"""
        pass


class AnalysisPlugin(RadarePluginBase):
    """分析功能插件基类"""

    @property
    def plugin_type(self) -> PluginType:
        return PluginType.ANALYSIS

    @abstractmethod
    async def perform_analysis(self, r2_session: Any, context: Dict[str, Any]) -> Dict[str, Any]:
        """执行分析功能"""
        pass

    @abstractmethod
    def get_analysis_capabilities(self) -> List[str]:
        """获取分析能力列表"""
        pass
