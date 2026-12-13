#!/usr/bin/env python3

"""
统一分析框架模块
-----------------

提供统一的分析框架接口和实现，用于协调不同的分析引擎、聚合结果、管理分析流程。
该框架支持同步和异步操作，集成了依赖注入系统和资源管理功能。
"""

import asyncio
import json
import logging
import os
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union


# 引入依赖注入和资源管理（可选依赖）
try:
    from ..di.container import Container, ServiceProvider
    from ..di.exceptions import ServiceResolutionException
    from ..resource.resource_manager import AsyncResourceManager, ResourceManager
    from ..resource.resource_types import ResourceType

    DI_AVAILABLE = True
except (ImportError, ModuleNotFoundError):
    Container = None
    ServiceProvider = None
    ServiceResolutionException = None
    ResourceManager = None
    AsyncResourceManager = None
    ResourceType = None
    DI_AVAILABLE = False

# 设置日志
logger = logging.getLogger(__name__)


class AnalysisStatus(Enum):
    """分析状态枚举"""

    PENDING = "pending"  # 等待分析
    INITIALIZING = "initializing"  # 初始化中
    RUNNING = "running"  # 分析中
    SUCCEEDED = "succeeded"  # 成功完成
    FAILED = "failed"  # 失败
    CANCELED = "canceled"  # 已取消
    TIMEOUT = "timeout"  # 超时


class AnalysisType(Enum):
    """分析类型枚举"""

    APK = "apk"  # Android应用包分析
    DEX = "dex"  # DEX文件分析
    BINARY = "binary"  # 通用二进制文件分析
    CRYPTO = "crypto"  # 加密分析
    DYNAMIC = "dynamic"  # 动态分析
    NETWORK = "network"  # 网络分析
    PERMISSION = "permission"  # 权限分析
    OBFUSCATION = "obfuscation"  # 混淆分析
    COMPREHENSIVE = "comprehensive"  # 综合分析


class AnalysisPhase(Enum):
    """分析阶段枚举"""

    PRE_PROCESSING = "pre_processing"  # 预处理阶段
    BASIC_ANALYSIS = "basic_analysis"  # 基础分析
    DEEP_ANALYSIS = "deep_analysis"  # 深度分析
    POST_PROCESSING = "post_processing"  # 后处理阶段
    REPORTING = "reporting"  # 报告生成


@dataclass
class AnalysisContext:
    """分析上下文，存储分析过程中的状态和数据"""

    # 基本信息
    analysis_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None

    # 分析配置
    file_path: str = ""
    file_type: str = ""
    options: Dict[str, Any] = field(default_factory=dict)
    analysis_types: List[AnalysisType] = field(default_factory=list)

    # 状态和结果
    status: AnalysisStatus = AnalysisStatus.PENDING
    current_phase: AnalysisPhase = AnalysisPhase.PRE_PROCESSING
    progress: int = 0
    message: str = ""
    errors: List[Dict[str, Any]] = field(default_factory=list)

    # 结果数据
    results: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    # 资源追踪
    temp_files: List[str] = field(default_factory=list)
    resource_manager: Optional[ResourceManager] = None
    async_resource_manager: Optional[AsyncResourceManager] = None

    def __post_init__(self) -> None:
        """初始化后处理"""
        # 配置资源管理器（可选依赖）
        if ResourceManager is not None:
            self.resource_manager = ResourceManager(self.analysis_id)
            self.async_resource_manager = AsyncResourceManager(self.analysis_id)
        else:
            self.resource_manager = None
            self.async_resource_manager = None

    def complete(self, success: bool = True) -> None:
        """完成分析，设置结束时间和状态"""
        self.end_time = time.time()
        self.status = AnalysisStatus.SUCCEEDED if success else AnalysisStatus.FAILED

    def update_progress(self, progress: int, message: str = "") -> None:
        """更新进度信息"""
        self.progress = progress
        if message:
            self.message = message

    def add_error(
        self, message: str, phase: str = "", engine: str = "", exception: Exception = None
    ) -> None:
        """添加错误信息"""
        error = {
            "message": message,
            "timestamp": time.time(),
            "phase": phase or self.current_phase.value if self.current_phase else "",
            "engine": engine,
        }

        if exception:
            error["exception"] = str(exception)
            error["exception_type"] = exception.__class__.__name__

        self.errors.append(error)

    def add_result(self, engine_name: str, result: Dict[str, Any]) -> None:
        """添加引擎分析结果"""
        self.results[engine_name] = result

    def get_duration(self) -> float:
        """获取分析持续时间（秒）"""
        if self.end_time:
            return self.end_time - self.start_time
        return time.time() - self.start_time

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "analysis_id": self.analysis_id,
            "file_path": self.file_path,
            "file_type": self.file_type,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.get_duration(),
            "status": self.status.value,
            "current_phase": self.current_phase.value if self.current_phase else None,
            "progress": self.progress,
            "message": self.message,
            "errors": self.errors,
            "options": self.options,
            "analysis_types": [t.value for t in self.analysis_types],
            "result_count": len(self.results),
        }


class IAnalyzer(ABC):
    """分析器接口，定义所有分析器必须实现的方法"""

    @property
    @abstractmethod
    def name(self) -> str:
        """分析器名称"""
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        """分析器描述"""
        pass

    @property
    @abstractmethod
    def version(self) -> str:
        """分析器版本"""
        pass

    @property
    @abstractmethod
    def analysis_types(self) -> Set[AnalysisType]:
        """支持的分析类型"""
        pass

    @property
    @abstractmethod
    def supported_file_types(self) -> List[str]:
        """支持的文件类型"""
        pass

    @abstractmethod
    def can_analyze(self, file_type: str, analysis_type: AnalysisType) -> bool:
        """
        检查是否可以分析指定类型的文件

        Args:
            file_type: 文件类型
            analysis_type: 分析类型

        Returns:
            是否支持分析
        """
        pass

    @abstractmethod
    def analyze(self, context: AnalysisContext) -> Dict[str, Any]:
        """
        同步分析方法

        Args:
            context: 分析上下文

        Returns:
            分析结果
        """
        pass

    @abstractmethod
    async def analyze_async(self, context: AnalysisContext) -> Dict[str, Any]:
        """
        异步分析方法

        Args:
            context: 分析上下文

        Returns:
            分析结果
        """
        pass

    @abstractmethod
    def get_metadata(self) -> Dict[str, Any]:
        """
        获取分析器元数据

        Returns:
            元数据字典
        """
        pass


class BaseAnalyzer(IAnalyzer):
    """分析器基类，提供通用实现"""

    def __init__(self, name: str, version: str = "1.0.0") -> None:
        """
        初始化分析器

        Args:
            name: 分析器名称
            version: 分析器版本
        """
        self._name = name
        self._version = version
        self._description = f"{name} analyzer"
        self._analysis_types = {AnalysisType.COMPREHENSIVE}
        self._supported_file_types = ["all"]
        self._priority = 0
        self.logger = logging.getLogger(f"analyzer.{name}")

    @property
    def name(self) -> str:
        return self._name

    @property
    def description(self) -> str:
        return self._description

    @property
    def version(self) -> str:
        return self._version

    @property
    def analysis_types(self) -> Set[AnalysisType]:
        return self._analysis_types

    @property
    def supported_file_types(self) -> List[str]:
        return self._supported_file_types

    def can_analyze(self, file_type: str, analysis_type: AnalysisType) -> bool:
        """检查是否支持分析"""
        file_type_supported = (
            "all" in self.supported_file_types or file_type in self.supported_file_types
        )
        analysis_type_supported = analysis_type in self.analysis_types
        return file_type_supported and analysis_type_supported

    def analyze(self, context: AnalysisContext) -> Dict[str, Any]:
        """同步分析实现"""
        self.logger.warning(f"{self.name} 未实现同步分析方法，将使用异步版本")
        return asyncio.run(self.analyze_async(context))

    async def analyze_async(self, context: AnalysisContext) -> Dict[str, Any]:
        """异步分析实现"""
        self.logger.warning(f"{self.name} 未实现异步分析方法")
        return {"success": False, "error": "分析器未实现分析方法", "analyzer": self.name}

    def get_metadata(self) -> Dict[str, Any]:
        """获取元数据"""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "analysis_types": [t.value for t in self.analysis_types],
            "supported_file_types": self.supported_file_types,
            "priority": self._priority,
        }


class APKAnalyzer(BaseAnalyzer):
    """APK分析器，统一基础APK分析功能"""

    def __init__(self) -> None:
        """初始化APK分析器"""
        super().__init__("apk_analyzer", "1.0.0")
        self._description = "Android APK文件分析器"
        self._analysis_types = {AnalysisType.APK, AnalysisType.COMPREHENSIVE}
        self._supported_file_types = ["apk", "xapk"]
        self._priority = 10

    async def analyze_async(self, context: AnalysisContext) -> Dict[str, Any]:
        """异步分析APK文件"""
        file_path = context.file_path

        if not os.path.exists(file_path):
            context.add_error(f"文件不存在: {file_path}", engine=self.name)
            return {"success": False, "error": f"文件不存在: {file_path}"}

        try:
            # 使用异步资源管理器注册文件资源
            async with context.async_resource_manager.register_resource(
                file_path, ResourceType.FILE, cleanup_required=False
            ):
                # 更新进度
                context.update_progress(10, "开始分析APK基本信息")

                # 基本文件信息
                file_size = os.path.getsize(file_path)
                file_name = os.path.basename(file_path)

                # 创建结果对象
                result = {
                    "success": True,
                    "analyzer": self.name,
                    "timestamp": time.time(),
                    "file_info": {
                        "name": file_name,
                        "path": file_path,
                        "size": file_size,
                        "type": "apk",
                    },
                    "app_info": {},
                    "components": {
                        "activities": [],
                        "services": [],
                        "receivers": [],
                        "providers": [],
                    },
                    "permissions": [],
                    "files": {"dex": [], "native_libs": [], "assets": [], "resources": []},
                    "security": {},
                }

                # 这里可以添加更多分析逻辑，或调用外部工具
                # 对于演示，我们使用一个简化的实现

                # 更新进度
                context.update_progress(50, "分析APK组件和权限")

                # 添加示例结果
                result["app_info"] = await self._extract_app_info(file_path)
                result["permissions"] = await self._extract_permissions(file_path)
                result["components"] = await self._extract_components(file_path)
                result["security"] = await self._analyze_security(file_path)
                result["files"] = await self._analyze_file_structure(file_path)

                # 完成分析
                context.update_progress(100, "APK分析完成")

                return result

        except Exception as e:
            context.add_error(f"APK分析失败: {e!s}", engine=self.name, exception=e)
            return {"success": False, "error": str(e), "analyzer": self.name}

    async def _extract_app_info(self, file_path: str) -> Dict[str, Any]:
        """提取应用基本信息"""
        # 实际实现应解析AndroidManifest.xml
        # 简化示例
        return {
            "package": "example.package",
            "version_name": "1.0.0",
            "version_code": "1",
            "min_sdk": "21",
            "target_sdk": "30",
        }

    async def _extract_permissions(self, file_path: str) -> List[str]:
        """提取权限信息"""
        # 简化示例
        return ["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"]

    async def _extract_components(self, file_path: str) -> Dict[str, List[str]]:
        """提取组件信息"""
        # 简化示例
        return {
            "activities": ["MainActivity", "SettingsActivity"],
            "services": ["BackgroundService"],
            "receivers": ["BootReceiver"],
            "providers": ["DataProvider"],
        }

    async def _analyze_security(self, file_path: str) -> Dict[str, Any]:
        """分析安全特性"""
        # 简化示例
        return {
            "signature": "v2",
            "encryption": ["AES", "RSA"],
            "root_detection": True,
            "obfuscation": True,
        }

    async def _analyze_file_structure(self, file_path: str) -> Dict[str, List[str]]:
        """分析文件结构"""
        # 简化示例
        return {
            "dex": ["classes.dex", "classes2.dex"],
            "native_libs": ["lib/armeabi-v7a/libexample.so"],
            "assets": ["assets/config.json"],
            "resources": ["res/layout/activity_main.xml"],
        }


class AnalyzerRegistry:
    """分析器注册表，管理所有可用的分析器"""

    def __init__(self) -> None:
        """初始化注册表"""
        self._analyzers: Dict[str, IAnalyzer] = {}

    def register(self, analyzer: IAnalyzer) -> None:
        """
        注册分析器

        Args:
            analyzer: 分析器实例
        """
        if analyzer.name in self._analyzers:
            logger.warning(f"分析器 '{analyzer.name}' 已存在，将被覆盖")

        self._analyzers[analyzer.name] = analyzer
        logger.debug(f"注册分析器: {analyzer.name} v{analyzer.version}")

    def unregister(self, name: str) -> None:
        """
        注销分析器

        Args:
            name: 分析器名称
        """
        if name in self._analyzers:
            del self._analyzers[name]
            logger.debug(f"注销分析器: {name}")

    def get(self, name: str) -> Optional[IAnalyzer]:
        """
        获取分析器

        Args:
            name: 分析器名称

        Returns:
            分析器实例，如果不存在则返回None
        """
        return self._analyzers.get(name)

    def list_analyzers(self) -> List[str]:
        """
        列出所有分析器

        Returns:
            分析器名称列表
        """
        return list(self._analyzers.keys())

    def get_all(self) -> Dict[str, IAnalyzer]:
        """
        获取所有分析器

        Returns:
            分析器字典
        """
        return self._analyzers.copy()

    def find_analyzers(self, file_type: str, analysis_type: AnalysisType) -> List[IAnalyzer]:
        """
        查找能够处理指定文件和分析类型的分析器

        Args:
            file_type: 文件类型
            analysis_type: 分析类型

        Returns:
            匹配的分析器列表
        """
        return [
            analyzer
            for analyzer in self._analyzers.values()
            if analyzer.can_analyze(file_type, analysis_type)
        ]


class AnalysisTaskManager:
    """分析任务管理器，负责创建、执行和跟踪分析任务"""

    def __init__(self, analyzer_registry: AnalyzerRegistry) -> None:
        """
        初始化任务管理器

        Args:
            analyzer_registry: 分析器注册表
        """
        self._registry = analyzer_registry
        self._tasks: Dict[str, AnalysisContext] = {}
        self._executor = ThreadPoolExecutor(max_workers=4)
        self.logger = logging.getLogger("analysis_task_manager")

    def create_task(self, file_path: str, options: Dict[str, Any] = None) -> AnalysisContext:
        """
        创建分析任务

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析上下文
        """
        # 确定文件类型
        file_type = self._get_file_type(file_path)

        # 创建任务上下文
        context = AnalysisContext(file_path=file_path, file_type=file_type, options=options or {})

        # 确定分析类型
        analysis_types = options.get("analysis_types", ["comprehensive"])
        context.analysis_types = [
            AnalysisType(t) if isinstance(t, str) else t for t in analysis_types
        ]

        # 存储任务
        self._tasks[context.analysis_id] = context

        return context

    def get_task(self, task_id: str) -> Optional[AnalysisContext]:
        """
        获取任务

        Args:
            task_id: 任务ID

        Returns:
            分析上下文，如果不存在则返回None
        """
        return self._tasks.get(task_id)

    def list_tasks(self) -> List[str]:
        """
        列出所有任务

        Returns:
            任务ID列表
        """
        return list(self._tasks.keys())

    def run_task(self, task_id: str) -> None:
        """
        同步运行任务

        Args:
            task_id: 任务ID

        Raises:
            ValueError: 任务不存在时抛出
        """
        context = self.get_task(task_id)
        if not context:
            raise ValueError(f"任务不存在: {task_id}")

        # 更新状态
        context.status = AnalysisStatus.RUNNING

        try:
            # 执行分析流程
            self._run_analysis_workflow(context)

            # 如果没有分析器结果，或者所有分析器都成功，则标记为成功
            has_analyzers = len(context.results) > 0
            all_success = all(result.get("success", False) for result in context.results.values())
            success = not has_analyzers or (has_analyzers and all_success and not context.errors)

            # 设置完成状态
            context.complete(success)

        except Exception as e:
            # 处理异常
            context.add_error(f"任务执行异常: {e!s}", exception=e)
            context.complete(False)
            self.logger.exception(f"任务 {task_id} 执行失败")

    async def run_task_async(self, task_id: str) -> None:
        """
        异步运行任务

        Args:
            task_id: 任务ID

        Raises:
            ValueError: 任务不存在时抛出
        """
        context = self.get_task(task_id)
        if not context:
            raise ValueError(f"任务不存在: {task_id}")

        # 更新状态
        context.status = AnalysisStatus.RUNNING

        try:
            # 执行分析流程
            await self._run_analysis_workflow_async(context)

            # 如果没有分析器结果，或者所有分析器都成功，则标记为成功
            has_analyzers = len(context.results) > 0
            all_success = all(result.get("success", False) for result in context.results.values())
            success = not has_analyzers or (has_analyzers and all_success and not context.errors)

            # 设置完成状态
            context.complete(success)

        except Exception as e:
            # 处理异常
            context.add_error(f"任务执行异常: {e!s}", exception=e)
            context.complete(False)
            self.logger.exception(f"任务 {task_id} 执行失败")

    def cancel_task(self, task_id: str) -> bool:
        """
        取消任务

        Args:
            task_id: 任务ID

        Returns:
            是否成功取消
        """
        context = self.get_task(task_id)
        if not context or context.status not in [AnalysisStatus.PENDING, AnalysisStatus.RUNNING]:
            return False

        context.status = AnalysisStatus.CANCELED
        context.end_time = time.time()
        return True

    def clean_task(self, task_id: str) -> bool:
        """
        清理任务资源

        Args:
            task_id: 任务ID

        Returns:
            清理是否成功
        """
        context = self.get_task(task_id)
        if not context:
            return False

        # 清理临时文件
        for temp_file in context.temp_files:
            if os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except Exception as e:
                    self.logger.warning(f"清理临时文件 {temp_file} 失败: {e!s}")

        # 从任务列表中移除
        self._tasks.pop(task_id, None)

        return True

    def _get_file_type(self, file_path: str) -> str:
        """
        获取文件类型

        Args:
            file_path: 文件路径

        Returns:
            文件类型
        """
        _, ext = os.path.splitext(file_path)
        return ext[1:].lower() if ext else "unknown"

    def _run_analysis_workflow(self, context: AnalysisContext) -> None:
        """
        执行分析工作流

        Args:
            context: 分析上下文
        """
        file_type = context.file_type

        # 对每种分析类型执行分析
        for analysis_type in context.analysis_types:
            # 找到合适的分析器
            analyzers = self._registry.find_analyzers(file_type, analysis_type)

            if not analyzers:
                context.add_error(
                    f"没有找到支持分析 {file_type} 文件的 {analysis_type.value} 类型分析器",
                    phase=AnalysisPhase.PRE_PROCESSING.value,
                )
                continue

            # 对每个分析器执行分析
            for analyzer in analyzers:
                try:
                    # 更新状态
                    context.update_progress(
                        context.progress + 10,
                        f"使用 {analyzer.name} 开始 {analysis_type.value} 分析",
                    )

                    # 执行分析
                    result = analyzer.analyze(context)

                    # 存储结果
                    context.add_result(analyzer.name, result)

                except Exception as e:
                    context.add_error(
                        f"使用 {analyzer.name} 分析时出错: {e!s}",
                        engine=analyzer.name,
                        exception=e,
                    )

    async def _run_analysis_workflow_async(self, context: AnalysisContext) -> None:
        """
        异步执行分析工作流

        Args:
            context: 分析上下文
        """
        file_type = context.file_type

        # 对每种分析类型执行分析
        for analysis_type in context.analysis_types:
            # 找到合适的分析器
            analyzers = self._registry.find_analyzers(file_type, analysis_type)

            if not analyzers:
                context.add_error(
                    f"没有找到支持分析 {file_type} 文件的 {analysis_type.value} 类型分析器",
                    phase=AnalysisPhase.PRE_PROCESSING.value,
                )
                continue

            # 并发执行所有分析器
            tasks = []
            for analyzer in analyzers:
                tasks.append(self._run_analyzer_async(analyzer, context, analysis_type))

            # 等待所有分析器完成
            await asyncio.gather(*tasks)

    async def _run_analyzer_async(
        self, analyzer: IAnalyzer, context: AnalysisContext, analysis_type: AnalysisType
    ) -> None:
        """
        异步执行单个分析器

        Args:
            analyzer: 分析器
            context: 分析上下文
            analysis_type: 分析类型
        """
        try:
            # 更新状态
            context.update_progress(
                context.progress + 10, f"使用 {analyzer.name} 开始 {analysis_type.value} 分析"
            )

            # 执行分析
            result = await analyzer.analyze_async(context)

            # 确保结果是字典
            if not isinstance(result, dict):
                result = {"success": False, "error": f"分析器返回了非字典结果: {result}"}

            # 添加分析器名称（如果不存在）
            if "analyzer" not in result:
                result["analyzer"] = analyzer.name

            # 存储结果
            context.add_result(analyzer.name, result)

            # 更新状态
            if result.get("success", False):
                context.update_progress(min(context.progress + 10, 90), f"{analyzer.name} 分析完成")
            else:
                error_msg = result.get("error", "未知错误")
                context.add_error(f"分析失败: {error_msg}", engine=analyzer.name)

        except Exception as e:
            context.add_error(
                f"使用 {analyzer.name} 分析时出错: {e!s}", engine=analyzer.name, exception=e
            )


class UnifiedAnalysisFramework:
    """统一分析框架，集成分析器、工作流和任务管理"""

    def __init__(self, register_defaults: bool = True) -> None:
        """
        初始化框架

        Args:
            register_defaults: 是否注册默认分析器
        """
        # Handle missing DI module gracefully
        if Container is None:
            self._container = None
            self._container_error = "Dependency injection module not available"
        else:
            self._container = Container()
            self._container_error = None
        self._registry = AnalyzerRegistry()
        self._task_manager = AnalysisTaskManager(self._registry)
        self.logger = logging.getLogger("unified_analysis_framework")

        # 注册内置分析器
        if register_defaults:
            self._register_built_in_analyzers()

    def register_analyzer(self, analyzer: IAnalyzer) -> None:
        """
        注册分析器

        Args:
            analyzer: 分析器实例
        """
        self._registry.register(analyzer)

    def analyze(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        同步分析文件

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        # 创建任务
        context = self._task_manager.create_task(file_path, options or {})

        # 运行任务
        self._task_manager.run_task(context.analysis_id)

        # 准备结果
        result = self._prepare_result(context)

        # 清理任务
        self._task_manager.clean_task(context.analysis_id)

        return result

    async def analyze_async(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        异步分析文件

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        # 创建任务
        context = self._task_manager.create_task(file_path, options or {})

        # 运行任务
        await self._task_manager.run_task_async(context.analysis_id)

        # 准备结果
        result = self._prepare_result(context)

        # 清理任务
        self._task_manager.clean_task(context.analysis_id)

        return result

    def create_task(self, file_path: str, options: Dict[str, Any] = None) -> str:
        """
        创建分析任务

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            任务ID
        """
        context = self._task_manager.create_task(file_path, options or {})
        return context.analysis_id

    def start_task(self, task_id: str) -> None:
        """
        启动任务

        Args:
            task_id: 任务ID

        Raises:
            ValueError: 任务不存在时抛出
        """
        self._task_manager.run_task(task_id)

    async def start_task_async(self, task_id: str) -> None:
        """
        异步启动任务

        Args:
            task_id: 任务ID

        Raises:
            ValueError: 任务不存在时抛出
        """
        await self._task_manager.run_task_async(task_id)

    def get_task_status(self, task_id: str) -> Dict[str, Any]:
        """
        获取任务状态

        Args:
            task_id: 任务ID

        Returns:
            任务状态字典
        """
        context = self._task_manager.get_task(task_id)
        if not context:
            return {"task_id": task_id, "status": "not_found"}

        return context.to_dict()

    def cancel_task(self, task_id: str) -> bool:
        """
        取消任务

        Args:
            task_id: 任务ID

        Returns:
            是否成功取消
        """
        return self._task_manager.cancel_task(task_id)

    def clean_task(self, task_id: str) -> bool:
        """
        清理任务

        Args:
            task_id: 任务ID

        Returns:
            是否成功清理
        """
        return self._task_manager.clean_task(task_id)

    def list_analyzers(self) -> List[Dict[str, Any]]:
        """
        列出所有分析器信息

        Returns:
            分析器信息列表
        """
        analyzers = self._registry.get_all()
        return [analyzer.get_metadata() for analyzer in analyzers.values()]

    def _register_built_in_analyzers(self) -> None:
        """注册内置分析器"""
        # 注册APK分析器
        self.register_analyzer(APKAnalyzer())

        # 其他内置分析器可在此注册

    def _prepare_result(self, context: AnalysisContext) -> Dict[str, Any]:
        """
        准备最终结果

        Args:
            context: 分析上下文

        Returns:
            分析结果
        """
        # 基本信息
        result = {
            "analysis_id": context.analysis_id,
            "file_path": context.file_path,
            "file_type": context.file_type,
            "start_time": context.start_time,
            "end_time": context.end_time,
            "duration": context.get_duration(),
            "status": context.status.value,
            "analyzers": list(context.results.keys()),
            "errors": context.errors,
        }

        # 合并各分析器的结果
        merged_results = {}
        all_success = True

        for analyzer_name, analyzer_result in context.results.items():
            analyzer_success = analyzer_result.get("success", False)
            all_success = all_success and analyzer_success

            if analyzer_success:
                # 提取有用的结果数据
                for key, value in analyzer_result.items():
                    if key not in ["success", "analyzer", "timestamp"]:
                        # 合并数据
                        if (
                            key in merged_results
                            and isinstance(merged_results[key], dict)
                            and isinstance(value, dict)
                        ):
                            merged_results[key].update(value)
                        else:
                            merged_results[key] = value

        # 设置成功状态（任务完成，且所有分析器都成功）
        result["success"] = context.status == AnalysisStatus.SUCCEEDED and (
            not context.results or all_success
        )

        # 添加合并结果
        result["results"] = merged_results

        return result


# 创建框架单例
unified_framework = UnifiedAnalysisFramework()
