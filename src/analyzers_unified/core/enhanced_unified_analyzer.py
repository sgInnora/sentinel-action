"""
增强统一分析引擎

本模块实现了Rever-APK的增强统一分析引擎，整合多种分析技术和工具，
提供一致的分析接口和统一的结果格式。它支持静态分析、动态分析、
AI增强分析，并可扩展以支持更多分析方法。

核心特性:
- 模块化设计，支持插件式分析组件
- 统一的分析结果格式
- 灵活的分析策略配置
- 资源高效利用
- 并发和异步分析支持
"""

import asyncio
import importlib
import inspect
import json
import logging
import os
import sys
import tempfile
import time
import traceback
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union


# 导入资源管理和进程管理组件
try:
    from src.core.binary_analysis.async_resource_manager import (
        AcquisitionPriority,
        LockMode,
        ResourceType,
        async_resource_manager,
    )
    from src.core.binary_analysis.process_manager import (
        ProcessManager,
        ProcessPriority,
        ProcessState,
        ProcessType,
    )
    from src.core.binary_analysis.task_manager import (
        TaskManager,
        TaskPriority,
        TaskStatus,
        TaskType,
    )
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    async_resource_manager = None
    LockMode = None
    ResourceType = None
    AcquisitionPriority = None
    ProcessManager = None
    ProcessType = None
    ProcessPriority = None
    ProcessState = None
    TaskManager = None
    TaskStatus = None
    TaskPriority = None
    TaskType = None

# 设置日志
logger = logging.getLogger(__name__)


# 分析类型
class AnalysisType(Enum):
    """分析类型枚举"""

    STATIC = "static"  # 静态分析
    DYNAMIC = "dynamic"  # 动态分析
    HYBRID = "hybrid"  # 混合分析
    AI_ENHANCED = "ai_enhanced"  # AI增强分析
    SECURITY = "security"  # 安全分析
    PERFORMANCE = "performance"  # 性能分析
    COMPATIBILITY = "compatibility"  # 兼容性分析
    CUSTOM = "custom"  # 自定义分析


# 分析目标类型
class AnalysisTargetType(Enum):
    """分析目标类型枚举"""

    APK = "apk"  # Android应用
    IPA = "ipa"  # iOS应用
    ELF = "elf"  # ELF可执行文件
    PE = "pe"  # PE可执行文件
    MACHO = "macho"  # Mach-O可执行文件
    JAR = "jar"  # Java JAR文件
    DEX = "dex"  # Dalvik可执行文件
    SO = "so"  # 共享对象文件
    WASM = "wasm"  # WebAssembly文件
    JS = "js"  # JavaScript文件
    UNKNOWN = "unknown"  # 未知文件类型


# 分析引擎类型
class AnalysisEngineType(Enum):
    """分析引擎类型枚举"""

    GHIDRA = "ghidra"  # Ghidra分析引擎
    RADARE2 = "radare2"  # Radare2分析引擎
    ANGR = "angr"  # Angr符号执行引擎
    AUTOGDB = "autogdb"  # AutoGDB分析引擎
    MOBSF = "mobsf"  # MobSF移动安全分析
    OBJDUMP = "objdump"  # objdump分析
    AI_ENGINE = "ai_engine"  # AI分析引擎
    FRIDA = "frida"  # Frida动态分析
    CUSTOM = "custom"  # 自定义引擎


# 分析优先级
class AnalysisPriority(Enum):
    """分析任务优先级枚举"""

    CRITICAL = 0  # 关键任务，最高优先级
    HIGH = 1  # 高优先级
    NORMAL = 2  # 普通优先级
    LOW = 3  # 低优先级
    BACKGROUND = 4  # 后台任务，最低优先级


@dataclass
class AnalysisOptions:
    """分析选项配置"""

    # 基本选项
    target_path: str  # 分析目标路径
    output_dir: Optional[str] = None  # 输出目录
    analysis_types: List[AnalysisType] = field(
        default_factory=lambda: [AnalysisType.STATIC]
    )  # 分析类型

    # 引擎选项
    engines: List[AnalysisEngineType] = field(
        default_factory=lambda: [AnalysisEngineType.RADARE2]
    )  # 分析引擎
    engine_options: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # 特定引擎的配置

    # 性能选项
    timeout: Optional[float] = 3600.0  # 超时时间(秒)
    max_memory: Optional[int] = None  # 最大内存使用量(MB)
    priority: AnalysisPriority = AnalysisPriority.NORMAL  # 分析优先级

    # 行为选项
    deep_analysis: bool = False  # 是否进行深度分析
    use_cache: bool = True  # 是否使用缓存
    force_reanalysis: bool = False  # 是否强制重新分析
    extract_strings: bool = True  # 是否提取字符串
    decompile: bool = False  # 是否进行反编译

    # 安全选项
    check_malware: bool = True  # 是否检查恶意代码
    sandbox_execution: bool = False  # 是否在沙箱中执行

    # 其他选项
    plugins: List[str] = field(default_factory=list)  # 要使用的插件
    custom_options: Dict[str, Any] = field(default_factory=dict)  # 自定义选项

    def get_engine_option(
        self, engine: AnalysisEngineType, option_name: str, default: Any = None
    ) -> Any:
        """获取特定引擎的配置选项"""
        engine_key = engine.value if isinstance(engine, AnalysisEngineType) else engine
        if engine_key in self.engine_options and option_name in self.engine_options[engine_key]:
            return self.engine_options[engine_key][option_name]
        return default

    def set_engine_option(self, engine: AnalysisEngineType, option_name: str, value: Any) -> None:
        """设置特定引擎的配置选项"""
        engine_key = engine.value if isinstance(engine, AnalysisEngineType) else engine
        if engine_key not in self.engine_options:
            self.engine_options[engine_key] = {}
        self.engine_options[engine_key][option_name] = value


@dataclass
class AnalysisResult:
    """分析结果数据类"""

    # 基本信息
    target_path: str  # 分析目标路径
    target_type: AnalysisTargetType  # 目标类型
    analysis_id: str  # 分析ID
    timestamp: float = field(default_factory=time.time)  # 分析时间戳

    # 状态信息
    status: str = "completed"  # 分析状态
    duration: float = 0.0  # 分析持续时间(秒)
    errors: List[Dict[str, Any]] = field(default_factory=list)  # 错误列表

    # 结果数据
    summary: Dict[str, Any] = field(default_factory=dict)  # 分析摘要
    details: Dict[str, Any] = field(default_factory=dict)  # 详细结果
    artifacts: Dict[str, str] = field(default_factory=dict)  # 生成的文件/路径

    # 引擎特定结果
    engine_results: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # 各引擎的原始结果

    # 元数据
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据


class AnalysisEngine:
    """分析引擎基类"""

    def __init__(
        self,
        name: str,
        engine_type: AnalysisEngineType,
        supported_types: List[AnalysisTargetType],
        supported_analysis: List[AnalysisType],
    ):
        """
        初始化分析引擎

        Args:
            name: 引擎名称
            engine_type: 引擎类型
            supported_types: 支持的目标类型
            supported_analysis: 支持的分析类型
        """
        self.name = name
        self.engine_type = engine_type
        self.supported_types = supported_types
        self.supported_analysis = supported_analysis
        self.initialized = False
        self.logger = logging.getLogger(f"{__name__}.{self.name}")

    async def initialize(self) -> bool:
        """
        初始化引擎

        Returns:
            是否成功初始化
        """
        self.initialized = True
        return True

    async def analyze(self, target_path: str, options: AnalysisOptions) -> Dict[str, Any]:
        """
        执行分析

        Args:
            target_path: 目标文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        raise NotImplementedError("子类必须实现analyze方法")

    async def cleanup(self) -> None:
        """清理资源"""
        pass

    def can_analyze(self, target_type: AnalysisTargetType, analysis_type: AnalysisType) -> bool:
        """
        检查是否支持对指定目标类型进行指定类型的分析

        Args:
            target_type: 目标类型
            analysis_type: 分析类型

        Returns:
            是否支持
        """
        return target_type in self.supported_types and analysis_type in self.supported_analysis

    def __del__(self) -> None:
        """析构函数，清理资源"""
        try:
            import asyncio as _asyncio

            loop = _asyncio.get_running_loop()
            loop.create_task(self.cleanup())
        except (RuntimeError, AttributeError, TypeError, ImportError):
            pass


class EnhancedUnifiedAnalyzer:
    """
    增强统一分析引擎

    集成多种分析引擎，提供统一的分析接口和结果格式。
    """

    def __init__(
        self,
        base_output_dir: Optional[str] = None,
        max_concurrent_analysis: int = 5,
        use_process_manager: bool = True,
        use_task_manager: bool = True,
    ):
        """
        初始化增强统一分析引擎

        Args:
            base_output_dir: 基础输出目录
            max_concurrent_analysis: 最大并发分析数
            use_process_manager: 是否使用进程管理器
            use_task_manager: 是否使用任务管理器
        """
        # 设置基础输出目录
        if base_output_dir:
            self.base_output_dir = Path(base_output_dir)
            os.makedirs(self.base_output_dir, exist_ok=True)
        else:
            self.base_output_dir = Path(tempfile.gettempdir()) / "rever_analysis"
            os.makedirs(self.base_output_dir, exist_ok=True)

        # 设置日志
        self.logger = logging.getLogger(__name__)

        # 注册引擎
        self.engines: Dict[str, AnalysisEngine] = {}
        self.engine_modules: Dict[str, Any] = {}

        # 并发控制
        self.max_concurrent_analysis = max_concurrent_analysis
        self.semaphore = asyncio.Semaphore(max_concurrent_analysis)
        self.executor = ThreadPoolExecutor(max_workers=max_concurrent_analysis)

        # 引擎映射
        self.engine_type_mapping: Dict[AnalysisEngineType, List[str]] = {
            engine_type: [] for engine_type in AnalysisEngineType
        }

        # 进程和任务管理
        self.use_process_manager = use_process_manager
        if use_process_manager and ProcessManager is not None:
            self.process_manager = ProcessManager()
        else:
            self.process_manager = None

        self.use_task_manager = use_task_manager
        if use_task_manager and TaskManager is not None:
            task_dir = self.base_output_dir / "tasks"
            os.makedirs(task_dir, exist_ok=True)
            self.task_manager = TaskManager(task_dir=str(task_dir))
        else:
            self.task_manager = None

        # 状态追踪
        self.analysis_in_progress: Dict[str, asyncio.Task] = {}
        self.completed_analysis: Set[str] = set()

        self.logger.debug(f"增强统一分析引擎已初始化，基础输出目录: {self.base_output_dir}")

    async def register_engine(
        self,
        engine_cls: Type[AnalysisEngine],
        engine_name: Optional[str] = None,
        initialize: bool = True,
        **kwargs: Any,
    ) -> str:
        """
        注册分析引擎

        Args:
            engine_cls: 引擎类
            engine_name: 引擎名称，默认为类名
            initialize: 是否初始化引擎
            **kwargs: 传递给引擎构造函数的额外参数

        Returns:
            引擎ID
        """
        # 创建引擎实例
        try:
            engine = engine_cls(**kwargs)
            engine_id = engine_name or f"{engine.name}_{id(engine)}"

            # 检查重复
            if engine_id in self.engines:
                self.logger.warning(f"引擎ID '{engine_id}' 已存在，将替换现有引擎")
                # 确保清理旧引擎
                await self.engines[engine_id].cleanup()

            # 初始化引擎
            if initialize:
                init_result = await engine.initialize()
                if not init_result:
                    self.logger.error(f"无法初始化引擎 {engine_id}")
                    await engine.cleanup()
                    return None

            # 注册引擎
            self.engines[engine_id] = engine

            # 更新引擎类型映射
            if engine.engine_type in self.engine_type_mapping:
                self.engine_type_mapping[engine.engine_type].append(engine_id)

            self.logger.info(f"已注册引擎 {engine_id} (类型: {engine.engine_type.value})")
            return engine_id

        except Exception as e:
            self.logger.error(f"注册引擎时出错: {e}")
            return None

    async def register_engine_from_module(
        self,
        module_path: str,
        engine_class_name: str,
        engine_name: Optional[str] = None,
        initialize: bool = True,
        **kwargs: Any,
    ) -> str:
        """
        从模块动态加载并注册引擎

        Args:
            module_path: 模块路径
            engine_class_name: 引擎类名
            engine_name: 引擎名称，默认为类名
            initialize: 是否初始化引擎
            **kwargs: 传递给引擎构造函数的额外参数

        Returns:
            引擎ID
        """
        try:
            # 动态导入模块
            module = importlib.import_module(module_path)
            self.engine_modules[module_path] = module

            # 获取引擎类
            if not hasattr(module, engine_class_name):
                self.logger.error(f"模块 {module_path} 中找不到类 {engine_class_name}")
                return None

            engine_cls = getattr(module, engine_class_name)
            if not issubclass(engine_cls, AnalysisEngine):
                self.logger.error(f"类 {engine_class_name} 不是 AnalysisEngine 的子类")
                return None

            # 注册引擎
            return await self.register_engine(
                engine_cls=engine_cls, engine_name=engine_name, initialize=initialize, **kwargs
            )

        except ImportError as e:
            self.logger.error(f"导入模块 {module_path} 时出错: {e}")
            return None
        except Exception as e:
            self.logger.error(f"从模块注册引擎时出错: {e}")
            return None

    async def unregister_engine(self, engine_id: str) -> bool:
        """
        取消注册引擎

        Args:
            engine_id: 引擎ID

        Returns:
            是否成功取消注册
        """
        if engine_id not in self.engines:
            self.logger.warning(f"引擎 {engine_id} 不存在")
            return False

        try:
            # 清理引擎资源
            engine = self.engines[engine_id]
            await engine.cleanup()

            # 从映射中移除
            if engine.engine_type in self.engine_type_mapping:
                if engine_id in self.engine_type_mapping[engine.engine_type]:
                    self.engine_type_mapping[engine.engine_type].remove(engine_id)

            # 从注册表中移除
            del self.engines[engine_id]

            self.logger.info(f"已取消注册引擎 {engine_id}")
            return True

        except Exception as e:
            self.logger.error(f"取消注册引擎 {engine_id} 时出错: {e}")
            return False

    def get_engines_by_type(self, engine_type: AnalysisEngineType) -> List[str]:
        """
        获取指定类型的所有引擎ID

        Args:
            engine_type: 引擎类型

        Returns:
            引擎ID列表
        """
        if engine_type in self.engine_type_mapping:
            return self.engine_type_mapping[engine_type]
        return []

    def get_engines_for_analysis(
        self, target_type: AnalysisTargetType, analysis_type: AnalysisType
    ) -> List[str]:
        """
        获取支持指定目标类型和分析类型的所有引擎ID

        Args:
            target_type: 目标类型
            analysis_type: 分析类型

        Returns:
            引擎ID列表
        """
        suitable_engines = []
        for engine_id, engine in self.engines.items():
            if engine.can_analyze(target_type, analysis_type):
                suitable_engines.append(engine_id)
        return suitable_engines

    async def detect_target_type(self, target_path: str) -> AnalysisTargetType:
        """
        检测目标文件类型

        Args:
            target_path: 目标文件路径

        Returns:
            目标类型
        """
        if not os.path.exists(target_path):
            self.logger.error(f"目标文件不存在: {target_path}")
            return AnalysisTargetType.UNKNOWN

        # 基于文件扩展名的初步检测
        ext = os.path.splitext(target_path)[1].lower()
        if ext == ".apk":
            return AnalysisTargetType.APK
        if ext == ".ipa":
            return AnalysisTargetType.IPA
        if ext == ".jar":
            return AnalysisTargetType.JAR
        if ext == ".dex":
            return AnalysisTargetType.DEX
        if ext == ".so":
            return AnalysisTargetType.SO
        if ext == ".wasm":
            return AnalysisTargetType.WASM
        if ext == ".js":
            return AnalysisTargetType.JS

        # 更深入的检测基于文件头
        try:
            with open(target_path, "rb") as f:
                header = f.read(16)

                # ELF文件格式
                if header.startswith(b"\x7fELF"):
                    return AnalysisTargetType.ELF

                # PE文件格式
                if header.startswith(b"MZ"):
                    return AnalysisTargetType.PE

                # Mach-O文件格式
                if (
                    header.startswith(b"\xfe\xed\xfa\xce")  # 32-bit
                    or header.startswith(b"\xfe\xed\xfa\xcf")  # 64-bit
                    or header.startswith(b"\xca\xfe\xba\xbe")
                ):  # Fat binary
                    return AnalysisTargetType.MACHO
        except Exception as e:
            self.logger.warning(f"检测文件类型时出错: {e}")

        # 进一步的检测可能需要特定的分析引擎

        return AnalysisTargetType.UNKNOWN

    async def analyze(self, target_path: str, options: Optional[AnalysisOptions] = None) -> str:
        """
        分析目标文件

        Args:
            target_path: 目标文件路径
            options: 分析选项

        Returns:
            分析ID
        """
        if not os.path.exists(target_path):
            self.logger.error(f"目标文件不存在: {target_path}")
            return None

        # 创建默认选项
        if options is None:
            options = AnalysisOptions(target_path=target_path)

        # 创建输出目录
        analysis_id = f"analysis_{int(time.time())}_{os.path.basename(target_path)}"
        if options.output_dir:
            output_dir = Path(options.output_dir)
        else:
            output_dir = self.base_output_dir
        os.makedirs(output_dir, exist_ok=True)
        options.output_dir = str(output_dir)

        # 检测目标类型
        target_type = await self.detect_target_type(target_path)

        # 创建分析任务
        if self.task_manager:
            task = self.task_manager.create_task(
                name=f"analyze_{os.path.basename(target_path)}",
                task_type=TaskType.STATIC,
                target_path=target_path,
                target_type=target_type.value,
                priority=TaskPriority.NORMAL,
                options=options.__dict__,
            )
            task_id = task.id
            self.task_manager.update_task_status(task_id, TaskStatus.RUNNING)
            self.task_manager.update_task_progress(task_id, 0.0, "分析开始")
            self.logger.info(f"已创建分析任务 {task_id} 用于 {target_path}")
        else:
            task_id = None

        # 启动分析
        self.analysis_in_progress[analysis_id] = {
            "target_path": target_path,
            "options": options,
            "task_id": task_id,
            "start_time": time.time(),
        }

        # 创建分析协程
        asyncio.create_task(
            self._execute_analysis(
                target_path=target_path, options=options, analysis_id=analysis_id, task_id=task_id
            )
        )

        self.logger.info(f"已启动分析 {analysis_id} 用于 {target_path}")
        return analysis_id

    async def _execute_analysis(
        self,
        target_path: str,
        options: AnalysisOptions,
        analysis_id: str,
        task_id: Optional[str] = None,
    ) -> None:
        """
        执行分析的内部方法

        Args:
            target_path: 目标文件路径
            options: 分析选项
            analysis_id: 分析ID
            task_id: 任务ID(如果使用任务管理器)
        """
        output_dir = Path(options.output_dir)
        result_file = output_dir / f"{analysis_id}_result.json"
        error_file = output_dir / f"{analysis_id}_error.json"

        try:
            # 创建分析结果对象
            result = AnalysisResult(
                target_path=target_path,
                target_type=await self.detect_target_type(target_path),
                analysis_id=analysis_id,
            )

            # 更新任务状态
            if task_id and self.task_manager:
                self.task_manager.update_task_progress(task_id, 0.0, "分析开始")

            # 检测目标类型
            target_type = await self.detect_target_type(target_path)

            # 计算每个分析类型的进度步长
            total_types = len(options.analysis_types)
            progress_step = 100.0 / total_types
            progress = 0.0

            # 执行每种类型的分析
            for analysis_type in options.analysis_types:
                # 查找合适的引擎
                suitable_engines = []

                # 首先检查指定的引擎
                if options.engines:
                    engine_ids = []
                    for engine_type in options.engines:
                        engine_ids.extend(self.get_engines_by_type(engine_type))

                    for engine_id in engine_ids:
                        engine = self.engines.get(engine_id)
                        if engine and engine.can_analyze(target_type, analysis_type):
                            suitable_engines.append(engine_id)

                # 如果没有找到合适的引擎，查找所有支持的引擎
                if not suitable_engines:
                    suitable_engines = self.get_engines_for_analysis(target_type, analysis_type)

                if not suitable_engines:
                    self.logger.warning(
                        f"没有找到支持{target_type.value}目标的{analysis_type.value}分析的引擎"
                    )
                    error_info = {
                        "type": "engine_not_found",
                        "message": f"没有找到支持{target_type.value}目标的{analysis_type.value}分析的引擎",
                        "timestamp": time.time(),
                    }
                    result.errors.append(error_info)
                    continue

                # 更新任务状态
                if task_id and self.task_manager:
                    progress += progress_step * 0.1
                    self.task_manager.update_task_progress(
                        task_id, progress, f"准备{analysis_type.value}分析"
                    )

                # 执行分析
                engine_results = {}
                engine_progress_step = progress_step * 0.9 / len(suitable_engines)

                for engine_id in suitable_engines:
                    engine = self.engines.get(engine_id)
                    if not engine:
                        continue

                    try:
                        # 执行分析
                        engine_result = await engine.analyze(target_path, options)

                        # 存储结果
                        engine_results[engine_id] = engine_result

                    except Exception as e:
                        self.logger.error(
                            f"引擎{engine_id}执行{analysis_type.value}分析时出错: {e}"
                        )
                        error_info = {
                            "type": "engine_error",
                            "engine": engine_id,
                            "message": str(e),
                            "timestamp": time.time(),
                        }
                        result.errors.append(error_info)

                # 合并分析结果
                analysis_summary = {}

                for engine_id, engine_result in engine_results.items():
                    # 合并摘要
                    if "summary" in engine_result:
                        for key, value in engine_result["summary"].items():
                            if key not in analysis_summary:
                                analysis_summary[key] = value
                            elif isinstance(value, (int, float)):
                                analysis_summary[key] = analysis_summary.get(key, 0) + value
                            elif isinstance(value, list):
                                analysis_summary[key] = list(
                                    set(analysis_summary.get(key, []) + value)
                                )
                            elif isinstance(value, dict):
                                analysis_summary[key] = {**analysis_summary.get(key, {}), **value}

                    # 合并详细结果
                    if "details" in engine_result:
                        result.details[f"{analysis_type.value}_{engine_id}"] = engine_result[
                            "details"
                        ]

                    # 合并文件
                    if "artifacts" in engine_result:
                        for artifact_name, artifact_path in engine_result["artifacts"].items():
                            result.artifacts[f"{artifact_name}_{engine_id}"] = artifact_path

                # 保存分析类型的结果
                result.summary[analysis_type.value] = analysis_summary
                result.engine_results[analysis_type.value] = engine_results

            # 保存最终结果
            result.status = "completed"
            result.duration = time.time() - result.timestamp

            # 序列化结果
            result_dict = self._serialize_result(result)

            # 保存结果文件
            with open(result_file, "w", encoding="utf-8") as f:
                json.dump(result_dict, f, indent=2, ensure_ascii=False)

            # 更新任务状态
            if task_id and self.task_manager:
                task = self.task_manager.get_task(task_id)
                if task:
                    self.task_manager.add_task_result(task_id, "analysis_id", analysis_id)
                    self.task_manager.add_task_artifact(task_id, "result_file", str(result_file))
                    self.task_manager.update_task_status(task_id, TaskStatus.COMPLETED)
                    self.task_manager.update_task_progress(task_id, 100.0, "分析完成")

        except Exception as e:
            self.logger.error(f"执行分析 {analysis_id} 时出错: {e}")

            # 保存错误信息
            error_info = {
                "analysis_id": analysis_id,
                "error": str(e),
                "traceback": traceback.format_exc(),
                "timestamp": time.time(),
            }

            with open(error_file, "w", encoding="utf-8") as f:
                json.dump(error_info, f, indent=2, ensure_ascii=False)

            # 更新任务状态
            if task_id and self.task_manager:
                self.task_manager.set_task_error(task_id, str(e), error_info)

    def _serialize_result(self, result: AnalysisResult) -> Dict[str, Any]:
        """将分析结果转换为JSON可序列化的字典"""
        # 创建基本字典
        result_dict = {
            "target_path": result.target_path,
            "target_type": result.target_type.value,
            "analysis_id": result.analysis_id,
            "timestamp": result.timestamp,
            "status": result.status,
            "duration": result.duration,
            "errors": result.errors,
            "summary": result.summary,
            "details": result.details,
            "artifacts": result.artifacts,
            "engine_results": {},
            "metadata": result.metadata,
        }

        # 处理引擎结果，确保可序列化
        for analysis_type, engine_results in result.engine_results.items():
            result_dict["engine_results"][analysis_type] = {}
            for engine_id, engine_result in engine_results.items():
                result_dict["engine_results"][analysis_type][engine_id] = engine_result

        return result_dict

    async def get_analysis_result(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """
        获取分析结果

        Args:
            analysis_id: 分析ID

        Returns:
            分析结果字典，如果分析不存在则返回None
        """
        # 检查分析是否在进行中
        if analysis_id in self.analysis_in_progress:
            # 分析仍在进行中
            return {
                "status": "in_progress",
                "analysis_id": analysis_id,
                "message": "分析正在进行中",
            }

        # 检查分析是否已完成
        if analysis_id in self.completed_analysis:
            # 尝试读取结果文件
            result_file = None
            for root, _, files in os.walk(self.base_output_dir):
                for file in files:
                    if file == f"{analysis_id}_result.json":
                        result_file = os.path.join(root, file)
                        break
                if result_file:
                    break

            if result_file and os.path.exists(result_file):
                try:
                    with open(result_file, encoding="utf-8") as f:
                        return json.load(f)
                except Exception as e:
                    self.logger.error(f"读取结果文件 {result_file} 时出错: {e}")
                    return {
                        "status": "error",
                        "analysis_id": analysis_id,
                        "message": f"读取结果文件时出错: {e}",
                    }

            # 找不到结果文件
            return {
                "status": "missing",
                "analysis_id": analysis_id,
                "message": "找不到分析结果文件",
            }

        # 分析不存在
        return None

    async def cancel_analysis(self, analysis_id: str) -> bool:
        """
        取消正在进行的分析

        Args:
            analysis_id: 分析ID

        Returns:
            是否成功取消
        """
        if analysis_id not in self.analysis_in_progress:
            self.logger.warning(f"找不到分析 {analysis_id} 或已完成")
            return False

        try:
            # 获取分析任务
            task = self.analysis_in_progress[analysis_id]

            # 取消任务
            task.cancel()

            # 等待任务处理取消
            try:
                await asyncio.wait_for(task, timeout=5.0)
            except TimeoutError:
                self.logger.warning(f"等待分析 {analysis_id} 取消超时")
            except asyncio.CancelledError:
                self.logger.info(f"分析 {analysis_id} 已取消")

            # 清理进行中的分析记录
            if analysis_id in self.analysis_in_progress:
                del self.analysis_in_progress[analysis_id]

            self.logger.info(f"分析 {analysis_id} 已成功取消")
            return True

        except Exception as e:
            self.logger.error(f"取消分析 {analysis_id} 时出错: {e}")
            return False

    async def cleanup(self) -> None:
        """清理所有资源"""
        self.logger.info("开始清理分析引擎资源...")

        # 取消所有进行中的分析
        for analysis_id, task in list(self.analysis_in_progress.items()):
            try:
                self.logger.info(f"取消分析 {analysis_id}")
                task.cancel()
            except Exception as e:
                self.logger.warning(f"取消分析 {analysis_id} 时出错: {e}")

        # 清理所有引擎
        for engine_id, engine in list(self.engines.items()):
            try:
                self.logger.info(f"清理引擎 {engine_id}")
                await engine.cleanup()
            except Exception as e:
                self.logger.warning(f"清理引擎 {engine_id} 时出错: {e}")

        # 关闭线程池
        self.executor.shutdown(wait=False)

        # 清理进程管理器
        if self.process_manager:
            self.process_manager.cleanup_all()

        self.logger.info("分析引擎资源清理完成")

    def __del__(self) -> None:
        """析构函数，清理资源"""
        try:
            import asyncio as _asyncio

            loop = _asyncio.get_running_loop()
            loop.create_task(self.cleanup())
        except (RuntimeError, AttributeError, TypeError, ImportError):
            # Python退出时asyncio模块可能已被GC，安全跳过
            pass


# 创建全局实例
enhanced_unified_analyzer = EnhancedUnifiedAnalyzer()


# 创建一个简单的 APK 安全分析引擎类
class APKSecurityAnalysisEngine(AnalysisEngine):
    """APK 安全分析引擎"""

    def __init__(self) -> None:
        """初始化 APK 安全分析引擎"""
        super().__init__(
            name="APK Security Analyzer",
            engine_type=AnalysisEngineType.CUSTOM,
            supported_types=[AnalysisTargetType.APK],
            supported_analysis=[AnalysisType.SECURITY, AnalysisType.STATIC],
        )
        self.logger = logging.getLogger(__name__)

    async def initialize(self) -> bool:
        """初始化引擎"""
        self.logger.info("初始化 APK 安全分析引擎")
        return True

    async def analyze(self, target_path: str, options: AnalysisOptions) -> Dict[str, Any]:
        """执行分析"""
        self.logger.info(f"开始对 {target_path} 进行 APK 安全分析")

        # 创建结果结构
        result = {
            "summary": {
                "analyzed_file": os.path.basename(target_path),
                "file_size": os.path.getsize(target_path),
                "analysis_time": time.time(),
                "vulnerabilities_found": 0,
                "risk_level": "low",
            },
            "details": {
                "permissions": [],
                "vulnerabilities": [],
                "components": {"activities": [], "services": [], "receivers": [], "providers": []},
            },
            "artifacts": {},
        }

        # 简单分析：检查文件是否为 APK 格式
        if not target_path.lower().endswith(".apk"):
            self.logger.warning(f"目标文件不是 APK 格式: {target_path}")
            result["summary"]["risk_level"] = "unknown"
            result["details"]["error"] = "文件格式不是 APK"
            return result

        try:
            # 这里应该有更详细的 APK 分析代码
            # 例如使用 androguard 或其他工具来分析 APK 文件
            # 目前只是提供一个简单的占位实现

            # 模拟分析结果
            self.logger.info(f"模拟对 {target_path} 的安全分析")

            # 添加示例数据
            result["summary"]["vulnerabilities_found"] = 2
            result["summary"]["risk_level"] = "medium"

            result["details"]["permissions"] = [
                "android.permission.INTERNET",
                "android.permission.READ_EXTERNAL_STORAGE",
            ]

            result["details"]["vulnerabilities"] = [
                {
                    "name": "不安全的网络通信",
                    "severity": "medium",
                    "description": "应用使用 HTTP 而非 HTTPS",
                    "location": "com.example.MainActivity",
                },
                {
                    "name": "硬编码密钥",
                    "severity": "high",
                    "description": "在代码中发现硬编码的 API 密钥",
                    "location": "com.example.ApiClient",
                },
            ]

            result["details"]["components"]["activities"] = [
                "com.example.MainActivity",
                "com.example.LoginActivity",
            ]

            # 创建一个简单的报告文件
            output_dir = (
                Path(options.output_dir) if options.output_dir else Path(tempfile.gettempdir())
            )
            report_file = output_dir / f"security_report_{int(time.time())}.txt"

            with open(report_file, "w", encoding="utf-8") as f:
                f.write(f"APK 安全分析报告 - {os.path.basename(target_path)}\n")
                f.write("=" * 50 + "\n\n")
                f.write(f"风险等级: {result['summary']['risk_level']}\n")
                f.write(f"漏洞数量: {result['summary']['vulnerabilities_found']}\n\n")

                f.write("权限列表:\n")
                for perm in result["details"]["permissions"]:
                    f.write(f"- {perm}\n")

                f.write("\n漏洞列表:\n")
                for vuln in result["details"]["vulnerabilities"]:
                    f.write(f"- {vuln['name']} ({vuln['severity']}): {vuln['description']}\n")

            # 添加报告到结果中
            result["artifacts"]["security_report"] = str(report_file)

            self.logger.info(f"APK 安全分析完成，生成报告: {report_file}")

        except Exception as e:
            self.logger.error(f"分析过程中出错: {e}")
            result["summary"]["risk_level"] = "unknown"
            result["details"]["error"] = f"分析出错: {e!s}"

        return result


# 辅助函数，用于注册内置引擎
async def register_built_in_engines() -> None:
    """注册内置引擎"""
    logger.info("注册内置分析引擎...")

    # 注册 APK 安全分析引擎
    await enhanced_unified_analyzer.register_engine(
        engine_cls=APKSecurityAnalysisEngine, engine_name="apk_security_analyzer"
    )

    # 其他引擎注册示例
    # await enhanced_unified_analyzer.register_engine_from_module(
    #     "src.analyzers.radare2_analyzer",
    #     "Radare2Analyzer"
    # )

    # await enhanced_unified_analyzer.register_engine_from_module(
    #     "src.analyzers.ghidra_analyzer",
    #     "GhidraAnalyzer"
    # )

    logger.info("内置分析引擎注册完成")


# 模块初始化
async def initialize() -> None:
    """初始化模块"""
    logger.info("初始化增强统一分析引擎模块...")
    await register_built_in_engines()
    logger.info("增强统一分析引擎模块初始化完成")


# 便捷函数，用于分析文件
async def analyze_file(target_path: str, **options: Any) -> str:
    """
    便捷函数，用于分析文件

    Args:
        target_path: 目标文件路径
        **options: 分析选项

    Returns:
        分析ID
    """
    # 创建选项对象
    analysis_options = AnalysisOptions(target_path=target_path)

    # 应用用户提供的选项
    for key, value in options.items():
        if hasattr(analysis_options, key):
            # 特殊处理枚举类型列表
            if key == "analysis_types" and isinstance(value, list):
                # 确保所有元素都是 AnalysisType 枚举
                value = [item if isinstance(item, AnalysisType) else item for item in value]
            elif key == "engines" and isinstance(value, list):
                # 确保所有元素都是 AnalysisEngineType 枚举
                value = [item if isinstance(item, AnalysisEngineType) else item for item in value]
            elif key == "priority" and not isinstance(value, AnalysisPriority):
                # 确保优先级是 AnalysisPriority 枚举
                if isinstance(value, int) and 0 <= value <= 4:
                    value = list(AnalysisPriority)[value]

            # 设置属性
            setattr(analysis_options, key, value)

    # 执行分析
    return await enhanced_unified_analyzer.analyze(target_path, analysis_options)


# 便捷函数，用于获取分析结果
async def get_analysis_result(analysis_id: str) -> Optional[Dict[str, Any]]:
    """
    便捷函数，用于获取分析结果

    Args:
        analysis_id: 分析ID

    Returns:
        分析结果字典，如果分析不存在则返回None
    """
    return await enhanced_unified_analyzer.get_analysis_result(analysis_id)


if __name__ == "__main__":
    import traceback

    # 设置日志
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    # 示例用法
    async def example() -> None:
        # 初始化
        await initialize()

        # 分析文件
        target_path = "/path/to/your/file"
        if os.path.exists(target_path):
            analysis_id = await analyze_file(
                target_path, analysis_types=[AnalysisType.STATIC], deep_analysis=True
            )

            if analysis_id:
                # 等待分析完成
                print(f"分析已启动，ID: {analysis_id}")

                # 获取结果
                await asyncio.sleep(5)  # 等待一些时间让分析启动
                while True:
                    result = await get_analysis_result(analysis_id)
                    if result and result.get("status") != "in_progress":
                        print(f"分析完成: {result.get('status')}")
                        break
                    print("分析仍在进行中...")
                    await asyncio.sleep(2)

                # 清理
                await enhanced_unified_analyzer.cleanup()
            else:
                print("启动分析失败")
        else:
            print(f"文件不存在: {target_path}")

    try:
        asyncio.run(example())
    except Exception as e:
        print(f"示例执行出错: {e}")
        traceback.print_exc()
