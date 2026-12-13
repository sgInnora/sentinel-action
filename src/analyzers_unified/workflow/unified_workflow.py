#!/usr/bin/env python3

"""
统一分析工作流引擎
==================

协调Innora_Revealer适配器和Innora-Sentinel AI系统，提供完整的自动化分析流程。
支持多阶段分析、并行执行、错误恢复和进度跟踪。
"""

import asyncio
import hashlib
import json
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from ..adapters.registry import AdapterCapability, AdapterRegistry, get_registry
from ..ai.revealer_ai_integration import AnalysisMode, AnalysisRequest, RevealerAIIntegration
from ..core.revealer_models import (
    EnhancedAddress,
    EnhancedBinary,
    EnhancedFunction,
    RevealerBinaryType,
    create_enhanced_binary_from_path,
)


logger = logging.getLogger(__name__)


class WorkflowStage(Enum):
    """工作流阶段枚举"""

    INITIALIZATION = "initialization"
    TOOL_SELECTION = "tool_selection"
    BINARY_LOADING = "binary_loading"
    STATIC_ANALYSIS = "static_analysis"
    DYNAMIC_ANALYSIS = "dynamic_analysis"
    AI_ENHANCEMENT = "ai_enhancement"
    KNOWLEDGE_INTEGRATION = "knowledge_integration"
    CROSS_REFERENCE = "cross_reference"
    REPORT_GENERATION = "report_generation"
    VALIDATION = "validation"
    CLEANUP = "cleanup"


class ExecutionMode(Enum):
    """执行模式枚举"""

    SEQUENTIAL = "sequential"
    PARALLEL = "parallel"
    HYBRID = "hybrid"


class WorkflowStatus(Enum):
    """工作流状态枚举"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    PAUSED = "paused"


@dataclass
class StageResult:
    """阶段执行结果"""

    stage: WorkflowStage
    status: WorkflowStatus
    start_time: datetime
    end_time: Optional[datetime] = None
    duration_seconds: float = 0.0
    result_data: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    tools_used: List[str] = field(default_factory=list)
    ai_calls_made: int = 0

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.end_time and self.start_time:
            self.duration_seconds = (self.end_time - self.start_time).total_seconds()


@dataclass
class WorkflowConfig:
    """工作流配置"""

    target_file: str
    analysis_depth: str = "standard"  # basic, standard, deep, comprehensive
    execution_mode: ExecutionMode = ExecutionMode.HYBRID

    # 工具配置
    preferred_tools: List[str] = field(default_factory=list)
    excluded_tools: List[str] = field(default_factory=list)
    tool_timeout_seconds: int = 300

    # AI配置
    ai_analysis_enabled: bool = True
    ai_mode: AnalysisMode = AnalysisMode.STANDARD
    max_ai_calls: int = 20
    ai_timeout_seconds: int = 600

    # 输出配置
    output_format: str = "json"
    output_directory: Optional[str] = None
    generate_html_report: bool = True
    generate_pdf_report: bool = False

    # 性能配置
    max_parallel_tasks: int = 3
    total_timeout_minutes: int = 30
    enable_caching: bool = True
    cache_directory: Optional[str] = None

    # 高级配置
    enable_cross_validation: bool = True
    enable_vulnerability_scanning: bool = True
    enable_crypto_analysis: bool = False
    custom_rules: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.output_directory is None:
            self.output_directory = "./workflow_results"
        if self.cache_directory is None:
            self.cache_directory = "./workflow_cache"


@dataclass
class WorkflowResult:
    """工作流执行结果"""

    workflow_id: str
    config: WorkflowConfig
    status: WorkflowStatus

    # 执行时间信息
    start_time: datetime
    end_time: Optional[datetime] = None
    total_duration_seconds: float = 0.0

    # 阶段结果
    stage_results: Dict[WorkflowStage, StageResult] = field(default_factory=dict)

    # 分析结果
    binary_info: Optional[Dict[str, Any]] = None
    static_analysis_results: Optional[Dict[str, Any]] = None
    dynamic_analysis_results: Optional[Dict[str, Any]] = None
    ai_analysis_results: Optional[Dict[str, Any]] = None

    # 综合结果
    consolidated_findings: List[Dict[str, Any]] = field(default_factory=list)
    security_assessment: Optional[Dict[str, Any]] = None
    vulnerability_report: Optional[Dict[str, Any]] = None
    recommendations: List[str] = field(default_factory=list)

    # 统计信息
    total_ai_calls: int = 0
    total_tools_used: int = 0
    tools_summary: Dict[str, Any] = field(default_factory=dict)
    error_messages: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.end_time and self.start_time:
            self.total_duration_seconds = (self.end_time - self.start_time).total_seconds()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "workflow_id": self.workflow_id,
            "config": self.config.__dict__,
            "status": self.status.value,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "total_duration_seconds": self.total_duration_seconds,
            "stage_results": {
                stage.value: {
                    "status": result.status.value,
                    "start_time": result.start_time.isoformat(),
                    "end_time": result.end_time.isoformat() if result.end_time else None,
                    "duration_seconds": result.duration_seconds,
                    "tools_used": result.tools_used,
                    "ai_calls_made": result.ai_calls_made,
                    "error_message": result.error_message,
                }
                for stage, result in self.stage_results.items()
            },
            "binary_info": self.binary_info,
            "consolidated_findings": self.consolidated_findings,
            "security_assessment": self.security_assessment,
            "vulnerability_report": self.vulnerability_report,
            "recommendations": self.recommendations,
            "statistics": {
                "total_ai_calls": self.total_ai_calls,
                "total_tools_used": self.total_tools_used,
                "tools_summary": self.tools_summary,
                "error_count": len(self.error_messages),
            },
        }


class UnifiedAnalysisWorkflow:
    """统一分析工作流引擎"""

    def __init__(self, config: WorkflowConfig) -> None:
        """初始化工作流引擎

        Args:
            config: 工作流配置
        """
        self.config = config
        self.workflow_id = self._generate_workflow_id()

        # 核心组件
        self.adapter_registry = get_registry()
        self.ai_integration: Optional[RevealerAIIntegration] = None

        # 工作流状态
        self.current_stage: Optional[WorkflowStage] = None
        self.binary: Optional[EnhancedBinary] = None
        self.selected_adapters: Dict[str, Any] = {}

        # 结果存储
        self.result = WorkflowResult(
            workflow_id=self.workflow_id,
            config=config,
            status=WorkflowStatus.PENDING,
            start_time=datetime.now(),
        )

        # 并发控制
        self.semaphore = asyncio.Semaphore(config.max_parallel_tasks)
        self.background_tasks: List[asyncio.Task] = []

        # 初始化组件
        self._initialize_components()

        logger.info(f"统一工作流引擎初始化完成: {self.workflow_id}")

    def _generate_workflow_id(self) -> str:
        """生成工作流ID"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        file_hash = hashlib.md5(self.config.target_file.encode()).hexdigest()[:8]  # nosec B324
        return f"workflow_{timestamp}_{file_hash}"

    def _initialize_components(self) -> None:
        """初始化组件"""
        try:
            # 初始化AI集成器
            if self.config.ai_analysis_enabled:
                ai_config = {
                    "enable_multi_model": True,
                    "enable_rag": True,
                    "enable_ai_enhancer": True,
                    "enable_innora_native": True,
                    "default_timeout": self.config.ai_timeout_seconds,
                    "max_concurrent_analyses": self.config.max_parallel_tasks,
                    "enable_caching": self.config.enable_caching,
                }
                self.ai_integration = RevealerAIIntegration(ai_config)
                logger.info("AI集成器初始化成功")

            # 创建输出目录
            os.makedirs(self.config.output_directory, exist_ok=True)
            if self.config.enable_caching:
                os.makedirs(self.config.cache_directory, exist_ok=True)

        except Exception as e:
            logger.error(f"初始化组件失败: {e}")
            raise

    async def execute(self) -> WorkflowResult:
        """执行完整工作流

        Returns:
            工作流执行结果
        """
        try:
            logger.info(f"开始执行工作流: {self.workflow_id}")
            self.result.status = WorkflowStatus.RUNNING

            # 定义工作流阶段
            stages = [
                WorkflowStage.INITIALIZATION,
                WorkflowStage.TOOL_SELECTION,
                WorkflowStage.BINARY_LOADING,
                WorkflowStage.STATIC_ANALYSIS,
            ]

            # 根据配置添加可选阶段
            if self._should_run_dynamic_analysis():
                stages.append(WorkflowStage.DYNAMIC_ANALYSIS)

            if self.config.ai_analysis_enabled:
                stages.append(WorkflowStage.AI_ENHANCEMENT)

            stages.extend(
                [
                    WorkflowStage.KNOWLEDGE_INTEGRATION,
                    WorkflowStage.CROSS_REFERENCE,
                    WorkflowStage.REPORT_GENERATION,
                    WorkflowStage.VALIDATION,
                    WorkflowStage.CLEANUP,
                ]
            )

            # 执行各阶段
            for stage in stages:
                try:
                    await self._execute_stage(stage)

                    # 检查是否超时
                    elapsed = (datetime.now() - self.result.start_time).total_seconds()
                    if elapsed > self.config.total_timeout_minutes * 60:
                        raise TimeoutError(f"工作流执行超时: {elapsed}秒")

                except Exception as e:
                    logger.error(f"阶段 {stage.value} 执行失败: {e}")
                    self._record_stage_error(stage, str(e))

                    # 决定是否继续
                    if stage in [WorkflowStage.INITIALIZATION, WorkflowStage.BINARY_LOADING]:
                        raise  # 关键阶段失败则停止

            # 生成最终结果
            self._finalize_results()

            self.result.status = WorkflowStatus.COMPLETED
            self.result.end_time = datetime.now()

            logger.info(
                f"工作流执行完成: {self.workflow_id}, 耗时: {self.result.total_duration_seconds:.2f}秒"
            )
            return self.result

        except Exception as e:
            logger.error(f"工作流执行失败: {e}")
            self.result.status = WorkflowStatus.FAILED
            self.result.end_time = datetime.now()
            self.result.error_messages.append(str(e))
            return self.result

        finally:
            # 清理后台任务
            await self._cleanup_background_tasks()

    async def _execute_stage(self, stage: WorkflowStage) -> None:
        """执行单个工作流阶段

        Args:
            stage: 要执行的阶段
        """
        self.current_stage = stage
        stage_result = StageResult(
            stage=stage, status=WorkflowStatus.RUNNING, start_time=datetime.now()
        )

        logger.info(f"执行阶段: {stage.value}")

        try:
            # 根据阶段调用相应处理器
            handler_map = {
                WorkflowStage.INITIALIZATION: self._handle_initialization,
                WorkflowStage.TOOL_SELECTION: self._handle_tool_selection,
                WorkflowStage.BINARY_LOADING: self._handle_binary_loading,
                WorkflowStage.STATIC_ANALYSIS: self._handle_static_analysis,
                WorkflowStage.DYNAMIC_ANALYSIS: self._handle_dynamic_analysis,
                WorkflowStage.AI_ENHANCEMENT: self._handle_ai_enhancement,
                WorkflowStage.KNOWLEDGE_INTEGRATION: self._handle_knowledge_integration,
                WorkflowStage.CROSS_REFERENCE: self._handle_cross_reference,
                WorkflowStage.REPORT_GENERATION: self._handle_report_generation,
                WorkflowStage.VALIDATION: self._handle_validation,
                WorkflowStage.CLEANUP: self._handle_cleanup,
            }

            handler = handler_map.get(stage)
            if handler:
                result_data = await handler()
                stage_result.result_data = result_data
                stage_result.status = WorkflowStatus.COMPLETED
            else:
                raise ValueError(f"未找到阶段处理器: {stage.value}")

        except Exception as e:
            stage_result.status = WorkflowStatus.FAILED
            stage_result.error_message = str(e)
            raise

        finally:
            stage_result.end_time = datetime.now()
            self.result.stage_results[stage] = stage_result

    async def _handle_initialization(self) -> Dict[str, Any]:
        """处理初始化阶段"""
        # 验证目标文件
        if not os.path.exists(self.config.target_file):
            raise FileNotFoundError(f"目标文件不存在: {self.config.target_file}")

        # 获取文件基本信息
        file_stat = os.stat(self.config.target_file)
        file_info = {
            "file_path": self.config.target_file,
            "file_size": file_stat.st_size,
            "file_size_mb": round(file_stat.st_size / (1024 * 1024), 2),
            "last_modified": datetime.fromtimestamp(file_stat.st_mtime).isoformat(),
            "analysis_depth": self.config.analysis_depth,
            "execution_mode": self.config.execution_mode.value,
        }

        # 检测文件类型
        try:
            import magic

            file_info["file_type"] = magic.from_file(self.config.target_file)
            file_info["mime_type"] = magic.from_file(self.config.target_file, mime=True)
        except ImportError:
            logger.warning("python-magic未安装，跳过文件类型检测")

        self.result.binary_info = file_info
        return file_info

    async def _handle_tool_selection(self) -> Dict[str, Any]:
        """处理工具选择阶段"""
        # 获取所有可用适配器
        available_adapters = self.adapter_registry.get_available_adapters()

        # 根据配置过滤适配器
        selected_adapters = []

        if self.config.preferred_tools:
            # 使用首选工具
            for tool in self.config.preferred_tools:
                if tool in available_adapters:
                    selected_adapters.append(tool)
        else:
            # 自动选择最佳工具
            selected_adapters = available_adapters

        # 移除排除的工具
        selected_adapters = [
            tool for tool in selected_adapters if tool not in self.config.excluded_tools
        ]

        # 按能力分组
        tools_by_capability = {}
        for tool in selected_adapters:
            adapter_info = self.adapter_registry.get_adapter_info(tool)
            if adapter_info:
                for capability in adapter_info.capabilities:
                    if capability not in tools_by_capability:
                        tools_by_capability[capability] = []
                    tools_by_capability[capability].append(tool)

        # 选择每种能力的最佳工具
        final_selection = {}
        for capability in AdapterCapability:
            best_tool = self.adapter_registry.get_best_adapter_for_capability(capability)
            if best_tool and best_tool in selected_adapters:
                final_selection[capability.value] = best_tool

        # 存储选择的适配器
        for tool in set(final_selection.values()):
            adapter = self.adapter_registry.get_adapter(tool)
            if adapter:
                self.selected_adapters[tool] = adapter

        result = {
            "available_adapters": available_adapters,
            "selected_adapters": list(final_selection.values()),
            "tools_by_capability": {k.value: v for k, v in tools_by_capability.items()},
            "final_selection": final_selection,
        }

        return result

    async def _handle_binary_loading(self) -> Dict[str, Any]:
        """处理二进制加载阶段"""
        # 创建增强二进制对象
        self.binary = create_enhanced_binary_from_path(self.config.target_file)

        # 使用适配器加载详细信息
        loading_results = {}

        for tool_name, adapter in self.selected_adapters.items():
            try:
                if hasattr(adapter, "open_binary"):
                    binary_result = adapter.open_binary(self.config.target_file)

                    # 更新增强二进制对象
                    if hasattr(binary_result, "binary_type") and binary_result.binary_type:
                        self.binary.binary_type = RevealerBinaryType.from_revealer_type(
                            binary_result.binary_type
                        )
                    if hasattr(binary_result, "arch") and binary_result.arch:
                        self.binary.arch = binary_result.arch
                    if hasattr(binary_result, "bits") and binary_result.bits:
                        self.binary.bits = binary_result.bits
                    if hasattr(binary_result, "entry_point") and binary_result.entry_point:
                        self.binary.entry_point = EnhancedAddress.from_revealer_address(
                            binary_result.entry_point
                        )

                    loading_results[tool_name] = {
                        "status": "success",
                        "binary_type": (
                            str(binary_result.binary_type)
                            if hasattr(binary_result, "binary_type")
                            else None
                        ),
                        "arch": getattr(binary_result, "arch", None),
                        "bits": getattr(binary_result, "bits", None),
                    }

            except Exception as e:
                logger.warning(f"工具 {tool_name} 加载二进制失败: {e}")
                loading_results[tool_name] = {"status": "error", "error": str(e)}

        result = {
            "binary_path": self.binary.path,
            "binary_type": self.binary.binary_type.value,
            "arch": self.binary.arch,
            "bits": self.binary.bits,
            "entry_point": str(self.binary.entry_point),
            "loading_results": loading_results,
        }

        return result

    async def _handle_static_analysis(self) -> Dict[str, Any]:
        """处理静态分析阶段"""
        static_results = {}

        # 获取静态分析适配器
        static_adapters = [
            name
            for name, adapter in self.selected_adapters.items()
            if self.adapter_registry.get_best_adapter_for_capability(
                AdapterCapability.STATIC_ANALYSIS
            )
            == name
        ]

        if not static_adapters:
            logger.warning("没有可用的静态分析工具")
            return {"warning": "no static analysis tools available"}

        # 执行静态分析
        if self.config.execution_mode == ExecutionMode.PARALLEL:
            # 并行执行
            tasks = []
            for tool_name in static_adapters:
                task = self._run_static_analysis_tool(tool_name)
                tasks.append(task)

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for tool_name, result in zip(static_adapters, results):
                if isinstance(result, Exception):
                    static_results[tool_name] = {"error": str(result)}
                else:
                    static_results[tool_name] = result
        else:
            # 顺序执行
            for tool_name in static_adapters:
                try:
                    result = await self._run_static_analysis_tool(tool_name)
                    static_results[tool_name] = result
                except Exception as e:
                    static_results[tool_name] = {"error": str(e)}

        # 合并结果到二进制对象
        self._merge_static_results(static_results)

        self.result.static_analysis_results = static_results
        return static_results

    async def _run_static_analysis_tool(self, tool_name: str) -> Dict[str, Any]:
        """运行单个静态分析工具

        Args:
            tool_name: 工具名称

        Returns:
            分析结果
        """
        async with self.semaphore:
            try:
                adapter = self.selected_adapters[tool_name]

                # 获取函数
                functions = {}
                if hasattr(adapter, "get_functions"):
                    try:
                        functions = adapter.get_functions(self.binary)
                        logger.debug(f"{tool_name}: 发现 {len(functions)} 个函数")
                    except Exception as e:
                        logger.warning(f"{tool_name} 获取函数失败: {e}")

                # 获取字符串
                strings = {}
                if hasattr(adapter, "find_strings"):
                    try:
                        strings = adapter.find_strings(self.binary)
                        logger.debug(f"{tool_name}: 发现 {len(strings)} 个字符串")
                    except Exception as e:
                        logger.warning(f"{tool_name} 获取字符串失败: {e}")

                # 获取导入导出
                imports = {}
                exports = {}
                if hasattr(adapter, "get_imports"):
                    try:
                        imports = adapter.get_imports(self.binary)
                    except Exception as e:
                        logger.warning(f"{tool_name} 获取导入失败: {e}")

                if hasattr(adapter, "get_exports"):
                    try:
                        exports = adapter.get_exports(self.binary)
                    except Exception as e:
                        logger.warning(f"{tool_name} 获取导出失败: {e}")

                # 构建结果
                result = {
                    "tool": tool_name,
                    "status": "success",
                    "functions": {
                        "count": len(functions),
                        "details": [
                            {
                                "name": (
                                    func.name if hasattr(func, "name") else f"func_{addr.value:x}"
                                ),
                                "address": f"0x{addr.value:x}",
                                "is_imported": getattr(func, "is_imported", False),
                            }
                            for addr, func in list(functions.items())[:20]  # 限制数量
                        ],
                    },
                    "strings": {
                        "count": len(strings),
                        "samples": list(strings.values())[:10],  # 前10个字符串
                    },
                    "imports": {"count": len(imports), "names": list(imports.keys())[:20]},
                    "exports": {"count": len(exports), "names": list(exports.keys())[:20]},
                }

                return result

            except Exception as e:
                logger.error(f"静态分析工具 {tool_name} 执行失败: {e}")
                raise

    def _merge_static_results(self, static_results: Dict[str, Any]) -> None:
        """合并静态分析结果到二进制对象

        Args:
            static_results: 静态分析结果
        """
        for tool_name, result in static_results.items():
            if "error" in result:
                continue

            try:
                adapter = self.selected_adapters[tool_name]

                # 合并函数信息
                if hasattr(adapter, "get_functions"):
                    functions = adapter.get_functions(self.binary)
                    for addr, func in functions.items():
                        enhanced_addr = EnhancedAddress.from_revealer_address(addr)
                        if enhanced_addr not in self.binary.functions:
                            enhanced_func = EnhancedFunction(
                                name=getattr(func, "name", f"func_{enhanced_addr.value:x}"),
                                address=enhanced_addr,
                                is_imported=getattr(func, "is_imported", False),
                                is_exported=getattr(func, "is_exported", False),
                                signature=getattr(func, "signature", None),
                            )
                            enhanced_func.analysis_tools.append(tool_name)
                            self.binary.functions[enhanced_addr] = enhanced_func
                        else:
                            if tool_name not in self.binary.functions[enhanced_addr].analysis_tools:
                                self.binary.functions[enhanced_addr].analysis_tools.append(
                                    tool_name
                                )

                # 记录工具使用
                self.binary.add_analysis_result(tool_name, result)

            except Exception as e:
                logger.warning(f"合并 {tool_name} 结果时出错: {e}")

    async def _handle_dynamic_analysis(self) -> Dict[str, Any]:
        """处理动态分析阶段"""
        # 获取动态分析适配器
        dynamic_adapters = [
            name
            for name, adapter in self.selected_adapters.items()
            if AdapterCapability.DYNAMIC_ANALYSIS
            in self.adapter_registry.get_adapter_info(name).capabilities
        ]

        if not dynamic_adapters:
            logger.info("没有可用的动态分析工具，跳过")
            return {"status": "skipped", "reason": "no dynamic analysis tools available"}

        dynamic_results = {}

        # 动态分析通常需要顺序执行
        for tool_name in dynamic_adapters:
            try:
                adapter = self.selected_adapters[tool_name]

                # 这里只是一个示例框架，实际的动态分析需要更复杂的设置
                result = {
                    "tool": tool_name,
                    "status": "placeholder",
                    "message": "动态分析功能待实现",
                }

                dynamic_results[tool_name] = result

            except Exception as e:
                logger.error(f"动态分析工具 {tool_name} 执行失败: {e}")
                dynamic_results[tool_name] = {"error": str(e)}

        self.result.dynamic_analysis_results = dynamic_results
        return dynamic_results

    async def _handle_ai_enhancement(self) -> Dict[str, Any]:
        """处理AI增强阶段"""
        if not self.ai_integration:
            return {"status": "disabled", "reason": "AI analysis not enabled"}

        ai_results = {}

        try:
            # 收集要分析的函数
            functions_to_analyze = []
            for addr, func in self.binary.functions.items():
                if not func.is_imported and len(functions_to_analyze) < 5:  # 限制数量
                    # 尝试获取反编译代码
                    if not func.decompiled_code:
                        # 从适配器获取反编译代码
                        for tool_name, adapter in self.selected_adapters.items():
                            if hasattr(adapter, "get_decompiled_function"):
                                try:
                                    decompiled = adapter.get_decompiled_function(func)
                                    if decompiled and len(decompiled.strip()) > 0:
                                        func.decompiled_code = decompiled
                                        break
                                except Exception as e:
                                    logger.debug(f"获取反编译代码失败 ({tool_name}): {e}")

                    if func.decompiled_code:
                        functions_to_analyze.append(func)

            if functions_to_analyze:
                # 创建分析请求
                request_template = AnalysisRequest(
                    target="batch",
                    mode=self.config.ai_mode,
                    context={
                        "target_file": self.config.target_file,
                        "analysis_depth": self.config.analysis_depth,
                    },
                    require_vulnerability_scan=self.config.enable_vulnerability_scanning,
                    require_crypto_analysis=self.config.enable_crypto_analysis,
                    timeout_seconds=self.config.ai_timeout_seconds,
                    max_ai_calls=self.config.max_ai_calls,
                )

                # 批量分析函数
                batch_results = await self.ai_integration.batch_analyze_functions(
                    functions_to_analyze, request_template
                )

                # 统计AI调用次数
                total_ai_calls = sum(
                    result.ai_calls_made
                    for result in batch_results.values()
                    if hasattr(result, "ai_calls_made")
                )
                self.result.total_ai_calls += total_ai_calls

                ai_results = {
                    "status": "completed",
                    "functions_analyzed": len(functions_to_analyze),
                    "ai_calls_made": total_ai_calls,
                    "batch_results": {
                        addr: result.to_dict() if hasattr(result, "to_dict") else str(result)
                        for addr, result in batch_results.items()
                    },
                }
            else:
                ai_results = {
                    "status": "skipped",
                    "reason": "no suitable functions for AI analysis",
                }

        except Exception as e:
            logger.error(f"AI增强分析失败: {e}")
            ai_results = {"status": "error", "error": str(e)}

        self.result.ai_analysis_results = ai_results
        return ai_results

    async def _handle_knowledge_integration(self) -> Dict[str, Any]:
        """处理知识整合阶段"""
        # 这里可以集成知识图谱、向量数据库等
        return {"status": "placeholder", "message": "知识整合功能待实现"}

    async def _handle_cross_reference(self) -> Dict[str, Any]:
        """处理交叉引用阶段"""
        # 分析函数调用关系、数据引用等
        return {"status": "placeholder", "message": "交叉引用分析功能待实现"}

    async def _handle_report_generation(self) -> Dict[str, Any]:
        """处理报告生成阶段"""
        try:
            # 生成综合报告
            report = self._generate_comprehensive_report()

            # 保存报告
            report_path = None
            if self.config.output_format == "json":
                report_path = os.path.join(
                    self.config.output_directory, f"{self.workflow_id}_report.json"
                )
                with open(report_path, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2, ensure_ascii=False, default=str)

            return {
                "status": "completed",
                "report_path": report_path,
                "report_size": len(json.dumps(report, default=str)),
            }

        except Exception as e:
            logger.error(f"报告生成失败: {e}")
            return {"status": "error", "error": str(e)}

    async def _handle_validation(self) -> Dict[str, Any]:
        """处理验证阶段"""
        validation_result = {
            "consistency_check": self._check_result_consistency(),
            "coverage_analysis": self._analyze_coverage(),
            "confidence_assessment": self._assess_confidence(),
        }

        return validation_result

    async def _handle_cleanup(self) -> Dict[str, Any]:
        """处理清理阶段"""
        cleanup_actions = []

        try:
            # 清理适配器实例
            for tool_name, adapter in self.selected_adapters.items():
                if hasattr(adapter, "close"):
                    try:
                        adapter.close()
                        cleanup_actions.append(f"关闭适配器: {tool_name}")
                    except Exception as e:
                        logger.warning(f"关闭适配器 {tool_name} 失败: {e}")

            # 清理临时文件
            # 这里可以添加临时文件清理逻辑

            return {"status": "completed", "actions_performed": cleanup_actions}

        except Exception as e:
            logger.error(f"清理阶段失败: {e}")
            return {"status": "error", "error": str(e)}

    def _should_run_dynamic_analysis(self) -> bool:
        """判断是否应该运行动态分析"""
        # 检查是否有动态分析工具可用
        dynamic_tools = [
            name
            for name, adapter in self.selected_adapters.items()
            if AdapterCapability.DYNAMIC_ANALYSIS
            in self.adapter_registry.get_adapter_info(name).capabilities
        ]

        return len(dynamic_tools) > 0 and self.config.analysis_depth in ["deep", "comprehensive"]

    def _record_stage_error(self, stage: WorkflowStage, error_message: str) -> None:
        """记录阶段错误

        Args:
            stage: 出错的阶段
            error_message: 错误消息
        """
        self.result.error_messages.append(f"{stage.value}: {error_message}")

        if stage not in self.result.stage_results:
            self.result.stage_results[stage] = StageResult(
                stage=stage,
                status=WorkflowStatus.FAILED,
                start_time=datetime.now(),
                error_message=error_message,
            )
        else:
            self.result.stage_results[stage].status = WorkflowStatus.FAILED
            self.result.stage_results[stage].error_message = error_message

    def _finalize_results(self) -> None:
        """生成最终结果"""
        # 整合所有发现
        self.result.consolidated_findings = self._consolidate_all_findings()

        # 生成安全评估
        self.result.security_assessment = self._generate_security_assessment()

        # 生成漏洞报告
        self.result.vulnerability_report = self._generate_vulnerability_report()

        # 生成建议
        self.result.recommendations = self._generate_recommendations()

        # 统计信息
        self.result.total_tools_used = len(self.selected_adapters)
        self.result.tools_summary = {
            tool: {
                "capabilities": [
                    cap.value for cap in self.adapter_registry.get_adapter_info(tool).capabilities
                ],
                "status": "used",
            }
            for tool in self.selected_adapters.keys()
        }

    def _consolidate_all_findings(self) -> List[Dict[str, Any]]:
        """整合所有分析发现"""
        findings = []

        # 从静态分析结果中提取发现
        if self.result.static_analysis_results:
            for tool, result in self.result.static_analysis_results.items():
                if "error" not in result:
                    # 这里可以添加具体的发现提取逻辑
                    pass

        # 从AI分析结果中提取发现
        if self.result.ai_analysis_results and "batch_results" in self.result.ai_analysis_results:
            for addr, ai_result in self.result.ai_analysis_results["batch_results"].items():
                if isinstance(ai_result, dict) and "consolidated_findings" in ai_result:
                    findings.extend(ai_result["consolidated_findings"])

        return findings

    def _generate_security_assessment(self) -> Dict[str, Any]:
        """生成安全评估"""
        return {
            "overall_risk": "medium",
            "risk_score": 50,
            "findings_count": len(self.result.consolidated_findings),
            "analysis_coverage": self._calculate_analysis_coverage(),
        }

    def _generate_vulnerability_report(self) -> Dict[str, Any]:
        """生成漏洞报告"""
        return {
            "total_vulnerabilities": len(self.result.consolidated_findings),
            "critical_count": len(
                [f for f in self.result.consolidated_findings if f.get("severity") == "critical"]
            ),
            "high_count": len(
                [f for f in self.result.consolidated_findings if f.get("severity") == "high"]
            ),
            "medium_count": len(
                [f for f in self.result.consolidated_findings if f.get("severity") == "medium"]
            ),
            "low_count": len(
                [f for f in self.result.consolidated_findings if f.get("severity") == "low"]
            ),
        }

    def _generate_recommendations(self) -> List[str]:
        """生成建议"""
        recommendations = ["定期进行安全代码审计", "实施多层安全防护策略", "加强输入验证和输出编码"]

        # 从发现中提取特定建议
        for finding in self.result.consolidated_findings:
            if finding.get("recommendation"):
                recommendations.append(finding["recommendation"])

        return list(set(recommendations))  # 去重

    def _generate_comprehensive_report(self) -> Dict[str, Any]:
        """生成综合报告"""
        return self.result.to_dict()

    def _check_result_consistency(self) -> Dict[str, Any]:
        """检查结果一致性"""
        return {"status": "placeholder"}

    def _analyze_coverage(self) -> Dict[str, Any]:
        """分析覆盖率"""
        return {"status": "placeholder"}

    def _assess_confidence(self) -> Dict[str, Any]:
        """评估置信度"""
        return {"status": "placeholder"}

    def _calculate_analysis_coverage(self) -> float:
        """计算分析覆盖率"""
        total_functions = len(self.binary.functions) if self.binary else 0
        analyzed_functions = (
            len([f for f in self.binary.functions.values() if f.ai_analysis is not None])
            if self.binary
            else 0
        )

        return analyzed_functions / total_functions if total_functions > 0 else 0.0

    async def _cleanup_background_tasks(self) -> None:
        """清理后台任务"""
        for task in self.background_tasks:
            if not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass


# 工厂函数
def create_workflow(config: WorkflowConfig) -> UnifiedAnalysisWorkflow:
    """创建统一分析工作流实例

    Args:
        config: 工作流配置

    Returns:
        工作流实例
    """
    return UnifiedAnalysisWorkflow(config)


# 使用示例
if __name__ == "__main__":
    import asyncio
    import logging

    # 设置日志
    logging.basicConfig(level=logging.INFO)

    async def example_workflow() -> None:
        # 创建配置
        config = WorkflowConfig(
            target_file="/path/to/binary",
            analysis_depth="comprehensive",
            execution_mode=ExecutionMode.HYBRID,
            ai_analysis_enabled=True,
            ai_mode=AnalysisMode.SECURITY_FOCUSED,
        )

        # 创建工作流
        workflow = create_workflow(config)

        # 执行工作流
        result = await workflow.execute()

        print(f"工作流执行完成: {result.status.value}")
        print(f"总耗时: {result.total_duration_seconds:.2f}秒")
        print(f"AI调用次数: {result.total_ai_calls}")
        print(f"使用工具数: {result.total_tools_used}")

    # 运行示例（注释掉，因为需要真实文件）
    # asyncio.run(example_workflow())
