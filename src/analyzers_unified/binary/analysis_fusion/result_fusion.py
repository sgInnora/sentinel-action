#!/usr/bin/env python3
"""
分析结果融合模块

提供动态分析和静态分析结果的融合能力，将来自不同分析方法的结果整合为统一的
知识库，增强二进制分析的准确性、覆盖率和理解深度，支持多维度交叉验证和分析。
"""

import hashlib
import json
import logging
import os
import re
import tempfile
import time
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..utils.decompiler_factory import DecompilerFactory
from ..utils.enhanced_disassembly_collector import EnhancedDisassemblyCollector

# 导入辅助组件
from ..utils.enhanced_file_type_detector import EnhancedFileTypeDetector


# 配置日志
logger = logging.getLogger("binary_analyzer.result_fusion")


class AnalysisType(Enum):
    """分析类型枚举"""

    STATIC = auto()  # 静态分析
    DYNAMIC = auto()  # 动态分析
    SYMBOLIC = auto()  # 符号执行分析
    FUZZING = auto()  # 模糊测试分析
    TAINT = auto()  # 污点分析
    EMULATION = auto()  # 模拟执行

    def __str__(self) -> Any:
        return self.name.lower()


class AnalysisResult:
    """分析结果基类"""

    def __init__(
        self,
        analysis_id: str,
        binary_path: str,
        analysis_type: AnalysisType,
        timestamp: float = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化分析结果

        Args:
            analysis_id: 分析ID
            binary_path: 二进制文件路径
            analysis_type: 分析类型
            timestamp: 时间戳
            metadata: 元数据
        """
        self.analysis_id = analysis_id
        self.binary_path = binary_path
        self.analysis_type = analysis_type
        self.timestamp = timestamp or time.time()
        self.metadata = metadata or {}
        self.findings = []

    def add_finding(self, finding: Dict[str, Any]) -> None:
        """
        添加发现结果

        Args:
            finding: 发现结果
        """
        self.findings.append(finding)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "analysis_id": self.analysis_id,
            "binary_path": self.binary_path,
            "analysis_type": str(self.analysis_type),
            "timestamp": self.timestamp,
            "metadata": self.metadata,
            "findings": self.findings,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AnalysisResult":
        """从字典创建分析结果"""
        analysis_type = getattr(AnalysisType, data["analysis_type"].upper())
        result = cls(
            analysis_id=data["analysis_id"],
            binary_path=data["binary_path"],
            analysis_type=analysis_type,
            timestamp=data.get("timestamp"),
            metadata=data.get("metadata", {}),
        )
        result.findings = data.get("findings", [])
        return result


class StaticAnalysisResult(AnalysisResult):
    """静态分析结果"""

    def __init__(
        self,
        analysis_id: str,
        binary_path: str,
        timestamp: float = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化静态分析结果

        Args:
            analysis_id: 分析ID
            binary_path: 二进制文件路径
            timestamp: 时间戳
            metadata: 元数据
        """
        super().__init__(
            analysis_id=analysis_id,
            binary_path=binary_path,
            analysis_type=AnalysisType.STATIC,
            timestamp=timestamp,
            metadata=metadata,
        )
        # 静态分析特有的字段
        self.functions = {}  # 函数信息
        self.data_references = {}  # 数据引用
        self.strings = []  # 字符串列表
        self.imports = []  # 导入表
        self.exports = []  # 导出表
        self.sections = {}  # 节表

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        data = super().to_dict()
        data.update(
            {
                "functions": self.functions,
                "data_references": self.data_references,
                "strings": self.strings,
                "imports": self.imports,
                "exports": self.exports,
                "sections": self.sections,
            }
        )
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "StaticAnalysisResult":
        """从字典创建静态分析结果"""
        result = cls(
            analysis_id=data["analysis_id"],
            binary_path=data["binary_path"],
            timestamp=data.get("timestamp"),
            metadata=data.get("metadata", {}),
        )
        result.findings = data.get("findings", [])
        result.functions = data.get("functions", {})
        result.data_references = data.get("data_references", {})
        result.strings = data.get("strings", [])
        result.imports = data.get("imports", [])
        result.exports = data.get("exports", [])
        result.sections = data.get("sections", {})
        return result


class DynamicAnalysisResult(AnalysisResult):
    """动态分析结果"""

    def __init__(
        self,
        analysis_id: str,
        binary_path: str,
        timestamp: float = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化动态分析结果

        Args:
            analysis_id: 分析ID
            binary_path: 二进制文件路径
            timestamp: 时间戳
            metadata: 元数据
        """
        super().__init__(
            analysis_id=analysis_id,
            binary_path=binary_path,
            analysis_type=AnalysisType.DYNAMIC,
            timestamp=timestamp,
            metadata=metadata,
        )
        # 动态分析特有的字段
        self.executed_functions = set()  # 执行的函数
        self.memory_accesses = []  # 内存访问
        self.api_calls = []  # API调用
        self.syscalls = []  # 系统调用
        self.execution_traces = []  # 执行轨迹
        self.network_activities = []  # 网络活动
        self.file_activities = []  # 文件活动

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        data = super().to_dict()
        data.update(
            {
                "executed_functions": list(self.executed_functions),
                "memory_accesses": self.memory_accesses,
                "api_calls": self.api_calls,
                "syscalls": self.syscalls,
                "execution_traces": self.execution_traces,
                "network_activities": self.network_activities,
                "file_activities": self.file_activities,
            }
        )
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DynamicAnalysisResult":
        """从字典创建动态分析结果"""
        result = cls(
            analysis_id=data["analysis_id"],
            binary_path=data["binary_path"],
            timestamp=data.get("timestamp"),
            metadata=data.get("metadata", {}),
        )
        result.findings = data.get("findings", [])
        result.executed_functions = set(data.get("executed_functions", []))
        result.memory_accesses = data.get("memory_accesses", [])
        result.api_calls = data.get("api_calls", [])
        result.syscalls = data.get("syscalls", [])
        result.execution_traces = data.get("execution_traces", [])
        result.network_activities = data.get("network_activities", [])
        result.file_activities = data.get("file_activities", [])
        return result


class FusedResult:
    """融合分析结果"""

    def __init__(
        self,
        binary_path: str,
        analysis_sources: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化融合分析结果

        Args:
            binary_path: 二进制文件路径
            analysis_sources: 分析来源ID列表
            metadata: 元数据
        """
        self.binary_path = binary_path
        self.analysis_sources = analysis_sources or []
        self.metadata = metadata or {}
        self.timestamp = time.time()

        # 融合结果字段
        self.functions = {}  # 函数信息
        self.basic_blocks = {}  # 基本块信息
        self.execution_stats = {}  # 执行统计
        self.findings = []  # 发现
        self.security_issues = []  # 安全问题
        self.execution_context = {}  # 执行上下文
        self.data_flow = {}  # 数据流
        self.cross_references = {}  # 交叉引用

    def add_analysis_source(self, analysis_id: str) -> None:
        """
        添加分析来源

        Args:
            analysis_id: 分析ID
        """
        if analysis_id not in self.analysis_sources:
            self.analysis_sources.append(analysis_id)

    def add_function(self, address: str, function_data: Dict[str, Any]) -> None:
        """
        添加函数信息

        Args:
            address: 函数地址
            function_data: 函数数据
        """
        if address in self.functions:
            # 更新现有函数
            self.functions[address].update(function_data)
        else:
            # 新增函数
            self.functions[address] = function_data

    def add_basic_block(self, address: str, block_data: Dict[str, Any]) -> None:
        """
        添加基本块信息

        Args:
            address: 基本块地址
            block_data: 基本块数据
        """
        if address in self.basic_blocks:
            # 更新现有基本块
            self.basic_blocks[address].update(block_data)
        else:
            # 新增基本块
            self.basic_blocks[address] = block_data

    def add_execution_stat(self, function_address: str, stats: Dict[str, Any]) -> None:
        """
        添加执行统计

        Args:
            function_address: 函数地址
            stats: 统计数据
        """
        if function_address in self.execution_stats:
            # 更新现有统计
            self.execution_stats[function_address].update(stats)
        else:
            # 新增统计
            self.execution_stats[function_address] = stats

    def add_finding(self, finding: Dict[str, Any]) -> None:
        """
        添加发现

        Args:
            finding: 发现数据
        """
        # 检查是否已存在相同的发现
        for existing in self.findings:
            if existing.get("id") == finding.get("id"):
                # 更新现有发现
                existing.update(finding)
                return

        # 添加新发现
        self.findings.append(finding)

    def add_security_issue(self, issue: Dict[str, Any]) -> None:
        """
        添加安全问题

        Args:
            issue: 安全问题数据
        """
        # 检查是否已存在相同的安全问题
        for existing in self.security_issues:
            if existing.get("id") == issue.get("id"):
                # 更新现有安全问题
                existing.update(issue)
                return

        # 添加新安全问题
        self.security_issues.append(issue)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "binary_path": self.binary_path,
            "analysis_sources": self.analysis_sources,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
            "functions": self.functions,
            "basic_blocks": self.basic_blocks,
            "execution_stats": self.execution_stats,
            "findings": self.findings,
            "security_issues": self.security_issues,
            "execution_context": self.execution_context,
            "data_flow": self.data_flow,
            "cross_references": self.cross_references,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FusedResult":
        """从字典创建融合分析结果"""
        result = cls(
            binary_path=data["binary_path"],
            analysis_sources=data.get("analysis_sources", []),
            metadata=data.get("metadata", {}),
        )

        if "timestamp" in data:
            result.timestamp = data["timestamp"]

        result.functions = data.get("functions", {})
        result.basic_blocks = data.get("basic_blocks", {})
        result.execution_stats = data.get("execution_stats", {})
        result.findings = data.get("findings", [])
        result.security_issues = data.get("security_issues", [])
        result.execution_context = data.get("execution_context", {})
        result.data_flow = data.get("data_flow", {})
        result.cross_references = data.get("cross_references", {})

        return result


class AnalysisResultFuser:
    """分析结果融合器"""

    def __init__(
        self,
        output_dir: str = "fusion_output",
        cache_dir: str = "fusion_cache",
        max_workers: int = 4,
        enable_cache: bool = True,
    ):
        """
        初始化分析结果融合器

        Args:
            output_dir: 输出目录
            cache_dir: 缓存目录
            max_workers: 最大工作线程数
            enable_cache: 是否启用缓存
        """
        self.output_dir = Path(output_dir)
        self.cache_dir = Path(cache_dir)
        self.max_workers = max_workers
        self.enable_cache = enable_cache

        # 创建目录
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # 初始化组件
        self.file_detector = EnhancedFileTypeDetector(max_workers=2, cache_results=enable_cache)

        # 线程池
        self._executor = ThreadPoolExecutor(max_workers=max_workers)

        # 结果缓存
        self._result_cache = {}

        logger.info(f"分析结果融合器初始化完成: 工作线程={max_workers}")

    def fuse_results(
        self,
        analysis_results: List[Union[AnalysisResult, Dict[str, Any]]],
        fusion_name: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> FusedResult:
        """
        融合多个分析结果

        Args:
            analysis_results: 分析结果列表
            fusion_name: 融合结果名称
            options: 选项

        Returns:
            融合结果
        """
        options = options or {}

        # 确保输入是AnalysisResult对象
        processed_results = []
        for result in analysis_results:
            if isinstance(result, dict):
                if "analysis_type" in result:
                    analysis_type = result["analysis_type"].upper()
                    if analysis_type == "STATIC":
                        processed_results.append(StaticAnalysisResult.from_dict(result))
                    elif analysis_type == "DYNAMIC":
                        processed_results.append(DynamicAnalysisResult.from_dict(result))
                    else:
                        processed_results.append(AnalysisResult.from_dict(result))
            else:
                processed_results.append(result)

        # 检查是否有分析结果
        if not processed_results:
            logger.warning("没有有效的分析结果可融合")
            return FusedResult("unknown")

        # 获取二进制文件路径
        binary_paths = set(result.binary_path for result in processed_results)
        if len(binary_paths) > 1:
            logger.warning(f"多个不同的二进制文件路径: {binary_paths}，使用第一个")

        binary_path = processed_results[0].binary_path

        # 创建融合结果
        if not fusion_name:
            timestamp = int(time.time())
            fusion_name = f"fusion_{os.path.basename(binary_path)}_{timestamp}"

        metadata = {
            "fusion_name": fusion_name,
            "creation_time": time.time(),
            "source_count": len(processed_results),
            "source_types": [str(result.analysis_type) for result in processed_results],
        }

        fused_result = FusedResult(
            binary_path=binary_path,
            analysis_sources=[result.analysis_id for result in processed_results],
            metadata=metadata,
        )

        # 执行融合
        logger.info(f"开始融合 {len(processed_results)} 个分析结果...")

        # 1. 融合静态分析结果
        static_results = [r for r in processed_results if r.analysis_type == AnalysisType.STATIC]
        if static_results:
            self._fuse_static_results(static_results, fused_result, options)

        # 2. 融合动态分析结果
        dynamic_results = [r for r in processed_results if r.analysis_type == AnalysisType.DYNAMIC]
        if dynamic_results:
            self._fuse_dynamic_results(dynamic_results, fused_result, options)

        # 3. 融合其他类型的分析结果
        other_results = [
            r
            for r in processed_results
            if r.analysis_type not in [AnalysisType.STATIC, AnalysisType.DYNAMIC]
        ]
        if other_results:
            self._fuse_other_results(other_results, fused_result, options)

        # 4. 执行交叉验证和增强
        self._cross_validate_and_enhance(fused_result, options)

        # 保存融合结果
        output_file = self.output_dir / f"{fusion_name}.json"
        try:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(fused_result.to_dict(), f, indent=2)

            logger.info(f"融合结果已保存到: {output_file}")
        except Exception as e:
            logger.error(f"保存融合结果失败: {e}")

        return fused_result

    def _fuse_static_results(
        self,
        static_results: List[StaticAnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """
        融合静态分析结果

        Args:
            static_results: 静态分析结果列表
            fused_result: 融合结果
            options: 选项
        """
        logger.info(f"融合 {len(static_results)} 个静态分析结果...")

        # 函数合并
        for result in static_results:
            for address, function_data in result.functions.items():
                # 添加来源信息
                if "sources" not in function_data:
                    function_data["sources"] = []
                function_data["sources"].append(result.analysis_id)

                # 添加函数
                fused_result.add_function(address, function_data)

        # 合并字符串
        all_strings = []
        for result in static_results:
            all_strings.extend(result.strings)

        # 去重字符串
        unique_strings = []
        string_seen = set()
        for string_info in all_strings:
            string_value = string_info.get("value", "")
            if string_value and string_value not in string_seen:
                string_seen.add(string_value)
                unique_strings.append(string_info)

        fused_result.metadata["strings"] = unique_strings

        # 合并导入表
        all_imports = []
        for result in static_results:
            all_imports.extend(result.imports)

        # 去重导入
        unique_imports = []
        import_seen = set()
        for import_info in all_imports:
            import_name = import_info.get("name", "")
            if import_name and import_name not in import_seen:
                import_seen.add(import_name)
                unique_imports.append(import_info)

        fused_result.metadata["imports"] = unique_imports

        # 合并导出表
        all_exports = []
        for result in static_results:
            all_exports.extend(result.exports)

        # 去重导出
        unique_exports = []
        export_seen = set()
        for export_info in all_exports:
            export_name = export_info.get("name", "")
            if export_name and export_name not in export_seen:
                export_seen.add(export_name)
                unique_exports.append(export_info)

        fused_result.metadata["exports"] = unique_exports

        # 合并节信息
        for result in static_results:
            for section_name, section_data in result.sections.items():
                if section_name not in fused_result.metadata.get("sections", {}):
                    if "sections" not in fused_result.metadata:
                        fused_result.metadata["sections"] = {}
                    fused_result.metadata["sections"][section_name] = section_data

        # 合并发现
        for result in static_results:
            for finding in result.findings:
                # 添加来源信息
                if "sources" not in finding:
                    finding["sources"] = []
                finding["sources"].append(result.analysis_id)

                # 添加发现
                fused_result.add_finding(finding)

    def _fuse_dynamic_results(
        self,
        dynamic_results: List[DynamicAnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """
        融合动态分析结果

        Args:
            dynamic_results: 动态分析结果列表
            fused_result: 融合结果
            options: 选项
        """
        logger.info(f"融合 {len(dynamic_results)} 个动态分析结果...")

        # 合并执行的函数
        all_executed_functions = set()
        for result in dynamic_results:
            all_executed_functions.update(result.executed_functions)

        # 记录执行覆盖率
        for address in all_executed_functions:
            # 如果函数在静态分析中已存在，更新执行标记
            if address in fused_result.functions:
                fused_result.functions[address]["executed"] = True

            # 记录执行统计
            if address not in fused_result.execution_stats:
                fused_result.execution_stats[address] = {
                    "executed": True,
                    "execution_count": 1,
                    "sources": [],
                }

        # 合并API调用
        all_api_calls = []
        for result in dynamic_results:
            for api_call in result.api_calls:
                # 添加来源信息
                if "sources" not in api_call:
                    api_call["sources"] = []
                api_call["sources"].append(result.analysis_id)

                all_api_calls.append(api_call)

        # 按时间戳排序API调用
        all_api_calls.sort(key=lambda x: x.get("timestamp", 0))

        fused_result.metadata["api_calls"] = all_api_calls

        # 合并系统调用
        all_syscalls = []
        for result in dynamic_results:
            for syscall in result.syscalls:
                # 添加来源信息
                if "sources" not in syscall:
                    syscall["sources"] = []
                syscall["sources"].append(result.analysis_id)

                all_syscalls.append(syscall)

        # 按时间戳排序系统调用
        all_syscalls.sort(key=lambda x: x.get("timestamp", 0))

        fused_result.metadata["syscalls"] = all_syscalls

        # 合并网络活动
        all_network = []
        for result in dynamic_results:
            for network in result.network_activities:
                # 添加来源信息
                if "sources" not in network:
                    network["sources"] = []
                network["sources"].append(result.analysis_id)

                all_network.append(network)

        fused_result.metadata["network_activities"] = all_network

        # 合并文件活动
        all_files = []
        for result in dynamic_results:
            for file_activity in result.file_activities:
                # 添加来源信息
                if "sources" not in file_activity:
                    file_activity["sources"] = []
                file_activity["sources"].append(result.analysis_id)

                all_files.append(file_activity)

        fused_result.metadata["file_activities"] = all_files

        # 合并发现
        for result in dynamic_results:
            for finding in result.findings:
                # 添加来源信息
                if "sources" not in finding:
                    finding["sources"] = []
                finding["sources"].append(result.analysis_id)

                # 添加发现
                fused_result.add_finding(finding)

        # 构建执行轨迹
        self._build_execution_path(dynamic_results, fused_result, options)

    def _fuse_other_results(
        self,
        other_results: List[AnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """
        融合其他类型的分析结果

        Args:
            other_results: 其他分析结果列表
            fused_result: 融合结果
            options: 选项
        """
        logger.info(f"融合 {len(other_results)} 个其他类型的分析结果...")

        # 按类型分组
        results_by_type = defaultdict(list)
        for result in other_results:
            results_by_type[result.analysis_type].append(result)

        # 处理符号执行结果
        symbolic_results = results_by_type.get(AnalysisType.SYMBOLIC, [])
        if symbolic_results:
            self._fuse_symbolic_results(symbolic_results, fused_result, options)

        # 处理模糊测试结果
        fuzzing_results = results_by_type.get(AnalysisType.FUZZING, [])
        if fuzzing_results:
            self._fuse_fuzzing_results(fuzzing_results, fused_result, options)

        # 处理污点分析结果
        taint_results = results_by_type.get(AnalysisType.TAINT, [])
        if taint_results:
            self._fuse_taint_results(taint_results, fused_result, options)

        # 处理模拟执行结果
        emulation_results = results_by_type.get(AnalysisType.EMULATION, [])
        if emulation_results:
            self._fuse_emulation_results(emulation_results, fused_result, options)

        # 合并所有发现
        for result in other_results:
            for finding in result.findings:
                # 添加来源信息
                if "sources" not in finding:
                    finding["sources"] = []
                finding["sources"].append(result.analysis_id)

                # 添加发现
                fused_result.add_finding(finding)

    def _fuse_symbolic_results(
        self,
        symbolic_results: List[AnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """融合符号执行结果"""
        logger.info(f"融合 {len(symbolic_results)} 个符号执行结果...")

        # 提取符号执行的路径约束和输入
        path_constraints = []
        inputs = []

        for result in symbolic_results:
            # 处理路径约束
            for finding in result.findings:
                if finding.get("type") == "path_constraint":
                    path_constraints.append(finding)
                elif finding.get("type") == "input":
                    inputs.append(finding)

        # 将路径约束添加到融合结果
        fused_result.metadata["path_constraints"] = path_constraints
        fused_result.metadata["symbolic_inputs"] = inputs

        # 更新函数的符号执行信息
        for result in symbolic_results:
            for finding in result.findings:
                if finding.get("type") == "function_analysis":
                    function_addr = finding.get("address")
                    if function_addr and function_addr in fused_result.functions:
                        # 添加符号执行信息
                        if "symbolic_analysis" not in fused_result.functions[function_addr]:
                            fused_result.functions[function_addr]["symbolic_analysis"] = []

                        fused_result.functions[function_addr]["symbolic_analysis"].append(finding)

    def _fuse_fuzzing_results(
        self,
        fuzzing_results: List[AnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """融合模糊测试结果"""
        logger.info(f"融合 {len(fuzzing_results)} 个模糊测试结果...")

        # 提取模糊测试发现的崩溃和漏洞
        crashes = []
        vulnerabilities = []

        for result in fuzzing_results:
            for finding in result.findings:
                finding_type = finding.get("type", "")
                if "crash" in finding_type.lower():
                    crashes.append(finding)
                elif any(
                    vuln_type in finding_type.lower()
                    for vuln_type in ["vulnerability", "bug", "overflow", "leak"]
                ):
                    vulnerabilities.append(finding)

        # 将崩溃和漏洞添加到融合结果
        fused_result.metadata["fuzzing_crashes"] = crashes

        # 将漏洞添加到安全问题
        for vuln in vulnerabilities:
            fused_result.add_security_issue(vuln)

    def _fuse_taint_results(
        self,
        taint_results: List[AnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """融合污点分析结果"""
        logger.info(f"融合 {len(taint_results)} 个污点分析结果...")

        # 提取污点分析的数据流
        taint_flows = []

        for result in taint_results:
            for finding in result.findings:
                if finding.get("type") == "taint_flow":
                    taint_flows.append(finding)

        # 将污点流添加到数据流
        for flow in taint_flows:
            source = flow.get("source", {})
            sink = flow.get("sink", {})

            source_addr = source.get("address")
            sink_addr = sink.get("address")

            if source_addr and sink_addr:
                flow_id = f"{source_addr}_{sink_addr}"

                if flow_id not in fused_result.data_flow:
                    fused_result.data_flow[flow_id] = {
                        "source": source,
                        "sink": sink,
                        "path": flow.get("path", []),
                        "type": flow.get("flow_type", "unknown"),
                        "sources": [],
                    }

                # 添加来源信息
                if result.analysis_id not in fused_result.data_flow[flow_id]["sources"]:
                    fused_result.data_flow[flow_id]["sources"].append(result.analysis_id)

        # 添加污点相关的安全问题
        for result in taint_results:
            for finding in result.findings:
                if finding.get("type") == "taint_vulnerability":
                    fused_result.add_security_issue(finding)

    def _fuse_emulation_results(
        self,
        emulation_results: List[AnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """融合模拟执行结果"""
        logger.info(f"融合 {len(emulation_results)} 个模拟执行结果...")

        # 提取模拟执行的内存访问和寄存器状态
        memory_accesses = []
        register_states = []

        for result in emulation_results:
            for finding in result.findings:
                if finding.get("type") == "memory_access":
                    memory_accesses.append(finding)
                elif finding.get("type") == "register_state":
                    register_states.append(finding)

        # 将内存访问和寄存器状态添加到融合结果
        fused_result.metadata["emulation_memory_accesses"] = memory_accesses
        fused_result.metadata["emulation_register_states"] = register_states

        # 更新函数的模拟执行信息
        for result in emulation_results:
            for finding in result.findings:
                if finding.get("type") == "function_emulation":
                    function_addr = finding.get("address")
                    if function_addr and function_addr in fused_result.functions:
                        # 添加模拟执行信息
                        if "emulation" not in fused_result.functions[function_addr]:
                            fused_result.functions[function_addr]["emulation"] = []

                        fused_result.functions[function_addr]["emulation"].append(finding)

    def _build_execution_path(
        self,
        dynamic_results: List[DynamicAnalysisResult],
        fused_result: FusedResult,
        options: Dict[str, Any],
    ):
        """
        构建执行路径

        Args:
            dynamic_results: 动态分析结果列表
            fused_result: 融合结果
            options: 选项
        """
        # 合并执行轨迹
        all_traces = []
        for result in dynamic_results:
            all_traces.extend(result.execution_traces)

        # 按时间戳排序
        all_traces.sort(key=lambda x: x.get("timestamp", 0))

        # 构建执行路径图
        execution_path = {
            "nodes": [],  # 节点（基本块）
            "edges": [],  # 边（执行流）
            "entry_points": [],  # 入口点
            "exit_points": [],  # 出口点
        }

        # 跟踪已处理的基本块
        processed_blocks = set()

        # 处理轨迹
        for i, trace in enumerate(all_traces):
            blocks = trace.get("blocks", [])

            # 记录入口点
            if blocks and blocks[0] not in execution_path["entry_points"]:
                execution_path["entry_points"].append(blocks[0])

            # 记录出口点
            if blocks and blocks[-1] not in execution_path["exit_points"]:
                execution_path["exit_points"].append(blocks[-1])

            # 添加节点和边
            for j, block_addr in enumerate(blocks):
                # 添加节点
                if block_addr not in processed_blocks:
                    block_info = {"address": block_addr, "executed": True, "execution_count": 1}

                    # 如果在静态分析中已有此基本块，合并信息
                    if block_addr in fused_result.basic_blocks:
                        block_info.update(fused_result.basic_blocks[block_addr])

                    execution_path["nodes"].append(block_info)
                    processed_blocks.add(block_addr)
                else:
                    # 更新执行计数
                    for node in execution_path["nodes"]:
                        if node["address"] == block_addr:
                            node["execution_count"] = node.get("execution_count", 0) + 1
                            break

                # 添加边
                if j < len(blocks) - 1:
                    next_block = blocks[j + 1]
                    edge = {
                        "source": block_addr,
                        "target": next_block,
                        "type": "execution",
                        "execution_count": 1,
                    }

                    # 检查边是否已存在
                    edge_exists = False
                    for existing_edge in execution_path["edges"]:
                        if (
                            existing_edge["source"] == edge["source"]
                            and existing_edge["target"] == edge["target"]
                        ):
                            existing_edge["execution_count"] = (
                                existing_edge.get("execution_count", 0) + 1
                            )
                            edge_exists = True
                            break

                    if not edge_exists:
                        execution_path["edges"].append(edge)

        # 将执行路径添加到融合结果
        fused_result.execution_context["execution_path"] = execution_path

    def _cross_validate_and_enhance(
        self, fused_result: FusedResult, options: Dict[str, Any]
    ) -> None:
        """
        执行交叉验证和增强

        Args:
            fused_result: 融合结果
            options: 选项
        """
        logger.info("执行交叉验证和增强...")

        # 1. 验证执行的函数是否在静态分析中存在
        executed_functions = set(fused_result.execution_stats.keys())
        static_functions = set(fused_result.functions.keys())

        # 找出执行但未在静态分析中找到的函数
        missing_functions = executed_functions - static_functions
        if missing_functions:
            logger.info(f"发现 {len(missing_functions)} 个在动态分析中执行但静态分析中未找到的函数")

            # 将这些函数添加到函数列表
            for addr in missing_functions:
                fused_result.functions[addr] = {
                    "address": addr,
                    "executed": True,
                    "detected_by": "dynamic_only",
                    "execution_count": fused_result.execution_stats[addr].get("execution_count", 1),
                }

        # 2. 验证和增强数据流信息
        self._enhance_data_flow(fused_result, options)

        # 3. 验证和关联安全问题
        self._enhance_security_issues(fused_result, options)

        # 4. 构建函数间调用关系
        self._build_call_graph(fused_result, options)

        # 5. 计算执行覆盖率
        self._calculate_coverage(fused_result, options)

    def _enhance_data_flow(self, fused_result: FusedResult, options: Dict[str, Any]) -> None:
        """增强数据流信息"""
        # 关联API调用与数据流
        api_calls = fused_result.metadata.get("api_calls", [])

        # 构建跨引用信息
        cross_refs = defaultdict(list)

        # 处理静态分析中的交叉引用
        for addr, func_data in fused_result.functions.items():
            if "references" in func_data:
                for ref in func_data["references"]:
                    cross_refs[ref["address"]].append(
                        {"from": addr, "type": ref.get("type", "unknown"), "source": "static"}
                    )

        # 处理API调用中的交叉引用
        for api_call in api_calls:
            caller_addr = api_call.get("caller_address")
            api_name = api_call.get("name")

            if caller_addr and api_name:
                cross_refs[api_name].append(
                    {"from": caller_addr, "type": "api_call", "source": "dynamic"}
                )

        # 将跨引用信息添加到融合结果
        fused_result.cross_references = dict(cross_refs)

    def _enhance_security_issues(self, fused_result: FusedResult, options: Dict[str, Any]) -> None:
        """增强安全问题"""
        # 将发现中的安全问题添加到安全问题列表
        for finding in fused_result.findings:
            finding_type = finding.get("type", "").lower()

            # 如果发现类似安全问题，添加到安全问题列表
            if any(
                keyword in finding_type
                for keyword in ["vulnerability", "security", "risk", "threat", "weakness"]
            ):
                fused_result.add_security_issue(finding)

        # 关联安全问题与函数
        for issue in fused_result.security_issues:
            addr = issue.get("address")

            if addr and addr in fused_result.functions:
                # 在函数中标记存在安全问题
                if "security_issues" not in fused_result.functions[addr]:
                    fused_result.functions[addr]["security_issues"] = []

                issue_id = issue.get("id") or str(hash(str(issue)))
                fused_result.functions[addr]["security_issues"].append(issue_id)

    def _build_call_graph(self, fused_result: FusedResult, options: Dict[str, Any]) -> None:
        """构建函数间调用关系"""
        # 创建调用图
        call_graph = {
            "nodes": [],  # 节点（函数）
            "edges": [],  # 边（调用关系）
        }

        # 添加函数节点
        for addr, func_data in fused_result.functions.items():
            node = {
                "id": addr,
                "name": func_data.get("name", addr),
                "executed": func_data.get("executed", False),
            }
            call_graph["nodes"].append(node)

        # 添加调用边
        call_edges = set()  # 用于去重

        # 从静态分析添加调用边
        for addr, func_data in fused_result.functions.items():
            if "calls" in func_data:
                for call in func_data["calls"]:
                    target = call.get("target")
                    if target:
                        edge_key = f"{addr}_{target}"
                        if edge_key not in call_edges:
                            call_graph["edges"].append(
                                {
                                    "source": addr,
                                    "target": target,
                                    "type": "call",
                                    "source_type": "static",
                                }
                            )
                            call_edges.add(edge_key)

        # 从动态分析添加调用边
        api_calls = fused_result.metadata.get("api_calls", [])
        for call in api_calls:
            caller = call.get("caller_address")
            callee = call.get("address")

            if caller and callee:
                edge_key = f"{caller}_{callee}"
                if edge_key not in call_edges:
                    call_graph["edges"].append(
                        {
                            "source": caller,
                            "target": callee,
                            "type": "call",
                            "source_type": "dynamic",
                        }
                    )
                    call_edges.add(edge_key)

        # 添加调用图到融合结果
        fused_result.execution_context["call_graph"] = call_graph

    def _calculate_coverage(self, fused_result: FusedResult, options: Dict[str, Any]) -> None:
        """计算执行覆盖率"""
        # 函数覆盖率
        total_functions = len(fused_result.functions)
        executed_functions = sum(
            1 for func in fused_result.functions.values() if func.get("executed", False)
        )

        function_coverage = 0.0
        if total_functions > 0:
            function_coverage = (executed_functions / total_functions) * 100

        # 基本块覆盖率
        total_blocks = len(fused_result.basic_blocks)
        executed_blocks = sum(
            1 for block in fused_result.basic_blocks.values() if block.get("executed", False)
        )

        block_coverage = 0.0
        if total_blocks > 0:
            block_coverage = (executed_blocks / total_blocks) * 100

        # 添加覆盖率信息到融合结果
        fused_result.metadata["coverage"] = {
            "function_coverage": function_coverage,
            "block_coverage": block_coverage,
            "executed_functions": executed_functions,
            "total_functions": total_functions,
            "executed_blocks": executed_blocks,
            "total_blocks": total_blocks,
        }

    def generate_analysis_summary(
        self, fused_result: FusedResult, format: str = "json", output_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        生成分析摘要

        Args:
            fused_result: 融合结果
            format: 输出格式（json或html）
            output_path: 输出路径

        Returns:
            摘要结果
        """
        # 创建摘要
        summary = {
            "binary_file": os.path.basename(fused_result.binary_path),
            "binary_path": fused_result.binary_path,
            "timestamp": time.time(),
            "analysis_sources": len(fused_result.analysis_sources),
            "source_types": fused_result.metadata.get("source_types", []),
            "functions": {
                "total": len(fused_result.functions),
                "executed": sum(
                    1 for f in fused_result.functions.values() if f.get("executed", False)
                ),
            },
            "security_issues": len(fused_result.security_issues),
            "findings": len(fused_result.findings),
            "coverage": fused_result.metadata.get("coverage", {}),
        }

        # 添加前几个安全问题
        if fused_result.security_issues:
            summary["top_security_issues"] = fused_result.security_issues[:5]

        # 处理输出
        if format == "json":
            # 保存JSON
            if not output_path:
                timestamp = int(time.time())
                output_path = str(
                    self.output_dir
                    / f"summary_{os.path.basename(fused_result.binary_path)}_{timestamp}.json"
                )

            try:
                with open(output_path, "w", encoding="utf-8") as f:
                    json.dump(summary, f, indent=2)

                logger.info(f"分析摘要已保存到: {output_path}")
            except Exception as e:
                logger.error(f"保存分析摘要失败: {e}")

        elif format == "html":
            # 生成HTML
            if not output_path:
                timestamp = int(time.time())
                output_path = str(
                    self.output_dir
                    / f"summary_{os.path.basename(fused_result.binary_path)}_{timestamp}.html"
                )

            try:
                html_content = self._generate_html_summary(fused_result, summary)

                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(html_content)

                logger.info(f"HTML分析摘要已保存到: {output_path}")
            except Exception as e:
                logger.error(f"生成HTML分析摘要失败: {e}")

        return summary

    def _generate_html_summary(self, fused_result: FusedResult, summary: Dict[str, Any]) -> str:
        """
        生成HTML摘要

        Args:
            fused_result: 融合结果
            summary: 摘要数据

        Returns:
            HTML内容
        """
        # 获取模板
        template_path = Path(__file__).parent / "templates" / "fusion_summary.html"
        if not template_path.exists():
            # 创建模板目录
            template_path.parent.mkdir(parents=True, exist_ok=True)

            # 创建默认模板
            self._create_default_template(template_path)

        try:
            with open(template_path, encoding="utf-8") as f:
                template = f.read()

            # 简单的模板替换
            html = template

            # 替换基本信息
            html = html.replace("{{binary_file}}", os.path.basename(fused_result.binary_path))
            html = html.replace("{{binary_path}}", fused_result.binary_path)
            html = html.replace(
                "{{timestamp}}", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time()))
            )
            html = html.replace("{{analysis_sources}}", str(len(fused_result.analysis_sources)))
            html = html.replace(
                "{{source_types}}", ", ".join(fused_result.metadata.get("source_types", []))
            )

            # 替换函数信息
            html = html.replace("{{total_functions}}", str(summary["functions"]["total"]))
            html = html.replace("{{executed_functions}}", str(summary["functions"]["executed"]))

            # 替换覆盖率信息
            coverage = summary.get("coverage", {})
            html = html.replace(
                "{{function_coverage}}", f"{coverage.get('function_coverage', 0):.2f}%"
            )
            html = html.replace("{{block_coverage}}", f"{coverage.get('block_coverage', 0):.2f}%")

            # 替换安全问题
            html = html.replace("{{security_issues}}", str(len(fused_result.security_issues)))
            html = html.replace("{{findings}}", str(len(fused_result.findings)))

            # 添加安全问题列表
            security_issues_html = ""
            for issue in fused_result.security_issues[:10]:  # 只显示前10个
                security_issues_html += f"""
                <div class="issue-item">
                    <div class="issue-header">
                        <span class="issue-type">{issue.get("type", "Unknown")}</span>
                        <span class="issue-severity">{issue.get("severity", "Medium")}</span>
                    </div>
                    <div class="issue-description">{issue.get("description", "No description")}</div>
                    <div class="issue-location">Location: {issue.get("address", "Unknown")}</div>
                </div>
                """

            html = html.replace("{{security_issues_list}}", security_issues_html)

            return html

        except Exception as e:
            logger.error(f"生成HTML摘要失败: {e}")
            return f"<html><body><h1>Error generating summary: {e}</h1></body></html>"

    def _create_default_template(self, template_path: Path) -> None:
        """创建默认HTML模板"""
        template = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Analysis Fusion Summary</title>
    <style>
        :root {
            --bg-color: #1e1e1e;
            --text-color: #f0f0f0;
            --header-bg: #252526;
            --card-bg: #2d2d2d;
            --highlight-color: #0078d4;
            --border-color: #444444;
            --success-color: #4caf50;
            --warning-color: #ff9800;
            --danger-color: #f44336;
            --info-color: #2196f3;
        }

        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-color);
            margin: 0;
            padding: 20px;
            line-height: 1.6;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
        }

        header {
            background-color: var(--header-bg);
            padding: 20px;
            margin-bottom: 20px;
            border-radius: 5px;
            box-shadow: 0 2px 5px rgba(0, 0, 0, 0.2);
        }

        h1 {
            margin: 0;
            font-size: 24px;
            color: var(--highlight-color);
        }

        .info-panel {
            margin-bottom: 20px;
            background-color: var(--card-bg);
            padding: 20px;
            border-radius: 5px;
            box-shadow: 0 2px 5px rgba(0, 0, 0, 0.2);
        }

        .panel-title {
            font-size: 18px;
            margin-top: 0;
            margin-bottom: 15px;
            color: var(--highlight-color);
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 10px;
        }

        .info-row {
            display: flex;
            margin-bottom: 10px;
        }

        .info-label {
            width: 180px;
            font-weight: bold;
        }

        .info-value {
            flex: 1;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }

        .stat-card {
            background-color: var(--card-bg);
            padding: 15px;
            border-radius: 5px;
            text-align: center;
            box-shadow: 0 2px 5px rgba(0, 0, 0, 0.2);
        }

        .stat-value {
            font-size: 24px;
            font-weight: bold;
            margin-bottom: 5px;
        }

        .stat-label {
            font-size: 14px;
            color: var(--text-color);
            opacity: 0.8;
        }

        .progress-bar {
            height: 10px;
            background-color: #444;
            border-radius: 5px;
            margin-top: 5px;
            overflow: hidden;
        }

        .progress-fill {
            height: 100%;
            background-color: var(--success-color);
        }

        .issues-panel {
            background-color: var(--card-bg);
            padding: 20px;
            border-radius: 5px;
            box-shadow: 0 2px 5px rgba(0, 0, 0, 0.2);
        }

        .issue-item {
            margin-bottom: 15px;
            padding: 10px;
            background-color: rgba(0, 0, 0, 0.2);
            border-radius: 3px;
        }

        .issue-header {
            display: flex;
            justify-content: space-between;
            margin-bottom: 5px;
        }

        .issue-type {
            font-weight: bold;
        }

        .issue-severity {
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 12px;
            background-color: var(--warning-color);
        }

        .issue-severity.high {
            background-color: var(--danger-color);
        }

        .issue-severity.low {
            background-color: var(--info-color);
        }

        .issue-description {
            margin-bottom: 5px;
        }

        .issue-location {
            font-size: 12px;
            opacity: 0.8;
        }

        footer {
            text-align: center;
            margin-top: 30px;
            font-size: 12px;
            color: var(--text-color);
            opacity: 0.7;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Analysis Fusion Summary: {{binary_file}}</h1>
            <p>Generated on {{timestamp}}</p>
        </header>

        <div class="info-panel">
            <h2 class="panel-title">Basic Information</h2>

            <div class="info-row">
                <div class="info-label">Binary Path:</div>
                <div class="info-value">{{binary_path}}</div>
            </div>

            <div class="info-row">
                <div class="info-label">Analysis Sources:</div>
                <div class="info-value">{{analysis_sources}}</div>
            </div>

            <div class="info-row">
                <div class="info-label">Source Types:</div>
                <div class="info-value">{{source_types}}</div>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{{total_functions}}</div>
                <div class="stat-label">Total Functions</div>
            </div>

            <div class="stat-card">
                <div class="stat-value">{{executed_functions}}</div>
                <div class="stat-label">Executed Functions</div>
            </div>

            <div class="stat-card">
                <div class="stat-value">{{function_coverage}}</div>
                <div class="stat-label">Function Coverage</div>
                <div class="progress-bar">
                    <div class="progress-fill" style="width: {{function_coverage}}"></div>
                </div>
            </div>

            <div class="stat-card">
                <div class="stat-value">{{block_coverage}}</div>
                <div class="stat-label">Block Coverage</div>
                <div class="progress-bar">
                    <div class="progress-fill" style="width: {{block_coverage}}"></div>
                </div>
            </div>

            <div class="stat-card">
                <div class="stat-value">{{security_issues}}</div>
                <div class="stat-label">Security Issues</div>
            </div>

            <div class="stat-card">
                <div class="stat-value">{{findings}}</div>
                <div class="stat-label">Total Findings</div>
            </div>
        </div>

        <div class="issues-panel">
            <h2 class="panel-title">Security Issues</h2>

            {{security_issues_list}}
        </div>

        <footer>
            <p>Generated by Innora-Sentinel Analysis Fusion</p>
        </footer>
    </div>
</body>
</html>
"""

        # 保存模板
        with open(template_path, "w", encoding="utf-8") as f:
            f.write(template)

    def load_static_analysis(
        self, file_path: str, options: Optional[Dict[str, Any]] = None
    ) -> StaticAnalysisResult:
        """
        加载或生成静态分析结果

        Args:
            file_path: 文件路径
            options: 选项

        Returns:
            静态分析结果
        """
        options = options or {}

        # 生成分析ID
        file_hash = hashlib.md5(open(file_path, "rb").read()).hexdigest()  # nosec B324
        analysis_id = f"static_{file_hash}_{int(time.time())}"

        # 创建静态分析结果
        result = StaticAnalysisResult(
            analysis_id=analysis_id,
            binary_path=file_path,
            metadata={
                "file_hash": file_hash,
                "file_size": os.path.getsize(file_path),
                "file_type": self.file_detector.detect_type(file_path),
            },
        )

        # 获取静态分析数据
        # 1. 使用反汇编收集器提取函数信息
        try:
            disassembly_collector = EnhancedDisassemblyCollector(
                output_dir=str(self.output_dir / "disassembly"),
                max_workers=self.max_workers,
                enable_cache=self.enable_cache,
            )

            disasm_result = disassembly_collector.collect_disassembly(file_path)

            if disasm_result.get("success", False):
                # 添加函数信息
                for func in disasm_result.get("functions", []):
                    if "address" in func and "name" in func:
                        result.functions[func["address"]] = func

                # 添加节信息
                for section in disasm_result.get("sections", []):
                    if "name" in section:
                        result.sections[section["name"]] = section

                # 添加导入表
                result.imports = disasm_result.get("imports", [])

                # 添加导出表
                result.exports = disasm_result.get("exports", [])

        except Exception as e:
            logger.error(f"收集反汇编信息时出错: {e}")

        # 2. 提取字符串
        try:
            # 使用strings命令提取字符串
            proc = subprocess.run(
                ["strings", file_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=options.get("timeout", 60),
            )

            if proc.returncode == 0:
                output = proc.stdout

                # 过滤有意义的字符串（至少4个字符）
                strings = []
                for line in output.splitlines():
                    line = line.strip()
                    if len(line) >= 4:
                        strings.append({"value": line, "type": "unknown"})

                result.strings = strings

                # 提取特定类型的字符串（URL、文件路径等）
                for string in strings:
                    value = string["value"]

                    # 检测URL
                    if re.match(r"^https?://", value):
                        string["type"] = "url"
                    # 检测文件路径
                    elif re.match(r"^[\/\\]", value) or re.match(r"^[a-zA-Z]:[\/\\]", value):
                        string["type"] = "file_path"
                    # 检测IP地址
                    elif re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", value):
                        string["type"] = "ip_address"
                    # 检测email
                    elif re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$", value):
                        string["type"] = "email"

        except Exception as e:
            logger.error(f"提取字符串时出错: {e}")

        return result

    def load_dynamic_analysis(
        self, file_path: str, trace_data: Dict[str, Any], options: Optional[Dict[str, Any]] = None
    ) -> DynamicAnalysisResult:
        """
        加载或生成动态分析结果

        Args:
            file_path: 文件路径
            trace_data: 执行轨迹数据
            options: 选项

        Returns:
            动态分析结果
        """
        options = options or {}

        # 生成分析ID
        file_hash = hashlib.md5(open(file_path, "rb").read()).hexdigest()  # nosec B324
        trace_hash = hashlib.md5(
            json.dumps(trace_data, sort_keys=True, usedforsecurity=False).encode()
        ).hexdigest()  # nosec B324
        analysis_id = f"dynamic_{file_hash}_{trace_hash}_{int(time.time())}"

        # 创建动态分析结果
        result = DynamicAnalysisResult(
            analysis_id=analysis_id,
            binary_path=file_path,
            metadata={
                "file_hash": file_hash,
                "file_size": os.path.getsize(file_path),
                "file_type": self.file_detector.detect_type(file_path),
                "trace_hash": trace_hash,
            },
        )

        # 处理轨迹数据

        # 1. 提取执行的函数
        if "executed_functions" in trace_data:
            result.executed_functions.update(trace_data["executed_functions"])

        # 2. 提取API调用
        if "api_calls" in trace_data:
            result.api_calls = trace_data["api_calls"]

        # 3. 提取系统调用
        if "syscalls" in trace_data:
            result.syscalls = trace_data["syscalls"]

        # 4. 提取执行轨迹
        if "execution_traces" in trace_data:
            result.execution_traces = trace_data["execution_traces"]

        # 5. 提取网络活动
        if "network_activities" in trace_data:
            result.network_activities = trace_data["network_activities"]

        # 6. 提取文件活动
        if "file_activities" in trace_data:
            result.file_activities = trace_data["file_activities"]

        # 7. 提取内存访问
        if "memory_accesses" in trace_data:
            result.memory_accesses = trace_data["memory_accesses"]

        # 8. 提取发现
        if "findings" in trace_data:
            for finding in trace_data["findings"]:
                result.add_finding(finding)

        return result

    def save_analysis_result(
        self, result: Union[AnalysisResult, Dict[str, Any]], output_path: Optional[str] = None
    ) -> str:
        """
        保存分析结果

        Args:
            result: 分析结果
            output_path: 输出路径

        Returns:
            保存的文件路径
        """
        # 确保结果是AnalysisResult对象
        if isinstance(result, dict):
            if "analysis_type" in result:
                analysis_type = result["analysis_type"].upper()
                if analysis_type == "STATIC":
                    result = StaticAnalysisResult.from_dict(result)
                elif analysis_type == "DYNAMIC":
                    result = DynamicAnalysisResult.from_dict(result)
                else:
                    result = AnalysisResult.from_dict(result)

        # 生成输出路径
        if not output_path:
            analysis_id = result.analysis_id
            output_path = str(self.output_dir / f"{analysis_id}.json")

        # 保存结果
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(result.to_dict(), f, indent=2)

            logger.info(f"分析结果已保存到: {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"保存分析结果失败: {e}")
            return ""

    def load_analysis_result(self, file_path: str) -> Optional[AnalysisResult]:
        """
        加载分析结果

        Args:
            file_path: 文件路径

        Returns:
            分析结果
        """
        try:
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)

            if "analysis_type" in data:
                analysis_type = data["analysis_type"].upper()
                if analysis_type == "STATIC":
                    return StaticAnalysisResult.from_dict(data)
                if analysis_type == "DYNAMIC":
                    return DynamicAnalysisResult.from_dict(data)
                return AnalysisResult.from_dict(data)
            logger.error(f"无效的分析结果文件: {file_path}")
            return None
        except Exception as e:
            logger.error(f"加载分析结果失败: {e}")
            return None

    def save_fused_result(
        self, result: Union[FusedResult, Dict[str, Any]], output_path: Optional[str] = None
    ) -> str:
        """
        保存融合结果

        Args:
            result: 融合结果
            output_path: 输出路径

        Returns:
            保存的文件路径
        """
        # 确保结果是FusedResult对象
        if isinstance(result, dict):
            result = FusedResult.from_dict(result)

        # 生成输出路径
        if not output_path:
            timestamp = int(time.time())
            basename = os.path.basename(result.binary_path)
            output_path = str(self.output_dir / f"fused_{basename}_{timestamp}.json")

        # 保存结果
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(result.to_dict(), f, indent=2)

            logger.info(f"融合结果已保存到: {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"保存融合结果失败: {e}")
            return ""

    def load_fused_result(self, file_path: str) -> Optional[FusedResult]:
        """
        加载融合结果

        Args:
            file_path: 文件路径

        Returns:
            融合结果
        """
        try:
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)

            return FusedResult.from_dict(data)
        except Exception as e:
            logger.error(f"加载融合结果失败: {e}")
            return None

    def shutdown(self) -> None:
        """关闭融合器，释放资源"""
        # 关闭线程池
        self._executor.shutdown()

        logger.info("分析结果融合器已关闭")

    def __del__(self) -> None:
        """析构函数，确保资源释放"""
        try:
            self.shutdown()
        except Exception:
            pass


# 导出
__all__ = [
    "AnalysisResultFuser",
    "FusedResult",
    "AnalysisResult",
    "StaticAnalysisResult",
    "DynamicAnalysisResult",
    "AnalysisType",
]
