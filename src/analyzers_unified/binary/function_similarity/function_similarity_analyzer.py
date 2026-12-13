#!/usr/bin/env python3
"""
函数相似度分析器

提供基于多种特征的函数相似度比较能力，支持结构、行为、语义等多维度比较，
适用于漏洞匹配、恶意代码识别、补丁分析等安全场景。
"""

import hashlib
import json
import logging
import os
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

# 导入工具类
from ..utils.decompiler_factory import DecompilerFactory
from ..utils.enhanced_disassembly_collector import EnhancedDisassemblyCollector
from ..utils.enhanced_file_type_detector import EnhancedFileTypeDetector


# 配置日志
logger = logging.getLogger("binary_analyzer.function_similarity_analyzer")


class SimilarityAlgorithm(Enum):
    """相似度算法枚举"""

    JACCARD = auto()  # Jaccard相似度
    COSINE = auto()  # 余弦相似度
    LEVENSHTEIN = auto()  # Levenshtein编辑距离
    N_GRAM = auto()  # N-gram相似度
    GRAPH_EDIT = auto()  # 图编辑距离
    MINHASH = auto()  # MinHash算法
    SIMHASH = auto()  # SimHash算法
    TLSH = auto()  # TLSH模糊哈希
    SSDEEP = auto()  # ssdeep模糊哈希
    NEURAL = auto()  # 神经网络嵌入

    def __str__(self) -> Any:
        return self.name.lower()


class FeatureType(Enum):
    """特征类型枚举"""

    OPCODE = auto()  # 操作码序列
    CONTROL_FLOW = auto()  # 控制流图
    CALL_GRAPH = auto()  # 调用图
    DATA_FLOW = auto()  # 数据流特征
    API_CALLS = auto()  # API调用序列
    CONSTANTS = auto()  # 常量/立即数
    STRINGS = auto()  # 字符串引用
    BASIC_BLOCKS = auto()  # 基本块结构
    SYMBOLIC = auto()  # 符号执行结果
    INSTRUCTION_COUNT = auto()  # 指令计数
    SEMANTIC = auto()  # 语义特征

    def __str__(self) -> Any:
        return self.name.lower()


class FunctionInfo:
    """函数信息类"""

    def __init__(
        self,
        name: str,
        binary_path: str,
        address: Optional[str] = None,
        code: Optional[str] = None,
        disassembly: Optional[str] = None,
        basic_blocks: Optional[List[Dict[str, Any]]] = None,
        cfg: Optional[Dict[str, Any]] = None,
        call_refs: Optional[List[str]] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化函数信息

        Args:
            name: 函数名称
            binary_path: 二进制文件路径
            address: 函数地址
            code: 反编译代码
            disassembly: 反汇编代码
            basic_blocks: 基本块列表
            cfg: 控制流图
            call_refs: 调用引用列表
            attributes: 附加属性
        """
        self.name = name
        self.binary_path = binary_path
        self.address = address
        self.code = code
        self.disassembly = disassembly
        self.basic_blocks = basic_blocks or []
        self.cfg = cfg or {}
        self.call_refs = call_refs or []
        self.attributes = attributes or {}

        # 计算哈希值
        self.hash = self._compute_hash()

        # 特征缓存
        self._features: Dict[str, Any] = {}

    def _compute_hash(self) -> str:
        """计算函数内容哈希值"""
        # 如果有反汇编代码，使用它计算哈希值
        if self.disassembly:
            content = self.disassembly
        # 否则使用反编译代码
        elif self.code:
            content = self.code
        # 如果两者都没有，使用其他可用信息
        else:
            content = f"{self.name}_{self.binary_path}_{self.address}"

            if self.basic_blocks:
                content += str(self.basic_blocks)

            if self.call_refs:
                content += str(self.call_refs)

        return hashlib.sha256(content.encode()).hexdigest()

    def get_feature(self, feature_type: FeatureType) -> Any:
        """
        获取特定类型的特征

        Args:
            feature_type: 特征类型

        Returns:
            特征数据
        """
        feature_key = str(feature_type)

        # 如果已缓存，直接返回
        if feature_key in self._features:
            return self._features[feature_key]

        # 根据特征类型提取
        feature = None

        if feature_type == FeatureType.OPCODE:
            feature = self._extract_opcode_feature()
        elif feature_type == FeatureType.CONTROL_FLOW:
            feature = self._extract_control_flow_feature()
        elif feature_type == FeatureType.CALL_GRAPH:
            feature = self._extract_call_graph_feature()
        elif feature_type == FeatureType.API_CALLS:
            feature = self._extract_api_calls_feature()
        elif feature_type == FeatureType.CONSTANTS:
            feature = self._extract_constants_feature()
        elif feature_type == FeatureType.STRINGS:
            feature = self._extract_strings_feature()
        elif feature_type == FeatureType.BASIC_BLOCKS:
            feature = self._extract_basic_blocks_feature()
        elif feature_type == FeatureType.INSTRUCTION_COUNT:
            feature = self._extract_instruction_count_feature()

        # 缓存并返回
        self._features[feature_key] = feature
        return feature

    def _extract_opcode_feature(self) -> List[str]:
        """提取操作码序列特征"""
        if not self.disassembly:
            return []

        opcodes = []
        for line in self.disassembly.splitlines():
            # 简单提取操作码
            parts = line.strip().split()
            if len(parts) >= 2:
                # 尝试匹配常见的操作码模式
                match = re.search(r"(?:^|\s+)([a-z][a-z0-9.]*)\s+", line)
                if match:
                    opcodes.append(match.group(1))

        return opcodes

    def _extract_control_flow_feature(self) -> Dict[str, Any]:
        """提取控制流图特征"""
        if self.cfg:
            return self.cfg

        # 如果没有预先计算的CFG
        if not self.basic_blocks:
            return {"nodes": [], "edges": []}

        nodes = []
        edges = []

        # 创建节点
        for i, block in enumerate(self.basic_blocks):
            node_id = str(i)
            nodes.append(
                {"id": node_id, "address": block.get("address", ""), "size": block.get("size", 0)}
            )

            # 添加边
            for succ in block.get("successors", []):
                succ_idx = -1
                for j, other_block in enumerate(self.basic_blocks):
                    if other_block.get("address") == succ:
                        succ_idx = j
                        break

                if succ_idx >= 0:
                    edges.append({"source": node_id, "target": str(succ_idx)})

        return {"nodes": nodes, "edges": edges}

    def _extract_call_graph_feature(self) -> List[str]:
        """提取调用图特征"""
        if self.call_refs:
            return self.call_refs

        calls = []
        if self.disassembly:
            # 从反汇编代码中提取函数调用
            for line in self.disassembly.splitlines():
                if "call" in line.lower():
                    # 尝试提取被调用函数名称
                    match = re.search(r"call\s+([^\s,;]+)", line.lower())
                    if match:
                        calls.append(match.group(1))

        return calls

    def _extract_api_calls_feature(self) -> List[str]:
        """提取API调用特征"""
        api_calls = []

        # 从调用引用中提取API调用
        for call in self.call_refs:
            # 假设以特定前缀开头的是API调用
            if any(call.startswith(prefix) for prefix in ["api_", "imp.", "j_", "dll_"]):
                api_calls.append(call)

        # 如果没有有效的调用引用，尝试从反汇编代码提取
        if not api_calls and self.disassembly:
            for line in self.disassembly.splitlines():
                if "call" in line.lower():
                    match = re.search(r"call\s+([^\s,;]+)", line.lower())
                    if match:
                        call_target = match.group(1)
                        # 检查是否可能是API调用
                        if any(
                            call_target.startswith(prefix)
                            for prefix in ["api_", "imp.", "j_", "dll_"]
                        ):
                            api_calls.append(call_target)

        return api_calls

    def _extract_constants_feature(self) -> List[int]:
        """提取常量/立即数特征"""
        constants = []

        if self.disassembly:
            # 从反汇编代码中提取立即数
            # 匹配十六进制立即数
            hex_matches = re.findall(r"0x[0-9a-f]+", self.disassembly.lower())
            for match in hex_matches:
                try:
                    value = int(match, 16)
                    constants.append(value)
                except ValueError:
                    pass

            # 匹配十进制立即数
            dec_matches = re.findall(r"(?<![a-z0-9])\d+(?![a-z0-9])", self.disassembly)
            for match in dec_matches:
                try:
                    value = int(match)
                    constants.append(value)
                except ValueError:
                    pass

        return constants

    def _extract_strings_feature(self) -> List[str]:
        """提取字符串引用特征"""
        strings = []

        if self.disassembly:
            # 匹配双引号括起来的字符串
            double_quotes = re.findall(r'"([^"\\]*(\\.[^"\\]*)*)"', self.disassembly)
            for match, _ in double_quotes:
                strings.append(match)

            # 匹配单引号括起来的字符串
            single_quotes = re.findall(r"'([^'\\]*(\\.[^'\\]*)*)'", self.disassembly)
            for match, _ in single_quotes:
                strings.append(match)

        if self.code:
            # 从反编译代码中提取字符串
            double_quotes = re.findall(r'"([^"\\]*(\\.[^"\\]*)*)"', self.code)
            for match, _ in double_quotes:
                strings.append(match)

            single_quotes = re.findall(r"'([^'\\]*(\\.[^'\\]*)*)'", self.code)
            for match, _ in single_quotes:
                strings.append(match)

        return strings

    def _extract_basic_blocks_feature(self) -> List[Dict[str, Any]]:
        """提取基本块特征"""
        if self.basic_blocks:
            return self.basic_blocks

        # 如果没有预先提供的基本块信息，尝试从反汇编代码中提取
        blocks = []
        if self.disassembly:
            current_block = {"instructions": [], "address": "", "size": 0}
            current_address = ""

            for line in self.disassembly.splitlines():
                line = line.strip()
                if not line:
                    continue

                # 检查是否是新的基本块地址
                address_match = re.match(r"^([0-9a-fA-F]+):", line)
                if address_match:
                    # 保存当前块
                    if current_block["instructions"] and current_address:
                        current_block["address"] = current_address
                        current_block["size"] = len(current_block["instructions"])
                        blocks.append(current_block)

                    # 创建新块
                    current_address = address_match.group(1)
                    current_block = {"instructions": [], "address": current_address, "size": 0}

                # 添加指令到当前块
                if current_address:
                    current_block["instructions"].append(line)

                    # 检查是否是跳转指令（可能结束当前基本块）
                    if any(
                        instr in line.lower()
                        for instr in ["jmp", "je", "jne", "jz", "jnz", "ret", "call"]
                    ):
                        current_block["address"] = current_address
                        current_block["size"] = len(current_block["instructions"])
                        blocks.append(current_block)
                        current_block = {"instructions": [], "address": "", "size": 0}
                        current_address = ""

            # 保存最后一个块
            if current_block["instructions"] and current_address:
                current_block["address"] = current_address
                current_block["size"] = len(current_block["instructions"])
                blocks.append(current_block)

        return blocks

    def _extract_instruction_count_feature(self) -> Dict[str, int]:
        """提取指令计数特征"""
        instr_counts = {}

        if self.disassembly:
            # 计算各类指令出现次数
            for line in self.disassembly.splitlines():
                line = line.strip()
                if not line:
                    continue

                # 尝试提取操作码
                match = re.search(r"(?:^|\s+)([a-z][a-z0-9.]*)\s+", line)
                if match:
                    opcode = match.group(1)
                    instr_counts[opcode] = instr_counts.get(opcode, 0) + 1

        return instr_counts

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "name": self.name,
            "binary_path": self.binary_path,
            "address": self.address,
            "hash": self.hash,
            "basic_blocks_count": len(self.basic_blocks),
            "call_refs_count": len(self.call_refs),
            "has_code": bool(self.code),
            "has_disassembly": bool(self.disassembly),
            "attributes": self.attributes,
        }


class FunctionSimilarityResult:
    """函数相似度结果类"""

    def __init__(self, function1: FunctionInfo, function2: FunctionInfo) -> None:
        """
        初始化相似度结果

        Args:
            function1: 第一个函数
            function2: 第二个函数
        """
        self.function1 = function1
        self.function2 = function2
        self.similarities: Dict[str, float] = {}
        self.feature_comparisons: Dict[str, Dict[str, Any]] = {}
        self.composite_score: float = 0.0
        self.start_time: float = time.time()
        self.end_time: Optional[float] = None
        self.duration: float = 0.0

    def add_similarity(
        self,
        feature_type: FeatureType,
        algorithm: SimilarityAlgorithm,
        score: float,
        details: Optional[Dict[str, Any]] = None,
    ):
        """
        添加相似度分数

        Args:
            feature_type: 特征类型
            algorithm: 相似度算法
            score: 相似度分数
            details: 详细信息
        """
        key = f"{feature_type}_{algorithm}"
        self.similarities[key] = score

        if details:
            self.feature_comparisons[key] = details

    def calculate_composite_score(self, weights: Optional[Dict[str, float]] = None) -> None:
        """
        计算综合相似度分数

        Args:
            weights: 各特征权重，如果不指定则平均加权
        """
        if not self.similarities:
            self.composite_score = 0.0
            return

        # 如果未指定权重，平均加权
        if not weights:
            weights = {key: 1.0 / len(self.similarities) for key in self.similarities}

        # 计算加权平均分数
        total_weight = sum(weights.get(key, 0.0) for key in self.similarities)
        if total_weight <= 0:
            self.composite_score = 0.0
            return

        weighted_sum = sum(
            self.similarities[key] * weights.get(key, 0.0) for key in self.similarities
        )

        self.composite_score = weighted_sum / total_weight

    def finalize(self) -> None:
        """完成相似度计算，记录时间"""
        self.end_time = time.time()
        self.duration = self.end_time - self.start_time

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "function1": self.function1.to_dict(),
            "function2": self.function2.to_dict(),
            "similarities": self.similarities,
            "composite_score": self.composite_score,
            "duration": self.duration,
            "timestamp": time.time(),
        }


class FunctionSimilarityAnalyzer:
    """函数相似度分析器"""

    def __init__(
        self,
        output_dir: str = "similarity_output",
        cache_dir: str = "similarity_cache",
        max_workers: int = 4,
        enable_cache: bool = True,
        cache_ttl_days: int = 7,
        default_algorithms: Optional[List[SimilarityAlgorithm]] = None,
        default_features: Optional[List[FeatureType]] = None,
        feature_weights: Optional[Dict[str, float]] = None,
    ):
        """
        初始化函数相似度分析器

        Args:
            output_dir: 输出目录
            cache_dir: 缓存目录
            max_workers: 最大工作线程数
            enable_cache: 是否启用缓存
            cache_ttl_days: 缓存有效期（天）
            default_algorithms: 默认算法列表
            default_features: 默认特征列表
            feature_weights: 特征权重
        """
        self.output_dir = Path(output_dir)
        self.cache_dir = Path(cache_dir)
        self.max_workers = max_workers
        self.enable_cache = enable_cache
        self.cache_ttl_days = cache_ttl_days

        # 创建目录
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # 默认算法
        self.default_algorithms = default_algorithms or [
            SimilarityAlgorithm.JACCARD,
            SimilarityAlgorithm.COSINE,
            SimilarityAlgorithm.N_GRAM,
        ]

        # 默认特征
        self.default_features = default_features or [
            FeatureType.OPCODE,
            FeatureType.CONTROL_FLOW,
            FeatureType.API_CALLS,
            FeatureType.BASIC_BLOCKS,
        ]

        # 特征权重
        self.feature_weights = feature_weights or {
            f"{FeatureType.OPCODE}_{SimilarityAlgorithm.JACCARD}": 0.2,
            f"{FeatureType.OPCODE}_{SimilarityAlgorithm.COSINE}": 0.2,
            f"{FeatureType.CONTROL_FLOW}_{SimilarityAlgorithm.JACCARD}": 0.3,
            f"{FeatureType.API_CALLS}_{SimilarityAlgorithm.JACCARD}": 0.15,
            f"{FeatureType.BASIC_BLOCKS}_{SimilarityAlgorithm.JACCARD}": 0.15,
        }

        # 初始化工具
        self.decompiler_factory = DecompilerFactory(
            cache_dir=str(self.cache_dir / "decompiler"),
            max_workers=max(1, self.max_workers // 2),
            enable_cache=enable_cache,
        )

        self.disassembly_collector = EnhancedDisassemblyCollector(
            output_dir=str(self.output_dir / "disassembly"),
            max_workers=max(1, self.max_workers // 2),
            enable_cache=enable_cache,
            cache_ttl=cache_ttl_days * 24 * 60 * 60,
        )

        # 线程池
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers)

        # 函数缓存
        self._function_cache: Dict[str, FunctionInfo] = {}

        logger.info(f"函数相似度分析器初始化完成: 工作线程={max_workers}")

    def extract_function_info(
        self,
        binary_path: str,
        function_name: str,
        include_code: bool = True,
        include_disassembly: bool = True,
        options: Optional[Dict[str, Any]] = None,
    ) -> Optional[FunctionInfo]:
        """
        提取函数信息

        Args:
            binary_path: 二进制文件路径
            function_name: 函数名称
            include_code: 是否包含反编译代码
            include_disassembly: 是否包含反汇编代码
            options: 额外选项

        Returns:
            函数信息对象
        """
        options = options or {}

        # 生成缓存键
        cache_key = f"{binary_path}:{function_name}:{include_code}:{include_disassembly}"

        # 检查缓存
        if cache_key in self._function_cache:
            return self._function_cache[cache_key]

        # 检查文件是否存在
        if not os.path.exists(binary_path):
            logger.error(f"文件不存在: {binary_path}")
            return None

        code = None
        disassembly = None
        basic_blocks = []
        call_refs = []
        address = None

        # 提取反编译代码
        if include_code:
            decompile_result = self.decompiler_factory.decompile(
                binary_path, function_name, options=options.get("decompile_options", {})
            )

            if decompile_result.get("success", False):
                code = decompile_result.get("code", "")

                # 查找函数地址
                functions = decompile_result.get("functions", [])
                for func in functions:
                    if func.get("name") == function_name:
                        address = func.get("address")
                        break

        # 提取反汇编代码
        if include_disassembly:
            disasm_result = self.disassembly_collector.collect_function_disassembly(
                binary_path, function_name, options=options.get("disassembly_options", {})
            )

            if disasm_result.get("success", False):
                disassembly = disasm_result.get("disassembly", "")

                # 提取基本块和调用引用
                if "blocks" in disasm_result:
                    basic_blocks = disasm_result["blocks"]

                if "call_refs" in disasm_result:
                    call_refs = disasm_result["call_refs"]

                # 如果地址还未找到，尝试从反汇编结果获取
                if not address and "address" in disasm_result:
                    address = disasm_result["address"]

        # 创建函数信息对象
        function_info = FunctionInfo(
            name=function_name,
            binary_path=binary_path,
            address=address,
            code=code,
            disassembly=disassembly,
            basic_blocks=basic_blocks,
            call_refs=call_refs,
        )

        # 缓存并返回
        self._function_cache[cache_key] = function_info
        return function_info

    def compare_functions(
        self,
        func1: Union[FunctionInfo, Tuple[str, str]],
        func2: Union[FunctionInfo, Tuple[str, str]],
        algorithms: Optional[List[SimilarityAlgorithm]] = None,
        feature_types: Optional[List[FeatureType]] = None,
        weights: Optional[Dict[str, float]] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> FunctionSimilarityResult:
        """
        比较两个函数的相似度

        Args:
            func1: 第一个函数（函数信息对象或二进制路径和函数名的元组）
            func2: 第二个函数（函数信息对象或二进制路径和函数名的元组）
            algorithms: 相似度算法列表
            feature_types: 特征类型列表
            weights: 各特征权重
            options: 额外选项

        Returns:
            相似度结果对象
        """
        options = options or {}
        algorithms = algorithms or self.default_algorithms
        feature_types = feature_types or self.default_features
        weights = weights or self.feature_weights

        # 获取函数信息
        function1 = self._get_function_info(func1, options)
        function2 = self._get_function_info(func2, options)

        if not function1 or not function2:
            logger.error("无法获取函数信息")
            if not function1:
                logger.error(f"函数1获取失败: {func1}")
            if not function2:
                logger.error(f"函数2获取失败: {func2}")

            # 返回空结果
            empty_result = FunctionSimilarityResult(
                function1 or FunctionInfo("unknown", "unknown"),
                function2 or FunctionInfo("unknown", "unknown"),
            )
            empty_result.finalize()
            return empty_result

        # 创建相似度结果对象
        result = FunctionSimilarityResult(function1, function2)

        # 对每种特征和算法计算相似度
        try:
            for feature_type in feature_types:
                # 获取特征
                feature1 = function1.get_feature(feature_type)
                feature2 = function2.get_feature(feature_type)

                for algorithm in algorithms:
                    # 计算相似度
                    score, details = self._calculate_similarity(
                        feature1, feature2, feature_type, algorithm
                    )

                    # 添加到结果
                    result.add_similarity(feature_type, algorithm, score, details)

            # 计算综合分数
            result.calculate_composite_score(weights)

        except Exception as e:
            logger.error(f"比较函数相似度时出错: {e}")

        # 完成计算
        result.finalize()
        return result

    def _get_function_info(
        self,
        func: Union[FunctionInfo, Tuple[str, str], List[str], Dict[str, str]],
        options: Dict[str, Any],
    ) -> Optional[FunctionInfo]:
        """获取函数信息，支持多种输入格式"""
        if isinstance(func, FunctionInfo):
            return func

        if isinstance(func, tuple) and len(func) == 2:
            binary_path, function_name = func
            return self.extract_function_info(
                binary_path,
                function_name,
                include_code=options.get("include_code", True),
                include_disassembly=options.get("include_disassembly", True),
                options=options,
            )

        if isinstance(func, list) and len(func) == 2:
            binary_path, function_name = func
            return self.extract_function_info(
                binary_path,
                function_name,
                include_code=options.get("include_code", True),
                include_disassembly=options.get("include_disassembly", True),
                options=options,
            )

        if isinstance(func, dict) and "binary_path" in func and "function_name" in func:
            return self.extract_function_info(
                func["binary_path"],
                func["function_name"],
                include_code=options.get("include_code", True),
                include_disassembly=options.get("include_disassembly", True),
                options=options,
            )

        logger.error(f"不支持的函数信息格式: {func}")
        return None

    def _calculate_similarity(
        self,
        feature1: Any,
        feature2: Any,
        feature_type: FeatureType,
        algorithm: SimilarityAlgorithm,
    ) -> Tuple[float, Dict[str, Any]]:
        """
        计算相似度

        Args:
            feature1: 第一个特征
            feature2: 第二个特征
            feature_type: 特征类型
            algorithm: 相似度算法

        Returns:
            相似度分数和详细信息
        """
        details = {"feature_type": str(feature_type), "algorithm": str(algorithm)}

        # 空特征处理
        if feature1 is None or feature2 is None:
            return 0.0, details

        # 根据特征类型和算法选择不同的计算方法
        try:
            if algorithm == SimilarityAlgorithm.JACCARD:
                return self._calculate_jaccard_similarity(feature1, feature2, feature_type, details)
            if algorithm == SimilarityAlgorithm.COSINE:
                return self._calculate_cosine_similarity(feature1, feature2, feature_type, details)
            if algorithm == SimilarityAlgorithm.LEVENSHTEIN:
                return self._calculate_levenshtein_similarity(
                    feature1, feature2, feature_type, details
                )
            if algorithm == SimilarityAlgorithm.N_GRAM:
                return self._calculate_ngram_similarity(feature1, feature2, feature_type, details)
            if algorithm == SimilarityAlgorithm.GRAPH_EDIT:
                return self._calculate_graph_edit_similarity(
                    feature1, feature2, feature_type, details
                )
            if algorithm == SimilarityAlgorithm.MINHASH:
                return self._calculate_minhash_similarity(feature1, feature2, feature_type, details)
            if algorithm == SimilarityAlgorithm.SIMHASH:
                return self._calculate_simhash_similarity(feature1, feature2, feature_type, details)
        except Exception as e:
            logger.error(f"计算相似度时出错 ({feature_type}, {algorithm}): {e}")
            return 0.0, details

        # 不支持的算法
        logger.warning(f"不支持的相似度算法: {algorithm}")
        return 0.0, details

    def _calculate_jaccard_similarity(
        self, feature1: Any, feature2: Any, feature_type: FeatureType, details: Dict[str, Any]
    ) -> Tuple[float, Dict[str, Any]]:
        """计算Jaccard相似度"""

        # 针对列表类型的特征
        if isinstance(feature1, list) and isinstance(feature2, list):
            set1 = set(feature1)
            set2 = set(feature2)

            if not set1 and not set2:
                return 1.0, details

            if not set1 or not set2:
                return 0.0, details

            intersection = len(set1.intersection(set2))
            union = len(set1.union(set2))

            if union == 0:
                return 0.0, details

            similarity = intersection / union

            details["set1_size"] = len(set1)
            details["set2_size"] = len(set2)
            details["intersection_size"] = intersection
            details["union_size"] = union

            return similarity, details

        # 针对字典类型的特征（如指令计数）
        if isinstance(feature1, dict) and isinstance(feature2, dict):
            keys1 = set(feature1.keys())
            keys2 = set(feature2.keys())

            if not keys1 and not keys2:
                return 1.0, details

            if not keys1 or not keys2:
                return 0.0, details

            # 计算键的Jaccard相似度
            intersection = len(keys1.intersection(keys2))
            union = len(keys1.union(keys2))

            if union == 0:
                return 0.0, details

            similarity = intersection / union

            details["keys1_size"] = len(keys1)
            details["keys2_size"] = len(keys2)
            details["intersection_size"] = intersection
            details["union_size"] = union

            return similarity, details

        # 针对图结构的特征（如控制流图）
        if (
            isinstance(feature1, dict)
            and isinstance(feature2, dict)
            and "nodes" in feature1
            and "nodes" in feature2
        ):
            nodes1 = set(node.get("id", "") for node in feature1.get("nodes", []))
            nodes2 = set(node.get("id", "") for node in feature2.get("nodes", []))

            if not nodes1 and not nodes2:
                return 1.0, details

            if not nodes1 or not nodes2:
                return 0.0, details

            # 节点的Jaccard相似度
            nodes_intersection = len(nodes1.intersection(nodes2))
            nodes_union = len(nodes1.union(nodes2))

            if nodes_union == 0:
                return 0.0, details

            node_similarity = nodes_intersection / nodes_union

            # 边的Jaccard相似度
            edges1 = set(
                (e.get("source", ""), e.get("target", "")) for e in feature1.get("edges", [])
            )
            edges2 = set(
                (e.get("source", ""), e.get("target", "")) for e in feature2.get("edges", [])
            )

            edge_similarity = 0.0
            if edges1 or edges2:
                edges_intersection = len(edges1.intersection(edges2))
                edges_union = len(edges1.union(edges2))

                if edges_union > 0:
                    edge_similarity = edges_intersection / edges_union

            # 综合相似度（节点和边的加权平均）
            similarity = 0.6 * node_similarity + 0.4 * edge_similarity

            details["nodes1_size"] = len(nodes1)
            details["nodes2_size"] = len(nodes2)
            details["nodes_intersection"] = nodes_intersection
            details["nodes_similarity"] = node_similarity
            details["edges1_size"] = len(edges1)
            details["edges2_size"] = len(edges2)
            details["edge_similarity"] = edge_similarity

            return similarity, details

        # 不支持的特征类型
        logger.warning(f"不支持用Jaccard计算的特征类型: {type(feature1)}, {type(feature2)}")
        return 0.0, details

    def _calculate_cosine_similarity(
        self, feature1: Any, feature2: Any, feature_type: FeatureType, details: Dict[str, Any]
    ) -> Tuple[float, Dict[str, Any]]:
        """计算余弦相似度"""

        # 对列表类型的特征，转换为频率向量
        if isinstance(feature1, list) and isinstance(feature2, list):
            # 构建词汇表
            vocabulary = sorted(set(feature1).union(set(feature2)))

            if not vocabulary:
                return 1.0, details

            # 构建频率向量
            vector1 = [feature1.count(term) for term in vocabulary]
            vector2 = [feature2.count(term) for term in vocabulary]

            # 计算余弦相似度
            dot_product = sum(a * b for a, b in zip(vector1, vector2))
            magnitude1 = sum(a * a for a in vector1) ** 0.5
            magnitude2 = sum(b * b for b in vector2) ** 0.5

            if magnitude1 == 0 or magnitude2 == 0:
                return 0.0, details

            similarity = dot_product / (magnitude1 * magnitude2)

            details["vector_size"] = len(vocabulary)
            details["magnitude1"] = magnitude1
            details["magnitude2"] = magnitude2

            return similarity, details

        # 对字典类型的特征（如指令计数）
        if isinstance(feature1, dict) and isinstance(feature2, dict):
            # 构建词汇表
            vocabulary = sorted(set(feature1.keys()).union(set(feature2.keys())))

            if not vocabulary:
                return 1.0, details

            # 构建频率向量
            vector1 = [feature1.get(term, 0) for term in vocabulary]
            vector2 = [feature2.get(term, 0) for term in vocabulary]

            # 计算余弦相似度
            dot_product = sum(a * b for a, b in zip(vector1, vector2))
            magnitude1 = sum(a * a for a in vector1) ** 0.5
            magnitude2 = sum(b * b for b in vector2) ** 0.5

            if magnitude1 == 0 or magnitude2 == 0:
                return 0.0, details

            similarity = dot_product / (magnitude1 * magnitude2)

            details["vector_size"] = len(vocabulary)
            details["magnitude1"] = magnitude1
            details["magnitude2"] = magnitude2

            return similarity, details

        # 不支持的特征类型
        logger.warning(f"不支持用余弦相似度计算的特征类型: {type(feature1)}, {type(feature2)}")
        return 0.0, details

    def _calculate_levenshtein_similarity(
        self, feature1: Any, feature2: Any, feature_type: FeatureType, details: Dict[str, Any]
    ) -> Tuple[float, Dict[str, Any]]:
        """计算Levenshtein编辑距离相似度"""

        # 对字符串特征
        if isinstance(feature1, str) and isinstance(feature2, str):
            if not feature1 and not feature2:
                return 1.0, details

            if not feature1 or not feature2:
                return 0.0, details

            # 计算Levenshtein距离
            distance = self._levenshtein_distance(feature1, feature2)

            # 转换为相似度
            max_len = max(len(feature1), len(feature2))
            if max_len == 0:
                return 1.0, details

            similarity = 1.0 - (distance / max_len)

            details["distance"] = distance
            details["max_len"] = max_len

            return similarity, details

        # 对列表特征，将列表转换为字符串
        if isinstance(feature1, list) and isinstance(feature2, list):
            if not feature1 and not feature2:
                return 1.0, details

            if not feature1 or not feature2:
                return 0.0, details

            # 转换为字符串
            str1 = " ".join(str(x) for x in feature1)
            str2 = " ".join(str(x) for x in feature2)

            # 计算Levenshtein距离
            distance = self._levenshtein_distance(str1, str2)

            # 转换为相似度
            max_len = max(len(str1), len(str2))
            if max_len == 0:
                return 1.0, details

            similarity = 1.0 - (distance / max_len)

            details["distance"] = distance
            details["max_len"] = max_len

            return similarity, details

        # 不支持的特征类型
        logger.warning(f"不支持用Levenshtein计算的特征类型: {type(feature1)}, {type(feature2)}")
        return 0.0, details

    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """计算Levenshtein编辑距离"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)

        if len(s2) == 0:
            return len(s1)

        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row

        return previous_row[-1]

    def _calculate_ngram_similarity(
        self,
        feature1: Any,
        feature2: Any,
        feature_type: FeatureType,
        details: Dict[str, Any],
        n: int = 3,
    ) -> Tuple[float, Dict[str, Any]]:
        """计算N-gram相似度"""

        # 对字符串特征
        if isinstance(feature1, str) and isinstance(feature2, str):
            if not feature1 and not feature2:
                return 1.0, details

            if not feature1 or not feature2:
                return 0.0, details

            # 生成n-gram
            ngrams1 = [feature1[i : i + n] for i in range(len(feature1) - n + 1)]
            ngrams2 = [feature2[i : i + n] for i in range(len(feature2) - n + 1)]

            if not ngrams1 or not ngrams2:
                return 0.0, details

            # 计算Jaccard相似度
            set1 = set(ngrams1)
            set2 = set(ngrams2)

            intersection = len(set1.intersection(set2))
            union = len(set1.union(set2))

            if union == 0:
                return 0.0, details

            similarity = intersection / union

            details["n"] = n
            details["ngrams1_count"] = len(ngrams1)
            details["ngrams2_count"] = len(ngrams2)
            details["intersection_size"] = intersection
            details["union_size"] = union

            return similarity, details

        # 对列表特征
        if isinstance(feature1, list) and isinstance(feature2, list):
            if not feature1 and not feature2:
                return 1.0, details

            if not feature1 or not feature2:
                return 0.0, details

            # 生成n-gram
            ngrams1 = [tuple(feature1[i : i + n]) for i in range(len(feature1) - n + 1)]
            ngrams2 = [tuple(feature2[i : i + n]) for i in range(len(feature2) - n + 1)]

            if not ngrams1 or not ngrams2:
                return 0.0, details

            # 计算Jaccard相似度
            set1 = set(ngrams1)
            set2 = set(ngrams2)

            intersection = len(set1.intersection(set2))
            union = len(set1.union(set2))

            if union == 0:
                return 0.0, details

            similarity = intersection / union

            details["n"] = n
            details["ngrams1_count"] = len(ngrams1)
            details["ngrams2_count"] = len(ngrams2)
            details["intersection_size"] = intersection
            details["union_size"] = union

            return similarity, details

        # 不支持的特征类型
        logger.warning(f"不支持用N-gram计算的特征类型: {type(feature1)}, {type(feature2)}")
        return 0.0, details

    def _calculate_graph_edit_similarity(
        self, feature1: Any, feature2: Any, feature_type: FeatureType, details: Dict[str, Any]
    ) -> Tuple[float, Dict[str, Any]]:
        """计算图编辑距离相似度（简化版）"""

        # 只对控制流图类型的特征
        if (
            isinstance(feature1, dict)
            and isinstance(feature2, dict)
            and "nodes" in feature1
            and "nodes" in feature2
            and "edges" in feature1
            and "edges" in feature2
        ):
            nodes1 = feature1.get("nodes", [])
            nodes2 = feature2.get("nodes", [])
            edges1 = feature1.get("edges", [])
            edges2 = feature2.get("edges", [])

            if not nodes1 and not nodes2:
                return 1.0, details

            if not nodes1 or not nodes2:
                return 0.0, details

            # 简化的图编辑距离计算
            # 1. 节点操作代价（添加/删除）
            node_ops = abs(len(nodes1) - len(nodes2))

            # 2. 边操作代价（添加/删除）
            edge_ops = abs(len(edges1) - len(edges2))

            # 3. 计算总代价
            total_ops = node_ops + edge_ops

            # 4. 转换为相似度
            max_ops = max(len(nodes1) + len(nodes2), len(edges1) + len(edges2))
            if max_ops == 0:
                return 1.0, details

            similarity = 1.0 - (total_ops / max_ops)

            details["node_ops"] = node_ops
            details["edge_ops"] = edge_ops
            details["total_ops"] = total_ops
            details["max_ops"] = max_ops
            details["nodes1_count"] = len(nodes1)
            details["nodes2_count"] = len(nodes2)
            details["edges1_count"] = len(edges1)
            details["edges2_count"] = len(edges2)

            return similarity, details

        # 不支持的特征类型
        logger.warning(f"不支持用图编辑距离计算的特征类型: {type(feature1)}, {type(feature2)}")
        return 0.0, details

    def _calculate_minhash_similarity(
        self,
        feature1: Any,
        feature2: Any,
        feature_type: FeatureType,
        details: Dict[str, Any],
        num_perms: int = 128,
    ) -> Tuple[float, Dict[str, Any]]:
        """计算MinHash相似度（简化版）"""

        # 针对列表类型的特征
        if isinstance(feature1, list) and isinstance(feature2, list):
            if not feature1 and not feature2:
                return 1.0, details

            if not feature1 or not feature2:
                return 0.0, details

            # 简化的MinHash实现，使用固定的哈希函数
            def hash_func(x: Any, seed: int) -> int:
                """简单的哈希函数"""
                return hash(str(x) + str(seed)) % 2**32

            # 对每个特征计算MinHash
            def calculate_minhash(feature: List[Any]) -> List[int]:
                minhash = [float("inf")] * num_perms
                for item in feature:
                    for i in range(num_perms):
                        h = hash_func(item, i)
                        minhash[i] = min(minhash[i], h)
                return minhash

            minhash1 = calculate_minhash(feature1)
            minhash2 = calculate_minhash(feature2)

            # 计算相似度
            matches = sum(1 for a, b in zip(minhash1, minhash2) if a == b)
            similarity = matches / num_perms

            details["num_perms"] = num_perms
            details["matches"] = matches
            details["feature1_size"] = len(feature1)
            details["feature2_size"] = len(feature2)

            return similarity, details

        # 针对字典类型的特征，将键值对转换为列表
        if isinstance(feature1, dict) and isinstance(feature2, dict):
            list1 = [(k, v) for k, v in feature1.items()]
            list2 = [(k, v) for k, v in feature2.items()]

            return self._calculate_minhash_similarity(
                list1, list2, feature_type, details, num_perms
            )

        # 不支持的特征类型
        logger.warning(f"不支持用MinHash计算的特征类型: {type(feature1)}, {type(feature2)}")
        return 0.0, details

    def _calculate_simhash_similarity(
        self, feature1: Any, feature2: Any, feature_type: FeatureType, details: Dict[str, Any]
    ) -> Tuple[float, Dict[str, Any]]:
        """计算SimHash相似度（简化版）"""

        # 针对列表类型的特征
        if isinstance(feature1, list) and isinstance(feature2, list):
            if not feature1 and not feature2:
                return 1.0, details

            if not feature1 or not feature2:
                return 0.0, details

            # 简化的SimHash实现
            def calculate_simhash(feature: List[Any], bits: int = 64) -> int:
                # 初始化向量
                v = [0] * bits

                # 对每个特征计算哈希值并更新向量
                for item in feature:
                    h = hash(str(item)) % (2**bits)
                    for i in range(bits):
                        bit = (h >> i) & 1
                        v[i] += 1 if bit else -1

                # 生成最终的哈希值
                simhash = 0
                for i in range(bits):
                    if v[i] > 0:
                        simhash |= 1 << i

                return simhash

            # 计算汉明距离
            def hamming_distance(hash1: int, hash2: int, bits: int = 64) -> int:
                xor = hash1 ^ hash2
                return bin(xor).count("1")

            # 计算SimHash值
            simhash1 = calculate_simhash(feature1)
            simhash2 = calculate_simhash(feature2)

            # 计算汉明距离
            distance = hamming_distance(simhash1, simhash2)

            # 转换为相似度
            similarity = 1.0 - (distance / 64.0)

            details["simhash1"] = hex(simhash1)
            details["simhash2"] = hex(simhash2)
            details["hamming_distance"] = distance

            return similarity, details

        # 针对字典类型的特征，将键值对转换为列表
        if isinstance(feature1, dict) and isinstance(feature2, dict):
            list1 = [(k, v) for k, v in feature1.items()]
            list2 = [(k, v) for k, v in feature2.items()]

            return self._calculate_simhash_similarity(list1, list2, feature_type, details)

        # 不支持的特征类型
        logger.warning(f"不支持用SimHash计算的特征类型: {type(feature1)}, {type(feature2)}")
        return 0.0, details

    def batch_compare_functions(
        self,
        funcs1: List[Union[FunctionInfo, Tuple[str, str]]],
        funcs2: List[Union[FunctionInfo, Tuple[str, str]]],
        algorithms: Optional[List[SimilarityAlgorithm]] = None,
        feature_types: Optional[List[FeatureType]] = None,
        weights: Optional[Dict[str, float]] = None,
        options: Optional[Dict[str, Any]] = None,
        threshold: float = 0.0,
        top_k: Optional[int] = None,
        parallel: bool = True,
    ) -> List[FunctionSimilarityResult]:
        """
        批量比较函数相似度

        Args:
            funcs1: 第一组函数
            funcs2: 第二组函数
            algorithms: 相似度算法列表
            feature_types: 特征类型列表
            weights: 各特征权重
            options: 额外选项
            threshold: 相似度阈值，只返回大于该值的结果
            top_k: 返回前k个最相似的结果
            parallel: 是否并行处理

        Returns:
            相似度结果列表
        """
        options = options or {}

        all_results = []

        if parallel and self.max_workers > 1:
            # 并行处理
            futures = []
            for func1 in funcs1:
                for func2 in funcs2:
                    future = self._executor.submit(
                        self.compare_functions,
                        func1,
                        func2,
                        algorithms,
                        feature_types,
                        weights,
                        options,
                    )
                    futures.append(future)

            # 收集结果
            for future in futures:
                try:
                    result = future.result()

                    # 只保留相似度超过阈值的结果
                    if result.composite_score >= threshold:
                        all_results.append(result)
                except Exception as e:
                    logger.error(f"批量比较函数时出错: {e}")
        else:
            # 串行处理
            for func1 in funcs1:
                for func2 in funcs2:
                    try:
                        result = self.compare_functions(
                            func1, func2, algorithms, feature_types, weights, options
                        )

                        # 只保留相似度超过阈值的结果
                        if result.composite_score >= threshold:
                            all_results.append(result)
                    except Exception as e:
                        logger.error(f"批量比较函数时出错: {e}")

        # 按相似度排序
        all_results.sort(key=lambda x: x.composite_score, reverse=True)

        # 只返回前K个结果
        if top_k and top_k > 0:
            return all_results[:top_k]

        return all_results

    def find_similar_functions(
        self,
        target_func: Union[FunctionInfo, Tuple[str, str]],
        binary_paths: List[str],
        algorithms: Optional[List[SimilarityAlgorithm]] = None,
        feature_types: Optional[List[FeatureType]] = None,
        weights: Optional[Dict[str, float]] = None,
        options: Optional[Dict[str, Any]] = None,
        threshold: float = 0.7,
        top_k: int = 10,
        max_funcs_per_binary: Optional[int] = None,
    ) -> List[FunctionSimilarityResult]:
        """
        在多个二进制文件中查找与目标函数相似的函数

        Args:
            target_func: 目标函数
            binary_paths: 二进制文件路径列表
            algorithms: 相似度算法列表
            feature_types: 特征类型列表
            weights: 各特征权重
            options: 额外选项
            threshold: 相似度阈值，只返回大于该值的结果
            top_k: 返回前k个最相似的结果
            max_funcs_per_binary: 每个二进制文件最多处理的函数数量

        Returns:
            相似度结果列表
        """
        options = options or {}

        # 获取目标函数信息
        target_function_info = self._get_function_info(target_func, options)
        if not target_function_info:
            logger.error(f"无法获取目标函数信息: {target_func}")
            return []

        all_results = []

        # 遍历每个二进制文件
        for binary_path in binary_paths:
            if not os.path.exists(binary_path):
                logger.warning(f"文件不存在: {binary_path}")
                continue

            # 获取函数列表
            functions = self._get_binary_functions(binary_path, max_funcs_per_binary)

            # 比较每个函数
            for function_name in functions:
                try:
                    # 创建函数信息
                    func_info = (binary_path, function_name)

                    # 比较相似度
                    result = self.compare_functions(
                        target_function_info, func_info, algorithms, feature_types, weights, options
                    )

                    # 只保留相似度超过阈值的结果
                    if result.composite_score >= threshold:
                        all_results.append(result)
                except Exception as e:
                    logger.error(f"比较函数 {function_name} 时出错: {e}")

        # 按相似度排序
        all_results.sort(key=lambda x: x.composite_score, reverse=True)

        # 只返回前K个结果
        if top_k and top_k > 0:
            return all_results[:top_k]

        return all_results

    def _get_binary_functions(
        self, binary_path: str, max_functions: Optional[int] = None
    ) -> List[str]:
        """获取二进制文件中的函数列表"""
        # 使用反汇编器获取函数列表
        result = self.disassembly_collector.collect_disassembly(binary_path)

        functions = []
        if result.get("success", False):
            functions = [func.get("name", "") for func in result.get("functions", [])]
            functions = [f for f in functions if f]  # 过滤空函数名

            # 限制函数数量
            if max_functions and len(functions) > max_functions:
                functions = functions[:max_functions]

        return functions

    def save_result(self, result: FunctionSimilarityResult, file_path: Optional[str] = None) -> str:
        """
        保存相似度结果

        Args:
            result: 相似度结果
            file_path: 文件路径，如果不指定则自动生成

        Returns:
            保存的文件路径
        """
        if not file_path:
            # 生成文件名
            timestamp = int(time.time())
            func1_name = result.function1.name
            func2_name = result.function2.name
            file_name = f"{func1_name}_vs_{func2_name}_{timestamp}.json"
            file_path = str(self.output_dir / "results" / file_name)

        # 确保目录存在
        os.makedirs(os.path.dirname(file_path), exist_ok=True)

        # 转换为字典
        data = result.to_dict()

        # 保存
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

        return file_path

    def load_result(self, file_path: str) -> Optional[FunctionSimilarityResult]:
        """
        加载相似度结果

        Args:
            file_path: 文件路径

        Returns:
            相似度结果对象
        """
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return None

        try:
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)

            # 创建函数信息
            function1 = FunctionInfo(
                name=data["function1"]["name"],
                binary_path=data["function1"]["binary_path"],
                address=data["function1"]["address"],
            )

            function2 = FunctionInfo(
                name=data["function2"]["name"],
                binary_path=data["function2"]["binary_path"],
                address=data["function2"]["address"],
            )

            # 创建相似度结果
            result = FunctionSimilarityResult(function1, function2)

            # 设置相似度
            result.similarities = data.get("similarities", {})
            result.composite_score = data.get("composite_score", 0.0)
            result.duration = data.get("duration", 0.0)

            return result
        except Exception as e:
            logger.error(f"加载相似度结果失败: {e}")
            return None

    def clear_cache(self) -> bool:
        """清除所有缓存"""
        # 清除内部缓存
        self._function_cache.clear()

        # 清除工具缓存
        decompiler_cache_success = self.decompiler_factory.clear_cache()
        disassembly_cache_success = self.disassembly_collector.clear_cache()

        return decompiler_cache_success and disassembly_cache_success

    def shutdown(self) -> None:
        """关闭分析器，释放资源"""
        # 保存缓存
        if self.enable_cache:
            self.decompiler_factory.shutdown()
            self.disassembly_collector.shutdown()

        # 关闭线程池
        self._executor.shutdown()
        logger.info("函数相似度分析器已关闭")

    def __del__(self) -> None:
        """析构函数，确保资源释放"""
        try:
            self.shutdown()
        except Exception:
            pass


# 导出
__all__ = [
    "FunctionSimilarityAnalyzer",
    "FunctionInfo",
    "FunctionSimilarityResult",
    "SimilarityAlgorithm",
    "FeatureType",
]
