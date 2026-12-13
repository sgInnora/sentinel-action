#!/usr/bin/env python3
"""
增强版二进制差异分析器

提供扩展的二进制文件差异分析功能，支持更多二进制格式，增强的补丁分析能力，
更丰富的可视化选项，以及与其他分析工具的集成。
"""

import concurrent.futures
import difflib
import hashlib
import json
import logging
import os
import re
import sqlite3
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from ..function_similarity import (
    FeatureType,
    FunctionInfo,
    FunctionSimilarityAnalyzer,
    SimilarityAlgorithm,
)

# 导入自定义组件
from ..utils.decompiler_factory import DecompilerFactory, DecompilerType
from ..utils.enhanced_disassembly_collector import DisassemblyTool, EnhancedDisassemblyCollector
from ..utils.enhanced_file_type_detector import EnhancedFileTypeDetector

# 从原始模块导入基础类
from .binary_differ import (
    BinaryDiff,
    BinaryDiffer,
    DiffType,
    FunctionDiff,
    cfg_dict_to_digraph,
    cfg_graph_similarity,
)


# 导入可视化工具
try:
    from ..visualization.visualization_engine import (
        VisualizationEngine,
        VisualizationTheme,
        VisualizationType,
    )

    VISUALIZATION_AVAILABLE = True
except ImportError:
    VISUALIZATION_AVAILABLE = False

# 配置日志
logger = logging.getLogger("binary_analyzer.enhanced_binary_differ")


class LogicChangeType(Enum):
    """逻辑变更类型枚举"""

    UNKNOWN = auto()  # 未知变更
    CONDITION_CHANGE = auto()  # 条件判断变更
    ERROR_HANDLING = auto()  # 错误处理变更
    BOUNDS_CHECK = auto()  # 边界检查变更
    API_CHANGE = auto()  # API调用变更
    DATA_VALIDATION = auto()  # 数据验证变更
    AUTHENTICATION = auto()  # 认证/授权变更
    ENCRYPTION = auto()  # 加密/解密变更
    RESOURCE_MANAGEMENT = auto()  # 资源管理变更
    PERFORMANCE = auto()  # 性能优化变更

    def __str__(self) -> Any:
        return self.name.lower()


class EnhancedFunctionDiff(FunctionDiff):
    """增强的函数差异类"""

    def __init__(
        self,
        function1: Optional[FunctionInfo] = None,
        function2: Optional[FunctionInfo] = None,
        diff_type: DiffType = DiffType.UNCHANGED,
        similarity: float = 1.0,
        details: Optional[Dict[str, Any]] = None,
        xrefs1: Optional[List[str]] = None,
        xrefs2: Optional[List[str]] = None,
        logic_change_type: Optional[LogicChangeType] = None,
    ):
        """
        初始化增强函数差异

        Args:
            function1: 原始函数
            function2: 新函数
            diff_type: 差异类型
            similarity: 相似度分数
            details: 详细信息
            xrefs1: 函数1的交叉引用
            xrefs2: 函数2的交叉引用
            logic_change_type: 逻辑变更类型
        """
        super().__init__(function1, function2, diff_type, similarity, details)

        self.xrefs1 = xrefs1 or []
        self.xrefs2 = xrefs2 or []
        self.logic_change_type = logic_change_type or LogicChangeType.UNKNOWN

        # 计算额外的差异信息
        if function1 and function2 and self.diff_type in [DiffType.MODIFIED, DiffType.RENAMED]:
            # 分析控制流变更
            self.analyze_control_flow_changes()

            # 分析API调用变更
            self.analyze_api_call_changes()

            # 推断逻辑变更类型
            self.infer_logic_change_type()

    def analyze_control_flow_changes(self) -> None:
        """分析控制流变更"""
        # 确保有控制流信息
        if not hasattr(self.function1, "get_feature") or not hasattr(self.function2, "get_feature"):
            return

        try:
            # 获取控制流特征
            cfg1 = self.function1.get_feature(FeatureType.CONTROL_FLOW)
            cfg2 = self.function2.get_feature(FeatureType.CONTROL_FLOW)

            if not isinstance(cfg1, dict) or not isinstance(cfg2, dict):
                return

            if (
                "nodes" not in cfg1
                or "edges" not in cfg1
                or "nodes" not in cfg2
                or "edges" not in cfg2
            ):
                return

            # 计算基本块变更
            blocks1 = set(node["id"] for node in cfg1["nodes"])
            blocks2 = set(node["id"] for node in cfg2["nodes"])

            added_blocks = blocks2 - blocks1
            removed_blocks = blocks1 - blocks2
            common_blocks = blocks1.intersection(blocks2)

            # 计算边变更
            edges1 = set((e["source"], e["target"]) for e in cfg1["edges"])
            edges2 = set((e["source"], e["target"]) for e in cfg2["edges"])

            added_edges = edges2 - edges1
            removed_edges = edges1 - edges2
            common_edges = edges1.intersection(edges2)

            # 保存控制流变更信息
            self.control_flow_changes = {
                "blocks": {
                    "added": list(added_blocks),
                    "removed": list(removed_blocks),
                    "common": list(common_blocks),
                    "total_blocks1": len(blocks1),
                    "total_blocks2": len(blocks2),
                },
                "edges": {
                    "added": [(s, t) for s, t in added_edges],
                    "removed": [(s, t) for s, t in removed_edges],
                    "common": [(s, t) for s, t in common_edges],
                    "total_edges1": len(edges1),
                    "total_edges2": len(edges2),
                },
            }

            # G07: 用 WL 图核计算 CFG 同构感知相似度 (优先用 get_feature 的
            # 规范化 CFG, 比 __init__ 里的 raw func.cfg 更准)
            g1 = cfg_dict_to_digraph(cfg1)
            g2 = cfg_dict_to_digraph(cfg2)
            self.cfg_similarity = cfg_graph_similarity(g1, g2)
            self.control_flow_changes["cfg_similarity"] = self.cfg_similarity
        except Exception as e:
            logger.warning(f"分析控制流变更时出错: {e}")
            self.control_flow_changes = {}

    def analyze_api_call_changes(self) -> None:
        """分析API调用变更"""
        try:
            # 获取API调用
            api_calls1 = set(self.function1.get_feature(FeatureType.API_CALLS) or [])
            api_calls2 = set(self.function2.get_feature(FeatureType.API_CALLS) or [])

            added_calls = api_calls2 - api_calls1
            removed_calls = api_calls1 - api_calls2
            common_calls = api_calls1.intersection(api_calls2)

            # 保存API调用变更信息
            self.api_call_changes = {
                "added": list(added_calls),
                "removed": list(removed_calls),
                "common": list(common_calls),
                "total_calls1": len(api_calls1),
                "total_calls2": len(api_calls2),
            }
        except Exception as e:
            logger.warning(f"分析API调用变更时出错: {e}")
            self.api_call_changes = {}

    def infer_logic_change_type(self) -> None:
        """推断逻辑变更类型"""
        # 默认为未知类型
        self.logic_change_type = LogicChangeType.UNKNOWN

        # 如果没有代码差异，无法推断
        if (
            not hasattr(self, "code_diff")
            or not self.code_diff
            or "diff_text" not in self.code_diff
        ):
            return

        diff_text = self.code_diff["diff_text"].lower()

        # 构建逻辑变更类型的特征模式
        patterns = {
            LogicChangeType.CONDITION_CHANGE: [
                r"if\s*\(",
                r"else\s*{",
                r"switch\s*\(",
                r"case\s+",
                r"while\s*\(",
                r"for\s*\(",
                r"return\s+\w+",
                r"comparison",
                r"condition",
            ],
            LogicChangeType.ERROR_HANDLING: [
                r"try\s*{",
                r"catch\s*\(",
                r"exception",
                r"throw\s+",
                r"error",
                r"handle",
                r"retry",
                r"recover",
                r"fallback",
            ],
            LogicChangeType.BOUNDS_CHECK: [
                r"bounds",
                r"check",
                r"validate",
                r"size",
                r"length",
                r"overflow",
                r"underflow",
                r"\<\s*sizeof",
                r"\>\s*sizeof",
                r"range",
            ],
            LogicChangeType.API_CHANGE: [
                r"api",
                r"function call",
                r"method call",
                r"invoke",
                r"call\s+",
            ],
            LogicChangeType.DATA_VALIDATION: [
                r"validate",
                r"sanitize",
                r"filter",
                r"escape",
                r"input",
                r"output",
                r"data",
                r"parameter",
            ],
            LogicChangeType.AUTHENTICATION: [
                r"auth",
                r"login",
                r"permission",
                r"access",
                r"token",
                r"credential",
                r"password",
                r"privilege",
            ],
            LogicChangeType.ENCRYPTION: [
                r"crypt",
                r"hash",
                r"salt",
                r"random",
                r"key",
                r"iv",
                r"secure",
                r"certificate",
                r"tls",
                r"ssl",
            ],
            LogicChangeType.RESOURCE_MANAGEMENT: [
                r"alloc",
                r"malloc",
                r"free",
                r"delete",
                r"close",
                r"open",
                r"handle",
                r"resource",
                r"leak",
            ],
            LogicChangeType.PERFORMANCE: [
                r"optim",
                r"performance",
                r"speed",
                r"cache",
                r"buffer",
                r"async",
                r"parallel",
                r"concurrent",
            ],
        }

        # 计算每种类型的匹配次数
        match_counts = {}
        for change_type, patterns_list in patterns.items():
            count = 0
            for pattern in patterns_list:
                count += len(re.findall(pattern, diff_text))
            match_counts[change_type] = count

        # 根据匹配次数推断变更类型
        if any(match_counts.values()):
            self.logic_change_type = max(match_counts.items(), key=lambda x: x[1])[0]

        # 添加到详细信息
        self.details["logic_change_type"] = str(self.logic_change_type)
        self.details["logic_change_patterns"] = {str(k): v for k, v in match_counts.items()}

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        result = super().to_dict()

        # 添加额外信息
        result["xrefs1"] = self.xrefs1
        result["xrefs2"] = self.xrefs2
        result["logic_change_type"] = str(self.logic_change_type)

        # 添加控制流和API调用变更信息
        if hasattr(self, "control_flow_changes"):
            result["control_flow_changes"] = self.control_flow_changes

        if hasattr(self, "api_call_changes"):
            result["api_call_changes"] = self.api_call_changes

        return result


class EnhancedBinaryDiff(BinaryDiff):
    """增强的二进制差异类"""

    def __init__(
        self,
        binary1_path: str,
        binary2_path: str,
        functions_diff: Optional[Dict[str, Union[FunctionDiff, EnhancedFunctionDiff]]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        symbols_diff: Optional[Dict[str, Any]] = None,
        sections_diff: Optional[Dict[str, Any]] = None,
        strings_diff: Optional[Dict[str, Any]] = None,
        imports_diff: Optional[Dict[str, Any]] = None,
        exports_diff: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化增强二进制差异

        Args:
            binary1_path: 原始二进制文件路径
            binary2_path: 新二进制文件路径
            functions_diff: 函数差异字典
            metadata: 元数据
            symbols_diff: 符号差异
            sections_diff: 节差异
            strings_diff: 字符串差异
            imports_diff: 导入差异
            exports_diff: 导出差异
        """
        super().__init__(binary1_path, binary2_path, functions_diff, metadata)

        self.symbols_diff = symbols_diff or {}
        self.sections_diff = sections_diff or {}
        self.strings_diff = strings_diff or {}
        self.imports_diff = imports_diff or {}
        self.exports_diff = exports_diff or {}

        # 扩展统计信息
        self.enhanced_stats = self._compute_enhanced_stats()

        # 逻辑变更统计
        self.logic_change_stats = self._compute_logic_change_stats()

    def _compute_enhanced_stats(self) -> Dict[str, Any]:
        """计算增强的统计信息"""
        stats = {
            "symbols": {
                "added": len(self.symbols_diff.get("added", [])),
                "removed": len(self.symbols_diff.get("removed", [])),
                "modified": len(self.symbols_diff.get("modified", [])),
            },
            "sections": {
                "added": len(self.sections_diff.get("added", [])),
                "removed": len(self.sections_diff.get("removed", [])),
                "modified": len(self.sections_diff.get("modified", [])),
            },
            "strings": {
                "added": len(self.strings_diff.get("added", [])),
                "removed": len(self.strings_diff.get("removed", [])),
            },
            "imports": {
                "added": len(self.imports_diff.get("added", [])),
                "removed": len(self.imports_diff.get("removed", [])),
            },
            "exports": {
                "added": len(self.exports_diff.get("added", [])),
                "removed": len(self.exports_diff.get("removed", [])),
            },
            "cross_references": {"added": 0, "removed": 0},
        }

        # 统计交叉引用变更
        for func_name, func_diff in self.functions_diff.items():
            if isinstance(func_diff, EnhancedFunctionDiff):
                added_xrefs = set(func_diff.xrefs2) - set(func_diff.xrefs1)
                removed_xrefs = set(func_diff.xrefs1) - set(func_diff.xrefs2)

                stats["cross_references"]["added"] += len(added_xrefs)
                stats["cross_references"]["removed"] += len(removed_xrefs)

        return stats

    def _compute_logic_change_stats(self) -> Dict[str, int]:
        """计算逻辑变更统计"""
        logic_changes = Counter()

        for func_name, func_diff in self.functions_diff.items():
            if (
                isinstance(func_diff, EnhancedFunctionDiff)
                and func_diff.logic_change_type != LogicChangeType.UNKNOWN
            ):
                logic_changes[str(func_diff.logic_change_type)] += 1

        return dict(logic_changes)

    def to_dict(self, include_diffs: bool = True) -> Dict[str, Any]:
        """扩展的字典表示"""
        result = super().to_dict(include_diffs)

        # 添加额外信息
        result["enhanced_stats"] = self.enhanced_stats
        result["logic_change_stats"] = self.logic_change_stats

        # 添加额外的差异信息
        if include_diffs:
            result["symbols_diff"] = self.symbols_diff
            result["sections_diff"] = self.sections_diff
            result["strings_diff"] = self.strings_diff
            result["imports_diff"] = self.imports_diff
            result["exports_diff"] = self.exports_diff

        return result

    @classmethod
    def from_basic_diff(cls, basic_diff: BinaryDiff, **extra_diffs: Any) -> "EnhancedBinaryDiff":
        """从基本差异对象创建增强差异对象"""
        return cls(
            binary1_path=basic_diff.binary1_path,
            binary2_path=basic_diff.binary2_path,
            functions_diff=basic_diff.functions_diff,
            metadata=basic_diff.metadata,
            **extra_diffs,
        )


class EnhancedBinaryDiffer(BinaryDiffer):
    """增强的二进制差异分析器"""

    def __init__(
        self,
        output_dir: str = "binary_diff_output",
        cache_dir: str = "binary_diff_cache",
        db_path: Optional[str] = None,
        max_workers: int = 4,
        enable_cache: bool = True,
        similarity_threshold: float = 0.8,
    ):
        """
        初始化增强二进制差异分析器

        Args:
            output_dir: 输出目录
            cache_dir: 缓存目录
            db_path: 数据库路径
            max_workers: 最大工作线程数
            enable_cache: 是否启用缓存
            similarity_threshold: 相似度阈值，用于判断函数是否相同
        """
        super().__init__(
            output_dir=output_dir,
            cache_dir=cache_dir,
            max_workers=max_workers,
            enable_cache=enable_cache,
            similarity_threshold=similarity_threshold,
        )

        # 初始化可视化引擎
        if VISUALIZATION_AVAILABLE:
            self.viz_engine = VisualizationEngine(
                output_dir=str(self.output_dir / "visualizations"),
                default_theme=VisualizationTheme.DARK,
            )

        # 初始化数据库
        self.db_path = db_path or os.path.join(str(self.cache_dir), "binary_diff.db")
        self._init_database()

        logger.info(f"增强二进制差异分析器初始化完成: 工作线程={max_workers}")

    def _init_database(self) -> None:
        """初始化数据库"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # 创建函数差异表
            cursor.execute(
                """
            CREATE TABLE IF NOT EXISTS function_diffs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                binary1_path TEXT,
                binary2_path TEXT,
                function_name TEXT,
                diff_type TEXT,
                similarity REAL,
                details TEXT,
                timestamp INTEGER,
                UNIQUE(binary1_path, binary2_path, function_name)
            )
            """
            )

            # 创建二进制差异表
            cursor.execute(
                """
            CREATE TABLE IF NOT EXISTS binary_diffs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                binary1_path TEXT,
                binary2_path TEXT,
                metadata TEXT,
                stats TEXT,
                enhanced_stats TEXT,
                logic_change_stats TEXT,
                timestamp INTEGER,
                UNIQUE(binary1_path, binary2_path)
            )
            """
            )

            conn.commit()
            conn.close()
        except Exception as e:
            logger.warning(f"初始化数据库时出错: {e}")

    def _save_to_database(self, binary_diff: EnhancedBinaryDiff) -> None:
        """保存差异结果到数据库"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # 保存二进制差异
            binary_data = {
                "binary1_path": binary_diff.binary1_path,
                "binary2_path": binary_diff.binary2_path,
                "metadata": json.dumps(binary_diff.metadata),
                "stats": json.dumps(binary_diff.stats),
                "enhanced_stats": json.dumps(binary_diff.enhanced_stats),
                "logic_change_stats": json.dumps(binary_diff.logic_change_stats),
                "timestamp": int(time.time()),
            }

            cursor.execute(
                """
            INSERT OR REPLACE INTO binary_diffs
            (binary1_path, binary2_path, metadata, stats, enhanced_stats, logic_change_stats, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
                (
                    binary_data["binary1_path"],
                    binary_data["binary2_path"],
                    binary_data["metadata"],
                    binary_data["stats"],
                    binary_data["enhanced_stats"],
                    binary_data["logic_change_stats"],
                    binary_data["timestamp"],
                ),
            )

            # 保存函数差异
            for func_name, func_diff in binary_diff.functions_diff.items():
                func_data = {
                    "binary1_path": binary_diff.binary1_path,
                    "binary2_path": binary_diff.binary2_path,
                    "function_name": func_name,
                    "diff_type": str(func_diff.diff_type),
                    "similarity": func_diff.similarity,
                    "details": json.dumps(func_diff.details),
                    "timestamp": int(time.time()),
                }

                cursor.execute(
                    """
                INSERT OR REPLACE INTO function_diffs
                (binary1_path, binary2_path, function_name, diff_type, similarity, details, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        func_data["binary1_path"],
                        func_data["binary2_path"],
                        func_data["function_name"],
                        func_data["diff_type"],
                        func_data["similarity"],
                        func_data["details"],
                        func_data["timestamp"],
                    ),
                )

            conn.commit()
            conn.close()
        except Exception as e:
            logger.warning(f"保存到数据库时出错: {e}")

    def diff_binaries(
        self, binary1_path: str, binary2_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Optional[EnhancedBinaryDiff]:
        """
        比较两个二进制文件的差异

        Args:
            binary1_path: 原始二进制文件路径
            binary2_path: 新二进制文件路径
            options: 选项

        Returns:
            增强的二进制差异对象
        """
        options = options or {}

        # 执行基本的差异分析
        basic_diff = super().diff_binaries(binary1_path, binary2_path, options)

        if not basic_diff:
            return None

        # 提取额外的差异信息
        symbols_diff = self._extract_symbols_diff(binary1_path, binary2_path)
        sections_diff = self._extract_sections_diff(binary1_path, binary2_path)
        strings_diff = self._extract_strings_diff(binary1_path, binary2_path)
        imports_diff = self._extract_imports_diff(binary1_path, binary2_path)
        exports_diff = self._extract_exports_diff(binary1_path, binary2_path)

        # 增强函数差异
        enhanced_functions_diff = {}
        for func_name, func_diff in basic_diff.functions_diff.items():
            # 获取交叉引用
            xrefs1 = self._get_xrefs(binary1_path, func_name)
            xrefs2 = self._get_xrefs(binary2_path, func_name)

            # 创建增强的函数差异
            enhanced_func_diff = EnhancedFunctionDiff(
                function1=func_diff.function1,
                function2=func_diff.function2,
                diff_type=func_diff.diff_type,
                similarity=func_diff.similarity,
                details=func_diff.details,
                xrefs1=xrefs1,
                xrefs2=xrefs2,
            )

            enhanced_functions_diff[func_name] = enhanced_func_diff

        # 创建增强的二进制差异
        enhanced_diff = EnhancedBinaryDiff(
            binary1_path=binary1_path,
            binary2_path=binary2_path,
            functions_diff=enhanced_functions_diff,
            metadata=basic_diff.metadata,
            symbols_diff=symbols_diff,
            sections_diff=sections_diff,
            strings_diff=strings_diff,
            imports_diff=imports_diff,
            exports_diff=exports_diff,
        )

        # 保存到数据库
        self._save_to_database(enhanced_diff)

        # 保存结果
        timestamp = int(time.time())
        output_path = (
            self.output_dir
            / f"enhanced_diff_{os.path.basename(binary1_path)}_{os.path.basename(binary2_path)}_{timestamp}.json"
        )

        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(enhanced_diff.to_dict(), f, indent=2)

            logger.info(f"增强二进制差异分析结果已保存到: {output_path}")
        except Exception as e:
            logger.error(f"保存增强差异结果失败: {e}")

        return enhanced_diff

    def _extract_symbols_diff(
        self, binary1_path: str, binary2_path: str
    ) -> Dict[str, List[Dict[str, Any]]]:
        """提取符号差异"""
        symbols1 = self._get_symbols(binary1_path)
        symbols2 = self._get_symbols(binary2_path)

        # 计算差异
        symbol_names1 = set(s["name"] for s in symbols1)
        symbol_names2 = set(s["name"] for s in symbols2)

        added = symbol_names2 - symbol_names1
        removed = symbol_names1 - symbol_names2
        common = symbol_names1.intersection(symbol_names2)

        # 构建差异结果
        result = {
            "added": [s for s in symbols2 if s["name"] in added],
            "removed": [s for s in symbols1 if s["name"] in removed],
            "modified": [],
        }

        # 检查修改的符号
        for name in common:
            symbol1 = next(s for s in symbols1 if s["name"] == name)
            symbol2 = next(s for s in symbols2 if s["name"] == name)

            if symbol1["type"] != symbol2["type"] or symbol1["value"] != symbol2["value"]:
                result["modified"].append({"name": name, "from": symbol1, "to": symbol2})

        return result

    def _extract_sections_diff(
        self, binary1_path: str, binary2_path: str
    ) -> Dict[str, List[Dict[str, Any]]]:
        """提取节差异"""
        sections1 = self._get_sections(binary1_path)
        sections2 = self._get_sections(binary2_path)

        # 计算差异
        section_names1 = set(s["name"] for s in sections1)
        section_names2 = set(s["name"] for s in sections2)

        added = section_names2 - section_names1
        removed = section_names1 - section_names2
        common = section_names1.intersection(section_names2)

        # 构建差异结果
        result = {
            "added": [s for s in sections2 if s["name"] in added],
            "removed": [s for s in sections1 if s["name"] in removed],
            "modified": [],
        }

        # 检查修改的节
        for name in common:
            section1 = next(s for s in sections1 if s["name"] == name)
            section2 = next(s for s in sections2 if s["name"] == name)

            if section1["size"] != section2["size"] or section1["vaddr"] != section2["vaddr"]:
                result["modified"].append({"name": name, "from": section1, "to": section2})

        return result

    def _extract_strings_diff(self, binary1_path: str, binary2_path: str) -> Dict[str, List[str]]:
        """提取字符串差异"""
        strings1 = self._get_strings(binary1_path)
        strings2 = self._get_strings(binary2_path)

        # 计算差异
        added = strings2 - strings1
        removed = strings1 - strings2

        return {"added": list(added), "removed": list(removed)}

    def _extract_imports_diff(
        self, binary1_path: str, binary2_path: str
    ) -> Dict[str, List[Dict[str, Any]]]:
        """提取导入差异"""
        imports1 = self._get_imports(binary1_path)
        imports2 = self._get_imports(binary2_path)

        # 计算差异
        import_names1 = set(imp["name"] for imp in imports1)
        import_names2 = set(imp["name"] for imp in imports2)

        added = import_names2 - import_names1
        removed = import_names1 - import_names2

        return {
            "added": [imp for imp in imports2 if imp["name"] in added],
            "removed": [imp for imp in imports1 if imp["name"] in removed],
        }

    def _extract_exports_diff(
        self, binary1_path: str, binary2_path: str
    ) -> Dict[str, List[Dict[str, Any]]]:
        """提取导出差异"""
        exports1 = self._get_exports(binary1_path)
        exports2 = self._get_exports(binary2_path)

        # 计算差异
        export_names1 = set(exp["name"] for exp in exports1)
        export_names2 = set(exp["name"] for exp in exports2)

        added = export_names2 - export_names1
        removed = export_names1 - export_names2

        return {
            "added": [exp for exp in exports2 if exp["name"] in added],
            "removed": [exp for exp in exports1 if exp["name"] in removed],
        }

    def _get_symbols(self, binary_path: str) -> List[Dict[str, Any]]:
        """获取二进制文件的符号"""
        try:
            # 使用反汇编工具获取符号信息
            result = self.disassembly_collector.collect_symbols(binary_path)

            if result.get("success", False):
                return result.get("symbols", [])
        except Exception as e:
            logger.warning(f"获取符号信息时出错: {e}")

        return []

    def _get_sections(self, binary_path: str) -> List[Dict[str, Any]]:
        """获取二进制文件的节"""
        try:
            # 使用反汇编工具获取节信息
            result = self.disassembly_collector.collect_sections(binary_path)

            if result.get("success", False):
                return result.get("sections", [])
        except Exception as e:
            logger.warning(f"获取节信息时出错: {e}")

        return []

    def _get_strings(self, binary_path: str) -> Set[str]:
        """获取二进制文件的字符串"""
        try:
            # 使用反汇编工具获取字符串信息
            result = self.disassembly_collector.collect_strings(binary_path)

            if result.get("success", False):
                return set(s.get("string", "") for s in result.get("strings", []))
        except Exception as e:
            logger.warning(f"获取字符串信息时出错: {e}")

        return set()

    def _get_imports(self, binary_path: str) -> List[Dict[str, Any]]:
        """获取二进制文件的导入"""
        try:
            # 使用反汇编工具获取导入信息
            result = self.disassembly_collector.collect_imports(binary_path)

            if result.get("success", False):
                return result.get("imports", [])
        except Exception as e:
            logger.warning(f"获取导入信息时出错: {e}")

        return []

    def _get_exports(self, binary_path: str) -> List[Dict[str, Any]]:
        """获取二进制文件的导出"""
        try:
            # 使用反汇编工具获取导出信息
            result = self.disassembly_collector.collect_exports(binary_path)

            if result.get("success", False):
                return result.get("exports", [])
        except Exception as e:
            logger.warning(f"获取导出信息时出错: {e}")

        return []

    def _get_xrefs(self, binary_path: str, function_name: str) -> List[str]:
        """获取函数的交叉引用"""
        try:
            # 使用反汇编工具获取交叉引用信息
            result = self.disassembly_collector.collect_xrefs(binary_path, function_name)

            if result.get("success", False):
                return [x.get("name", "") for x in result.get("xrefs", [])]
        except Exception as e:
            logger.warning(f"获取交叉引用信息时出错: {e}")

        return []

    def analyze_security_patches(
        self, binary1_path: str, binary2_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        增强的安全补丁分析

        Args:
            binary1_path: 原始二进制文件路径
            binary2_path: 新二进制文件路径
            options: 选项

        Returns:
            补丁分析结果
        """
        options = options or {}

        # 执行增强的差异分析
        enhanced_diff = self.diff_binaries(binary1_path, binary2_path, options)

        if not enhanced_diff:
            return {"error": "增强二进制差异分析失败"}

        # 识别可能的安全补丁
        security_patches = []

        # 扩展安全关键词分类
        security_keywords = {
            "memory": [
                "overflow",
                "buffer",
                "stack",
                "heap",
                "memory",
                "use after free",
                "double free",
                "null",
                "uninitialized",
            ],
            "input": [
                "validate",
                "sanitize",
                "escape",
                "injection",
                "xss",
                "sql",
                "command",
                "input",
            ],
            "auth": [
                "authorize",
                "authenticate",
                "permission",
                "privilege",
                "access",
                "token",
                "credential",
            ],
            "crypto": [
                "encrypt",
                "decrypt",
                "hash",
                "salt",
                "random",
                "key",
                "iv",
                "cert",
                "tls",
                "ssl",
            ],
            "resource": [
                "resource",
                "leak",
                "handle",
                "close",
                "release",
                "acquire",
                "lock",
                "unlock",
            ],
            "error": [
                "exception",
                "error",
                "crash",
                "fault",
                "check",
                "handle",
                "recover",
                "try",
                "catch",
            ],
            "bounds": ["bounds", "check", "validate", "size", "length", "array", "index", "range"],
            "race": ["race", "concurrent", "threading", "atomic", "volatile", "mutex", "semaphore"],
        }

        # 合并用户提供的关键词
        if "security_keywords" in options:
            if isinstance(options["security_keywords"], dict):
                for category, keywords in options["security_keywords"].items():
                    if category in security_keywords:
                        security_keywords[category].extend(keywords)
                    else:
                        security_keywords[category] = keywords
            elif isinstance(options["security_keywords"], list):
                security_keywords["custom"] = options["security_keywords"]

        # 扁平化关键词列表，用于传统匹配
        all_keywords = []
        for category, keywords in security_keywords.items():
            all_keywords.extend(keywords)

        # 查找修改的函数中包含安全关键词的
        for func_name, func_diff in enhanced_diff.functions_diff.items():
            if func_diff.diff_type in [DiffType.MODIFIED, DiffType.RENAMED, DiffType.LOGIC_CHANGED]:
                # 检查代码差异中是否包含安全相关关键词
                security_related = False
                security_matches = {}

                if (
                    hasattr(func_diff, "code_diff")
                    and func_diff.code_diff
                    and "diff_text" in func_diff.code_diff
                ):
                    diff_text = func_diff.code_diff["diff_text"].lower()

                    # 按类别匹配关键词
                    for category, keywords in security_keywords.items():
                        category_matches = []
                        for keyword in keywords:
                            if keyword.lower() in diff_text:
                                category_matches.append(keyword)
                                security_related = True

                        if category_matches:
                            security_matches[category] = category_matches

                if security_related:
                    # 创建补丁信息
                    patch_info = {
                        "function_name": func_name,
                        "diff_type": str(func_diff.diff_type),
                        "security_keywords": security_matches,
                        "similarity": func_diff.similarity,
                        "code_changes": (
                            func_diff.code_diff["total_changes"]
                            if hasattr(func_diff, "code_diff") and func_diff.code_diff
                            else 0
                        ),
                        "asm_changes": (
                            func_diff.asm_diff["total_changes"]
                            if hasattr(func_diff, "asm_diff") and func_diff.asm_diff
                            else 0
                        ),
                    }

                    # 添加控制流和API调用变更
                    if hasattr(func_diff, "control_flow_changes"):
                        patch_info["control_flow_changes"] = func_diff.control_flow_changes

                    if hasattr(func_diff, "api_call_changes"):
                        patch_info["api_call_changes"] = func_diff.api_call_changes

                    # 添加逻辑变更类型
                    if hasattr(func_diff, "logic_change_type"):
                        patch_info["logic_change_type"] = str(func_diff.logic_change_type)

                    security_patches.append(patch_info)

        # 对补丁进行增强的安全性评分
        for patch in security_patches:
            # 初始分数
            security_score = 0.0

            # 1. 关键词匹配得分 (最高0.4分)
            keyword_count = sum(len(keywords) for keywords in patch["security_keywords"].values())
            keyword_score = min(0.4, keyword_count * 0.05)  # 每个关键词0.05分，最高0.4分
            security_score += keyword_score

            # 2. 代码变更量 (最高0.2分)
            code_changes = patch.get("code_changes", 0)
            code_score = min(0.2, code_changes * 0.01)  # 每个变更0.01分，最高0.2分
            security_score += code_score

            # 3. 相似度影响 (相似度越低，变化越大，最高0.2分)
            similarity_factor = 1.0 - patch["similarity"]
            similarity_score = similarity_factor * 0.2
            security_score += similarity_score

            # 4. API调用变更 (最高0.1分)
            api_changes = 0
            if "api_call_changes" in patch:
                api_changes = len(patch["api_call_changes"].get("added", [])) + len(
                    patch["api_call_changes"].get("removed", [])
                )
            api_score = min(0.1, api_changes * 0.02)  # 每个API变更0.02分，最高0.1分
            security_score += api_score

            # 5. 控制流变更 (最高0.1分)
            cf_changes = 0
            if "control_flow_changes" in patch:
                cf_blocks = len(
                    patch["control_flow_changes"].get("blocks", {}).get("added", [])
                ) + len(patch["control_flow_changes"].get("blocks", {}).get("removed", []))
                cf_edges = len(
                    patch["control_flow_changes"].get("edges", {}).get("added", [])
                ) + len(patch["control_flow_changes"].get("edges", {}).get("removed", []))
                cf_changes = cf_blocks + cf_edges
            cf_score = min(0.1, cf_changes * 0.01)  # 每个控制流变更0.01分，最高0.1分
            security_score += cf_score

            # 6. 安全相关的逻辑变更类型加分
            if "logic_change_type" in patch:
                logic_type = patch["logic_change_type"]
                if logic_type in [
                    "bounds_check",
                    "error_handling",
                    "authentication",
                    "encryption",
                    "resource_management",
                ]:
                    security_score += 0.1  # 安全相关逻辑变更额外0.1分

            # 最终安全性分数 (0-1.0)
            patch["security_score"] = min(1.0, security_score)

            # 添加得分明细
            patch["score_details"] = {
                "keyword_score": keyword_score,
                "code_score": code_score,
                "similarity_score": similarity_score,
                "api_score": api_score,
                "control_flow_score": cf_score,
            }

        # 按安全分数排序
        security_patches.sort(key=lambda x: x["security_score"], reverse=True)

        # 生成分析报告
        report = {
            "binary1_path": binary1_path,
            "binary2_path": binary2_path,
            "total_functions": enhanced_diff.stats["total_functions"],
            "modified_functions": enhanced_diff.stats["modified_functions"],
            "security_patches_count": len(security_patches),
            "security_patches": security_patches,
            "enhanced_stats": enhanced_diff.enhanced_stats,
            "logic_change_stats": enhanced_diff.logic_change_stats,
            "timestamp": time.time(),
        }

        # 保存报告
        timestamp = int(time.time())
        report_path = (
            self.output_dir
            / f"enhanced_security_patches_{os.path.basename(binary1_path)}_{os.path.basename(binary2_path)}_{timestamp}.json"
        )

        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)

            logger.info(f"增强安全补丁分析报告已保存到: {report_path}")
        except Exception as e:
            logger.error(f"保存增强安全补丁分析报告失败: {e}")

        return report

    def generate_visualization(
        self,
        binary_diff: Union[BinaryDiff, EnhancedBinaryDiff],
        output_path: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """
        生成可视化报告

        Args:
            binary_diff: 二进制差异对象
            output_path: 输出路径
            options: 选项

        Returns:
            可视化输出路径
        """
        if not VISUALIZATION_AVAILABLE:
            logger.warning("可视化功能不可用，缺少必要组件")
            return None

        options = options or {}

        # 确定输出路径
        if not output_path:
            timestamp = int(time.time())
            basename1 = os.path.basename(binary_diff.binary1_path)
            basename2 = os.path.basename(binary_diff.binary2_path)
            output_path = str(
                self.output_dir / f"visualization_{basename1}_vs_{basename2}_{timestamp}.html"
            )

        # 准备可视化数据
        visualization_data = {
            "title": f"二进制差异分析可视化: {os.path.basename(binary_diff.binary1_path)} vs {os.path.basename(binary_diff.binary2_path)}",
            "binary1": {
                "path": binary_diff.binary1_path,
                "name": os.path.basename(binary_diff.binary1_path),
            },
            "binary2": {
                "path": binary_diff.binary2_path,
                "name": os.path.basename(binary_diff.binary2_path),
            },
            "stats": binary_diff.stats,
            "timestamp": time.time(),
            "functions": [],
        }

        # 如果是增强差异对象，添加额外信息
        if isinstance(binary_diff, EnhancedBinaryDiff):
            visualization_data["enhanced_stats"] = binary_diff.enhanced_stats
            visualization_data["logic_change_stats"] = binary_diff.logic_change_stats

            # 添加符号、节、字符串、导入、导出差异
            if hasattr(binary_diff, "symbols_diff"):
                visualization_data["symbols_diff"] = binary_diff.symbols_diff

            if hasattr(binary_diff, "sections_diff"):
                visualization_data["sections_diff"] = binary_diff.sections_diff

            if hasattr(binary_diff, "strings_diff"):
                visualization_data["strings_diff"] = binary_diff.strings_diff

            if hasattr(binary_diff, "imports_diff"):
                visualization_data["imports_diff"] = binary_diff.imports_diff

            if hasattr(binary_diff, "exports_diff"):
                visualization_data["exports_diff"] = binary_diff.exports_diff

        # 添加函数差异
        max_functions = options.get("max_functions", 100)
        include_unchanged = options.get("include_unchanged", False)

        for func_name, func_diff in binary_diff.functions_diff.items():
            # 跳过未变更的函数（如果不包含）
            if func_diff.diff_type == DiffType.UNCHANGED and not include_unchanged:
                continue

            # 创建函数信息
            func_info = {
                "name": func_name,
                "diff_type": str(func_diff.diff_type),
                "similarity": func_diff.similarity,
            }

            # 添加函数详情
            if hasattr(func_diff, "function1") and func_diff.function1:
                func_info["function1"] = {
                    "name": func_diff.function1.name,
                    "address": func_diff.function1.address,
                }

            if hasattr(func_diff, "function2") and func_diff.function2:
                func_info["function2"] = {
                    "name": func_diff.function2.name,
                    "address": func_diff.function2.address,
                }

            # 添加差异统计
            if hasattr(func_diff, "code_diff") and func_diff.code_diff:
                func_info["code_changes"] = func_diff.code_diff["total_changes"]

                # 对于修改的函数，添加差异文本
                if func_diff.diff_type in [DiffType.MODIFIED, DiffType.RENAMED]:
                    func_info["code_diff_text"] = func_diff.code_diff["diff_text"]

            if hasattr(func_diff, "asm_diff") and func_diff.asm_diff:
                func_info["asm_changes"] = func_diff.asm_diff["total_changes"]

                # 对于修改的函数，添加差异文本
                if func_diff.diff_type in [DiffType.MODIFIED, DiffType.RENAMED]:
                    func_info["asm_diff_text"] = func_diff.asm_diff["diff_text"]

            # 添加增强信息
            if isinstance(func_diff, EnhancedFunctionDiff):
                # 添加交叉引用
                if hasattr(func_diff, "xrefs1") and func_diff.xrefs1:
                    func_info["xrefs1"] = func_diff.xrefs1

                if hasattr(func_diff, "xrefs2") and func_diff.xrefs2:
                    func_info["xrefs2"] = func_diff.xrefs2

                # 添加控制流变更
                if hasattr(func_diff, "control_flow_changes"):
                    func_info["control_flow_changes"] = func_diff.control_flow_changes

                # 添加API调用变更
                if hasattr(func_diff, "api_call_changes"):
                    func_info["api_call_changes"] = func_diff.api_call_changes

                # 添加逻辑变更类型
                if hasattr(func_diff, "logic_change_type"):
                    func_info["logic_change_type"] = str(func_diff.logic_change_type)

            visualization_data["functions"].append(func_info)

        # 按差异类型和变更量排序
        def sort_key(func: Any) -> Any:
            # 优先级顺序：修改 > 新增 > 删除 > 重命名 > 未变更
            type_order = {"modified": 0, "added": 1, "removed": 2, "renamed": 3, "unchanged": 4}

            # 获取变更量（优先代码变更，其次汇编变更）
            changes = func.get("code_changes", 0) or func.get("asm_changes", 0) or 0

            return (type_order.get(func["diff_type"], 999), -changes)

        visualization_data["functions"].sort(key=sort_key)

        # 限制函数数量
        if max_functions > 0 and len(visualization_data["functions"]) > max_functions:
            visualization_data["functions"] = visualization_data["functions"][:max_functions]

        # 使用可视化引擎生成报告
        try:
            output_file = self.viz_engine.create_visualization(
                visualization_data, VisualizationType.BINARY_DIFF, output_path
            )

            logger.info(f"可视化报告已生成到: {output_file}")

            return output_file
        except Exception as e:
            logger.error(f"生成可视化报告失败: {e}")
            return None

    def generate_diff_graph(
        self,
        binary_diff: Union[BinaryDiff, EnhancedBinaryDiff],
        output_path: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """
        生成差异关系图

        Args:
            binary_diff: 二进制差异对象
            output_path: 输出路径
            options: 选项

        Returns:
            图表输出路径
        """
        if not VISUALIZATION_AVAILABLE:
            logger.warning("可视化功能不可用，缺少必要组件")
            return None

        options = options or {}

        # 确定输出路径
        if not output_path:
            timestamp = int(time.time())
            basename1 = os.path.basename(binary_diff.binary1_path)
            basename2 = os.path.basename(binary_diff.binary2_path)
            output_path = str(
                self.output_dir / f"diff_graph_{basename1}_vs_{basename2}_{timestamp}.html"
            )

        # 创建图结构
        G = nx.DiGraph()

        # 添加节点
        for func_name, func_diff in binary_diff.functions_diff.items():
            if func_diff.diff_type == DiffType.UNCHANGED and not options.get(
                "include_unchanged", False
            ):
                continue

            # 添加函数节点
            node_color = self._get_node_color(func_diff.diff_type)

            G.add_node(
                func_name,
                diff_type=str(func_diff.diff_type),
                color=node_color,
                similarity=func_diff.similarity,
            )

            # 添加交叉引用边
            if isinstance(func_diff, EnhancedFunctionDiff):
                # 添加原始二进制文件中的交叉引用
                for xref in func_diff.xrefs1:
                    if xref in binary_diff.functions_diff:
                        G.add_edge(func_name, xref, version=1, color="#aaaaaa")

                # 添加新二进制文件中的交叉引用
                for xref in func_diff.xrefs2:
                    if xref in binary_diff.functions_diff:
                        G.add_edge(func_name, xref, version=2, color="#55aaff")

        # 计算节点大小（基于函数的重要性）
        for node in G.nodes():
            # 计算入度和出度之和作为重要性指标
            importance = G.in_degree(node) + G.out_degree(node)
            G.nodes[node]["size"] = 10 + min(importance * 2, 30)  # 大小范围：10-40

        # 图的可视化数据
        graph_data = {
            "title": f"二进制差异关系图: {os.path.basename(binary_diff.binary1_path)} vs {os.path.basename(binary_diff.binary2_path)}",
            "nodes": [
                {
                    "id": node,
                    "label": node,
                    "diff_type": G.nodes[node]["diff_type"],
                    "color": G.nodes[node]["color"],
                    "size": G.nodes[node]["size"],
                    "similarity": G.nodes[node].get("similarity", 1.0),
                }
                for node in G.nodes()
            ],
            "links": [
                {
                    "source": u,
                    "target": v,
                    "version": G.edges[u, v]["version"],
                    "color": G.edges[u, v]["color"],
                }
                for u, v in G.edges()
            ],
        }

        # 使用可视化引擎生成图表
        try:
            output_file = self.viz_engine.create_visualization(
                graph_data, VisualizationType.FORCE_DIRECTED_GRAPH, output_path
            )

            logger.info(f"差异关系图已生成到: {output_file}")

            return output_file
        except Exception as e:
            logger.error(f"生成差异关系图失败: {e}")
            return None

    def _get_node_color(self, diff_type: DiffType) -> str:
        """获取节点颜色"""
        color_map = {
            DiffType.ADDED: "#4CAF50",  # 绿色
            DiffType.REMOVED: "#F44336",  # 红色
            DiffType.MODIFIED: "#FF9800",  # 橙色
            DiffType.RENAMED: "#9C27B0",  # 紫色
            DiffType.UNCHANGED: "#9E9E9E",  # 灰色
            DiffType.MOVED: "#2196F3",  # 蓝色
            DiffType.LOGIC_CHANGED: "#FFC107",  # 黄色
        }

        return color_map.get(diff_type, "#9E9E9E")

    def find_similar_binaries(
        self,
        target_binary: str,
        candidate_binaries: List[str],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        查找与目标二进制文件相似的文件

        Args:
            target_binary: 目标二进制文件路径
            candidate_binaries: 候选二进制文件路径列表
            options: 选项

        Returns:
            相似度结果列表
        """
        options = options or {}
        threshold = options.get("threshold", 0.5)
        max_results = options.get("max_results", 10)

        results = []

        # 提取目标二进制文件的函数
        target_functions = self._get_binary_functions(target_binary)

        if not target_functions:
            logger.warning(f"无法从目标二进制文件提取函数: {target_binary}")
            return []

        logger.info(f"从 {target_binary} 提取了 {len(target_functions)} 个函数")

        # 比较每个候选二进制文件
        for candidate in candidate_binaries:
            if not os.path.exists(candidate):
                logger.warning(f"候选二进制文件不存在: {candidate}")
                continue

            # 提取候选二进制文件的函数
            candidate_functions = self._get_binary_functions(candidate)

            if not candidate_functions:
                logger.warning(f"无法从候选二进制文件提取函数: {candidate}")
                continue

            logger.info(f"从 {candidate} 提取了 {len(candidate_functions)} 个函数")

            # 计算函数匹配
            matched_functions = []

            # 选择样本函数进行比较
            sample_size = min(options.get("sample_size", 20), len(target_functions))
            sample_functions = list(target_functions.keys())[:sample_size]

            for func_name in sample_functions:
                # 尝试找到名称匹配的函数
                if func_name in candidate_functions:
                    function1_info = self._extract_function_info(target_binary, func_name)
                    function2_info = self._extract_function_info(candidate, func_name)

                    if function1_info and function2_info:
                        # 比较函数
                        result = self.similarity_analyzer.compare_functions(
                            function1_info,
                            function2_info,
                            options=options.get("similarity_options", {}),
                        )

                        if result.composite_score >= threshold:
                            matched_functions.append(
                                {"name": func_name, "score": result.composite_score}
                            )

            # 计算整体相似度
            if matched_functions:
                similarity = sum(func["score"] for func in matched_functions) / len(
                    matched_functions
                )

                results.append(
                    {
                        "binary_path": candidate,
                        "similarity": similarity,
                        "matched_functions": len(matched_functions),
                        "sample_size": sample_size,
                        "functions": matched_functions,
                    }
                )

        # 按相似度排序
        results.sort(key=lambda x: x["similarity"], reverse=True)

        # 限制结果数量
        if max_results > 0 and len(results) > max_results:
            results = results[:max_results]

        return results

    def analyze_patch_impact(
        self, binary1_path: str, binary2_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析补丁影响范围

        Args:
            binary1_path: 原始二进制文件路径
            binary2_path: 新二进制文件路径
            options: 选项

        Returns:
            影响分析结果
        """
        options = options or {}

        # 执行增强的差异分析
        enhanced_diff = self.diff_binaries(binary1_path, binary2_path, options)

        if not enhanced_diff:
            return {"error": "增强二进制差异分析失败"}

        # 构建函数调用图
        call_graph = nx.DiGraph()

        # 添加所有函数为节点
        for func_name, func_diff in enhanced_diff.functions_diff.items():
            # 添加节点属性
            call_graph.add_node(
                func_name,
                diff_type=str(func_diff.diff_type),
                modified=(
                    func_diff.diff_type
                    in [DiffType.MODIFIED, DiffType.RENAMED, DiffType.LOGIC_CHANGED]
                ),
            )

            # 添加交叉引用作为边
            if isinstance(func_diff, EnhancedFunctionDiff):
                for xref in func_diff.xrefs2:
                    if xref in enhanced_diff.functions_diff:
                        call_graph.add_edge(func_name, xref)

        # 找出所有修改的函数
        modified_functions = [
            func_name
            for func_name, func_diff in enhanced_diff.functions_diff.items()
            if func_diff.diff_type in [DiffType.MODIFIED, DiffType.RENAMED, DiffType.LOGIC_CHANGED]
        ]

        # 计算每个修改函数的影响范围
        impact_results = {}

        for func_name in modified_functions:
            # 计算可达节点（会被此函数修改影响的函数）
            try:
                reachable = list(nx.descendants(call_graph, func_name))
                affected_funcs = [
                    node for node in reachable if node in enhanced_diff.functions_diff
                ]

                # 计算影响距离（最短路径长度）
                distances = {}
                for affected in affected_funcs:
                    try:
                        distances[affected] = nx.shortest_path_length(
                            call_graph, func_name, affected
                        )
                    except Exception:
                        distances[affected] = float("inf")

                # 计算影响范围分数
                impact_score = len(affected_funcs) * 0.1  # 基础分数

                # 根据距离加权
                for affected, distance in distances.items():
                    if distance < float("inf"):
                        impact_score += (1.0 / (distance + 1)) * 0.05  # 距离越近，影响越大

                # 保存结果
                impact_results[func_name] = {
                    "affected_functions": len(affected_funcs),
                    "affected_list": affected_funcs[:20],  # 限制列表大小
                    "distances": {k: v for k, v in distances.items() if v < float("inf")}[:20],
                    "impact_score": min(1.0, impact_score),  # 限制在0-1之间
                }
            except Exception as e:
                logger.warning(f"计算函数 {func_name} 的影响范围时出错: {e}")
                impact_results[func_name] = {
                    "affected_functions": 0,
                    "affected_list": [],
                    "distances": {},
                    "impact_score": 0.0,
                    "error": str(e),
                }

        # 生成影响分析报告
        report = {
            "binary1_path": binary1_path,
            "binary2_path": binary2_path,
            "total_functions": enhanced_diff.stats["total_functions"],
            "modified_functions": len(modified_functions),
            "impact_analysis": impact_results,
            "highest_impact": sorted(
                [(func, data["impact_score"]) for func, data in impact_results.items()],
                key=lambda x: x[1],
                reverse=True,
            )[:10],  # 前10个影响最大的函数
            "timestamp": time.time(),
        }

        # 保存报告
        timestamp = int(time.time())
        report_path = (
            self.output_dir
            / f"patch_impact_{os.path.basename(binary1_path)}_{os.path.basename(binary2_path)}_{timestamp}.json"
        )

        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)

            logger.info(f"补丁影响分析报告已保存到: {report_path}")
        except Exception as e:
            logger.error(f"保存补丁影响分析报告失败: {e}")

        return report


# 导出
__all__ = ["EnhancedBinaryDiffer", "EnhancedBinaryDiff", "EnhancedFunctionDiff", "LogicChangeType"]
