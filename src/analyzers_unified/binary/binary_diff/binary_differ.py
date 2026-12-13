#!/usr/bin/env python3
"""
二进制差异分析器

提供二进制文件的差异分析功能，支持比较不同版本的二进制文件，
识别新增、删除和修改的函数，分析补丁变更和安全修复，以及可视化差异结果。
"""

import concurrent.futures
import difflib
import hashlib
import json
import logging
import os
import re
import tempfile
import time
from collections import defaultdict
from collections.abc import Callable
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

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


# networkx 用于 CFG 同构感知相似度 (G07: Weisfeiler-Lehman graph kernel)
try:
    import math as _math
    from collections import Counter as _Counter

    import networkx as _nx
    from networkx.algorithms.graph_hashing import weisfeiler_lehman_graph_hash as _wl_hash
    from networkx.algorithms.graph_hashing import weisfeiler_lehman_subgraph_hashes as _wl_sub

    _HAS_NETWORKX = True
except ImportError:
    _HAS_NETWORKX = False


# 配置日志
logger = logging.getLogger("binary_analyzer.binary_differ")


# ---------------------------------------------------------------------------
# CFG 语义匹配 (G07): Weisfeiler-Lehman 图核
# ---------------------------------------------------------------------------
#
# 用 WL 子树核做 CFG 同构感知相似度, 替代纯 Jaccard 集合比较。
# 同构 CFG (重编译/地址变化但结构不变) -> 1.0; 结构不同 -> 低分。
# 经验证 (2026-06-15): iters=2 + cosine 核给出最佳平衡:
#   同构=1.0, 小 patch(加1块)=0.67, 完全不同结构=0.38。

# WL 迭代次数 (2 = 教科书 subtree kernel, 兼顾判别力与平滑度)
_WL_ITERATIONS = 2


def _finalize_digraph(g: "_nx.DiGraph") -> Optional["_nx.DiGraph"]:
    """为 DiGraph 节点打度数标签 (结构-only 比较); 空图返回 None。"""
    if g.number_of_nodes() == 0:
        return None
    for n in g.nodes():
        g.nodes[n]["lbl"] = str(g.degree(n))
    return g


def cfg_dict_to_digraph(cfg: Dict[str, Any]) -> Optional["_nx.DiGraph"]:
    """从 CFG 字典 {"nodes":[{"id"}], "edges":[{"source","target"}]} 构建 DiGraph。"""
    if not _HAS_NETWORKX or not isinstance(cfg, dict):
        return None
    if not cfg.get("nodes") or "edges" not in cfg:
        return None
    g = _nx.DiGraph()
    for node in cfg["nodes"]:
        nid = node.get("id") if isinstance(node, dict) else node
        if nid is not None:
            g.add_node(nid)
    for edge in cfg.get("edges", []):
        if isinstance(edge, dict):
            src, dst = edge.get("source"), edge.get("target")
        elif isinstance(edge, (list, tuple)) and len(edge) >= 2:
            src, dst = edge[0], edge[1]
        else:
            continue
        if src is not None and dst is not None:
            g.add_edge(src, dst)
    return _finalize_digraph(g)


def _cfg_to_digraph(func: Any) -> Optional["_nx.DiGraph"]:
    """从 FunctionInfo 构建 networkx DiGraph (用于 WL 比较)。

    优先使用 func.cfg ({"nodes":[{"id"}], "edges":[{"source","target"}]}),
    回退到 func.basic_blocks ([{"id", "successors":[...]}])。节点初始标签=度数,
    使比较纯结构化 (忽略地址/块名, 同构 CFG 得分 1.0)。
    """
    if not _HAS_NETWORKX or func is None:
        return None

    cfg = getattr(func, "cfg", None) or {}
    g = cfg_dict_to_digraph(cfg)
    if g is not None:
        return g

    # 回退: 从 basic_blocks 的 successors 构建
    blocks = getattr(func, "basic_blocks", None) or []
    if not blocks:
        return None
    g = _nx.DiGraph()
    for block in blocks:
        bid = block.get("id") if isinstance(block, dict) else block
        if bid is not None:
            g.add_node(bid)
    for block in blocks:
        if not isinstance(block, dict):
            continue
        bid = block.get("id")
        for succ in block.get("successors", []):
            if bid is not None and succ is not None:
                g.add_edge(bid, succ)
    return _finalize_digraph(g)


def _wl_feature_vector(g: "_nx.DiGraph", iterations: int) -> "_Counter":
    """计算图的 WL 特征向量 (所有迭代的子树哈希直方图, 含 iteration 0)。"""
    counter = _Counter()
    sub = _wl_sub(g, node_attr="lbl", iterations=iterations)
    for n, hashes in sub.items():
        counter[g.nodes[n]["lbl"]] += 1  # iteration 0 标签
        for h in hashes:
            counter[h] += 1
    return counter


def cfg_graph_similarity(
    g1: Optional["_nx.DiGraph"],
    g2: Optional["_nx.DiGraph"],
    iterations: int = _WL_ITERATIONS,
) -> float:
    """两个 CFG DiGraph 的 WL 核相似度 (范围 0-1)。

    - 任一图为空 -> 0.0
    - WL 整图哈希相等 (同构) -> 1.0
    - 否则 WL 特征向量的 cosine 相似度
    """
    if not _HAS_NETWORKX or g1 is None or g2 is None:
        return 0.0
    if g1.number_of_nodes() == 0 or g2.number_of_nodes() == 0:
        return 0.0

    # 同构快捷判定
    try:
        h1 = _wl_hash(g1, node_attr="lbl", iterations=iterations)
        h2 = _wl_hash(g2, node_attr="lbl", iterations=iterations)
        if h1 == h2:
            return 1.0
    except Exception as e:
        logger.debug(f"WL graph hash 失败, 回退特征向量: {e}")

    v1 = _wl_feature_vector(g1, iterations)
    v2 = _wl_feature_vector(g2, iterations)
    keys = set(v1) | set(v2)
    dot = sum(v1[k] * v2[k] for k in keys)
    n1 = _math.sqrt(sum(v * v for v in v1.values()))
    n2 = _math.sqrt(sum(v * v for v in v2.values()))
    if n1 == 0.0 or n2 == 0.0:
        return 0.0
    return float(dot / (n1 * n2))


def compute_cfg_similarity(func1: Any, func2: Any) -> float:
    """计算两个 FunctionInfo 的 CFG 相似度 (WL 图核, 0-1)。

    无 networkx 或缺 CFG 数据时返回 0.0 (不抛异常, 优雅降级)。
    """
    try:
        g1 = _cfg_to_digraph(func1)
        g2 = _cfg_to_digraph(func2)
        return cfg_graph_similarity(g1, g2)
    except Exception as e:
        logger.warning(f"CFG 相似度计算失败: {e}")
        return 0.0


class DiffType(Enum):
    """差异类型枚举"""

    ADDED = auto()  # 新增
    REMOVED = auto()  # 删除
    MODIFIED = auto()  # 修改
    UNCHANGED = auto()  # 未变更
    RENAMED = auto()  # 重命名
    MOVED = auto()  # 移动
    LOGIC_CHANGED = auto()  # 逻辑变更

    def __str__(self) -> Any:
        return self.name.lower()


class FunctionDiff:
    """函数差异类"""

    def __init__(
        self,
        function1: Optional[FunctionInfo] = None,
        function2: Optional[FunctionInfo] = None,
        diff_type: DiffType = DiffType.UNCHANGED,
        similarity: float = 1.0,
        details: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化函数差异

        Args:
            function1: 原始函数
            function2: 新函数
            diff_type: 差异类型
            similarity: 相似度分数
            details: 详细信息
        """
        self.function1 = function1
        self.function2 = function2
        self.diff_type = diff_type
        self.similarity = similarity
        self.details = details or {}

        # CFG 同构感知相似度 (G07, WL 图核, 0-1)。两函数都有 CFG 数据时计算。
        if function1 and function2:
            self.cfg_similarity = compute_cfg_similarity(function1, function2)
        else:
            self.cfg_similarity = 0.0

        # 计算文本差异
        if function1 and function2:
            if function1.code and function2.code:
                self.code_diff = self._compute_text_diff(function1.code, function2.code)
            else:
                self.code_diff = None

            if function1.disassembly and function2.disassembly:
                self.asm_diff = self._compute_text_diff(
                    function1.disassembly, function2.disassembly
                )
            else:
                self.asm_diff = None
        else:
            self.code_diff = None
            self.asm_diff = None

        # 记录基本信息
        self.timestamp = time.time()

    def _compute_text_diff(self, text1: str, text2: str) -> Dict[str, Any]:
        """
        计算文本差异

        Args:
            text1: 原始文本
            text2: 新文本

        Returns:
            差异信息字典
        """
        # 使用difflib计算行差异
        diff = difflib.unified_diff(
            text1.splitlines(),
            text2.splitlines(),
            lineterm="",
            n=3,  # 上下文行数
        )

        # 解析差异
        diff_lines = list(diff)

        # 跳过前两行（文件头部分）
        if len(diff_lines) > 2:
            diff_lines = diff_lines[2:]

        # 计算增删行数
        added_lines = sum(
            1 for line in diff_lines if line.startswith("+") and not line.startswith("+++")
        )
        removed_lines = sum(
            1 for line in diff_lines if line.startswith("-") and not line.startswith("---")
        )

        return {
            "diff_text": "\n".join(diff_lines),
            "added_lines": added_lines,
            "removed_lines": removed_lines,
            "total_changes": added_lines + removed_lines,
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        result = {
            "diff_type": str(self.diff_type),
            "similarity": self.similarity,
            "cfg_similarity": self.cfg_similarity,
            "timestamp": self.timestamp,
            "details": self.details,
        }

        # 添加函数信息
        if self.function1:
            result["function1"] = {
                "name": self.function1.name,
                "binary_path": self.function1.binary_path,
                "address": self.function1.address,
            }

        if self.function2:
            result["function2"] = {
                "name": self.function2.name,
                "binary_path": self.function2.binary_path,
                "address": self.function2.address,
            }

        # 添加文本差异信息
        if self.code_diff:
            result["code_diff"] = {
                "added_lines": self.code_diff["added_lines"],
                "removed_lines": self.code_diff["removed_lines"],
                "total_changes": self.code_diff["total_changes"],
            }

        if self.asm_diff:
            result["asm_diff"] = {
                "added_lines": self.asm_diff["added_lines"],
                "removed_lines": self.asm_diff["removed_lines"],
                "total_changes": self.asm_diff["total_changes"],
            }

        return result


class BinaryDiff:
    """二进制差异类"""

    def __init__(
        self,
        binary1_path: str,
        binary2_path: str,
        functions_diff: Optional[Dict[str, FunctionDiff]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化二进制差异

        Args:
            binary1_path: 原始二进制文件路径
            binary2_path: 新二进制文件路径
            functions_diff: 函数差异字典
            metadata: 元数据
        """
        self.binary1_path = binary1_path
        self.binary2_path = binary2_path
        self.functions_diff = functions_diff or {}
        self.metadata = metadata or {
            "timestamp": time.time(),
            "version": "1.0",
            "binary1_info": {},
            "binary2_info": {},
        }

        # 计算统计信息
        self.stats = self._compute_stats()

    def _compute_stats(self) -> Dict[str, Any]:
        """计算差异统计信息"""
        stats = {
            "total_functions": len(self.functions_diff),
            "added_functions": 0,
            "removed_functions": 0,
            "modified_functions": 0,
            "renamed_functions": 0,
            "unchanged_functions": 0,
            "code_changes": {"added_lines": 0, "removed_lines": 0, "total_changes": 0},
            "asm_changes": {"added_lines": 0, "removed_lines": 0, "total_changes": 0},
            "avg_similarity": 0.0,
        }

        # 遍历所有函数差异
        similarities = []
        for func_name, diff in self.functions_diff.items():
            # 统计差异类型
            if diff.diff_type == DiffType.ADDED:
                stats["added_functions"] += 1
            elif diff.diff_type == DiffType.REMOVED:
                stats["removed_functions"] += 1
            elif diff.diff_type == DiffType.MODIFIED:
                stats["modified_functions"] += 1
            elif diff.diff_type == DiffType.RENAMED:
                stats["renamed_functions"] += 1
            elif diff.diff_type == DiffType.UNCHANGED:
                stats["unchanged_functions"] += 1

            # 统计文本变更
            if diff.code_diff:
                stats["code_changes"]["added_lines"] += diff.code_diff["added_lines"]
                stats["code_changes"]["removed_lines"] += diff.code_diff["removed_lines"]
                stats["code_changes"]["total_changes"] += diff.code_diff["total_changes"]

            if diff.asm_diff:
                stats["asm_changes"]["added_lines"] += diff.asm_diff["added_lines"]
                stats["asm_changes"]["removed_lines"] += diff.asm_diff["removed_lines"]
                stats["asm_changes"]["total_changes"] += diff.asm_diff["total_changes"]

            # 收集相似度分数（排除新增和删除的函数）
            if diff.diff_type not in [DiffType.ADDED, DiffType.REMOVED]:
                similarities.append(diff.similarity)

        # 计算平均相似度
        if similarities:
            stats["avg_similarity"] = sum(similarities) / len(similarities)

        return stats

    def to_dict(self, include_diffs: bool = True) -> Dict[str, Any]:
        """
        转换为字典表示

        Args:
            include_diffs: 是否包含详细的差异信息

        Returns:
            字典表示
        """
        result = {
            "binary1_path": self.binary1_path,
            "binary2_path": self.binary2_path,
            "metadata": self.metadata,
            "stats": self.stats,
        }

        # 添加函数差异
        if include_diffs:
            result["functions_diff"] = {
                func_name: diff.to_dict() for func_name, diff in self.functions_diff.items()
            }

        return result

    def save(self, file_path: str, include_diffs: bool = True) -> bool:
        """
        保存差异结果

        Args:
            file_path: 文件路径
            include_diffs: 是否包含详细的差异信息

        Returns:
            是否保存成功
        """
        try:
            # 确保目录存在
            os.makedirs(os.path.dirname(file_path), exist_ok=True)

            # 转换为字典并保存
            data = self.to_dict(include_diffs)

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            return True
        except Exception as e:
            logger.error(f"保存差异结果失败: {e}")
            return False

    @classmethod
    def load(cls, file_path: str) -> Optional["BinaryDiff"]:
        """
        加载差异结果

        Args:
            file_path: 文件路径

        Returns:
            二进制差异对象
        """
        try:
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)

            # 创建基本对象
            binary_diff = cls(
                binary1_path=data["binary1_path"],
                binary2_path=data["binary2_path"],
                metadata=data.get("metadata", {}),
            )

            # 添加函数差异
            if "functions_diff" in data:
                for func_name, diff_data in data["functions_diff"].items():
                    diff_type = getattr(DiffType, diff_data["diff_type"].upper())
                    similarity = diff_data.get("similarity", 1.0)

                    function_diff = FunctionDiff(
                        diff_type=diff_type,
                        similarity=similarity,
                        details=diff_data.get("details", {}),
                    )

                    binary_diff.functions_diff[func_name] = function_diff

            # 设置统计信息
            if "stats" in data:
                binary_diff.stats = data["stats"]

            return binary_diff
        except Exception as e:
            logger.error(f"加载差异结果失败: {e}")
            return None


class BinaryDiffer:
    """二进制差异分析器"""

    def __init__(
        self,
        output_dir: str = "binary_diff_output",
        cache_dir: str = "binary_diff_cache",
        max_workers: int = 4,
        enable_cache: bool = True,
        similarity_threshold: float = 0.8,
    ):
        """
        初始化二进制差异分析器

        Args:
            output_dir: 输出目录
            cache_dir: 缓存目录
            max_workers: 最大工作线程数
            enable_cache: 是否启用缓存
            similarity_threshold: 相似度阈值，用于判断函数是否相同
        """
        self.output_dir = Path(output_dir)
        self.cache_dir = Path(cache_dir)
        self.max_workers = max_workers
        self.enable_cache = enable_cache
        self.similarity_threshold = similarity_threshold

        # 创建目录
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # 初始化组件
        self.file_detector = EnhancedFileTypeDetector(max_workers=2, cache_results=enable_cache)

        self.disassembly_collector = EnhancedDisassemblyCollector(
            output_dir=str(self.output_dir / "disassembly"),
            max_workers=max(1, self.max_workers // 2),
            enable_cache=enable_cache,
        )

        self.similarity_analyzer = FunctionSimilarityAnalyzer(
            output_dir=str(self.output_dir / "similarity"),
            cache_dir=str(self.cache_dir / "similarity"),
            max_workers=max_workers,
            enable_cache=enable_cache,
        )

        # 线程池
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)

        logger.info(f"二进制差异分析器初始化完成: 工作线程={max_workers}")

    def diff_binaries(
        self, binary1_path: str, binary2_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Optional[BinaryDiff]:
        """
        比较两个二进制文件的差异

        Args:
            binary1_path: 原始二进制文件路径
            binary2_path: 新二进制文件路径
            options: 选项

        Returns:
            二进制差异对象
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(binary1_path):
            logger.error(f"文件不存在: {binary1_path}")
            return None

        if not os.path.exists(binary2_path):
            logger.error(f"文件不存在: {binary2_path}")
            return None

        # 获取文件类型
        file_type1 = self.file_detector.detect_type(binary1_path)
        file_type2 = self.file_detector.detect_type(binary2_path)

        logger.info(
            f"对比二进制文件: {binary1_path} ({file_type1}) 和 {binary2_path} ({file_type2})"
        )

        # 创建元数据
        metadata = {
            "timestamp": time.time(),
            "version": "1.0",
            "binary1_info": {
                "path": binary1_path,
                "type": file_type1,
                "size": os.path.getsize(binary1_path),
                "last_modified": os.path.getmtime(binary1_path),
            },
            "binary2_info": {
                "path": binary2_path,
                "type": file_type2,
                "size": os.path.getsize(binary2_path),
                "last_modified": os.path.getmtime(binary2_path),
            },
            "options": options,
        }

        # 获取函数列表
        functions1 = self._get_binary_functions(binary1_path)
        functions2 = self._get_binary_functions(binary2_path)

        logger.info(
            f"找到 {len(functions1)} 个函数在 {os.path.basename(binary1_path)} 和 "
            f"{len(functions2)} 个函数在 {os.path.basename(binary2_path)}"
        )

        # 对函数进行分类
        functions_diff = self._classify_functions(
            binary1_path, functions1, binary2_path, functions2, options
        )

        # 创建二进制差异对象
        binary_diff = BinaryDiff(
            binary1_path=binary1_path,
            binary2_path=binary2_path,
            functions_diff=functions_diff,
            metadata=metadata,
        )

        # 保存结果
        timestamp = int(time.time())
        output_path = (
            self.output_dir
            / f"diff_{os.path.basename(binary1_path)}_{os.path.basename(binary2_path)}_{timestamp}.json"
        )
        binary_diff.save(str(output_path))

        logger.info(f"二进制差异分析完成，结果保存到: {output_path}")

        return binary_diff

    def _get_binary_functions(self, binary_path: str) -> Dict[str, Dict[str, Any]]:
        """
        获取二进制文件中的函数列表

        Args:
            binary_path: 二进制文件路径

        Returns:
            函数信息字典 {函数名: 函数信息}
        """
        # 使用反汇编器获取函数列表
        result = self.disassembly_collector.collect_disassembly(binary_path)

        functions = {}
        if result.get("success", False):
            for func in result.get("functions", []):
                func_name = func.get("name", "")
                if not func_name:
                    continue

                functions[func_name] = func

        return functions

    def _classify_functions(
        self,
        binary1_path: str,
        functions1: Dict[str, Dict[str, Any]],
        binary2_path: str,
        functions2: Dict[str, Dict[str, Any]],
        options: Dict[str, Any],
    ) -> Dict[str, FunctionDiff]:
        """
        对函数进行分类（新增、删除、修改等）

        Args:
            binary1_path: 原始二进制文件路径
            functions1: 原始函数列表
            binary2_path: 新二进制文件路径
            functions2: 新函数列表
            options: 选项

        Returns:
            函数差异字典 {函数名: 差异对象}
        """
        functions_diff = {}

        # 设置相似度分析选项
        similarity_options = options.get("similarity_options", {})
        similarity_threshold = options.get("similarity_threshold", self.similarity_threshold)
        rename_threshold = options.get(
            "rename_threshold", similarity_threshold * 0.9
        )  # 默认稍低于相似度阈值

        # 提取函数名集合
        func_names1 = set(functions1.keys())
        func_names2 = set(functions2.keys())

        # 1. 找出共有函数
        common_functions = func_names1.intersection(func_names2)
        logger.info(f"找到 {len(common_functions)} 个共有函数")

        # 2. 找出删除的函数
        removed_functions = func_names1 - func_names2
        logger.info(f"找到 {len(removed_functions)} 个删除的函数")

        # 3. 找出新增的函数
        added_functions = func_names2 - func_names1
        logger.info(f"找到 {len(added_functions)} 个新增的函数")

        # 4. 分析共有函数的变化
        logger.info("分析共有函数的变化...")
        for func_name in common_functions:
            function1_info = self._extract_function_info(binary1_path, func_name)
            function2_info = self._extract_function_info(binary2_path, func_name)

            if not function1_info or not function2_info:
                logger.warning(f"无法提取函数信息: {func_name}")
                continue

            # 比较函数
            result = self.similarity_analyzer.compare_functions(
                function1_info, function2_info, options=similarity_options
            )

            # 根据相似度判断是否有修改
            if result.composite_score >= similarity_threshold:
                diff_type = DiffType.UNCHANGED
            else:
                diff_type = DiffType.MODIFIED

            # 创建函数差异对象
            functions_diff[func_name] = FunctionDiff(
                function1=function1_info,
                function2=function2_info,
                diff_type=diff_type,
                similarity=result.composite_score,
                details={"similarity_details": result.similarities},
            )

        # 5. 处理删除的函数
        logger.info("处理删除的函数...")
        for func_name in removed_functions:
            function1_info = self._extract_function_info(binary1_path, func_name)

            if not function1_info:
                logger.warning(f"无法提取函数信息: {func_name}")
                continue

            functions_diff[func_name] = FunctionDiff(
                function1=function1_info, function2=None, diff_type=DiffType.REMOVED, similarity=0.0
            )

        # 6. 分析可能的重命名函数（通过相似度）
        if options.get("detect_renames", True) and removed_functions and added_functions:
            logger.info("分析可能的重命名函数...")

            # 提取删除和新增函数的信息
            removed_functions_info = {}
            for func_name in removed_functions:
                if func_name in functions_diff:
                    removed_functions_info[func_name] = functions_diff[func_name].function1

            added_functions_info = {}
            for func_name in added_functions:
                added_functions_info[func_name] = self._extract_function_info(
                    binary2_path, func_name
                )

            # 比较删除和新增函数，查找可能的重命名
            renamed_pairs = self._detect_renamed_functions(
                removed_functions_info, added_functions_info, rename_threshold, similarity_options
            )

            # 处理重命名函数
            for old_name, new_name, similarity in renamed_pairs:
                # 更新类型为重命名
                if old_name in functions_diff:
                    functions_diff[old_name].diff_type = DiffType.RENAMED
                    functions_diff[old_name].function2 = added_functions_info[new_name]
                    functions_diff[old_name].similarity = similarity
                    functions_diff[old_name].details["renamed_to"] = new_name

                    # 重新计算文本差异
                    if (
                        functions_diff[old_name].function1.code
                        and functions_diff[old_name].function2.code
                    ):
                        functions_diff[old_name].code_diff = functions_diff[
                            old_name
                        ]._compute_text_diff(
                            functions_diff[old_name].function1.code,
                            functions_diff[old_name].function2.code,
                        )

                    if (
                        functions_diff[old_name].function1.disassembly
                        and functions_diff[old_name].function2.disassembly
                    ):
                        functions_diff[old_name].asm_diff = functions_diff[
                            old_name
                        ]._compute_text_diff(
                            functions_diff[old_name].function1.disassembly,
                            functions_diff[old_name].function2.disassembly,
                        )

                # 从新增函数中移除
                added_functions.remove(new_name)

        # 7. 处理新增函数
        logger.info("处理新增函数...")
        for func_name in added_functions:
            function2_info = self._extract_function_info(binary2_path, func_name)

            if not function2_info:
                logger.warning(f"无法提取函数信息: {func_name}")
                continue

            functions_diff[func_name] = FunctionDiff(
                function1=None, function2=function2_info, diff_type=DiffType.ADDED, similarity=0.0
            )

        logger.info(f"函数分类完成，共 {len(functions_diff)} 个函数差异")
        return functions_diff

    def _extract_function_info(
        self, binary_path: str, function_name: str
    ) -> Optional[FunctionInfo]:
        """
        提取函数信息

        Args:
            binary_path: 二进制文件路径
            function_name: 函数名称

        Returns:
            函数信息对象
        """
        try:
            return self.similarity_analyzer.extract_function_info(
                binary_path, function_name, include_code=True, include_disassembly=True
            )
        except Exception as e:
            logger.error(f"提取函数信息时出错: {e}")
            return None

    def _detect_renamed_functions(
        self,
        removed_functions: Dict[str, FunctionInfo],
        added_functions: Dict[str, FunctionInfo],
        threshold: float,
        options: Dict[str, Any],
    ) -> List[Tuple[str, str, float]]:
        """
        检测重命名的函数

        Args:
            removed_functions: 删除的函数信息 {函数名: 函数信息}
            added_functions: 新增的函数信息 {函数名: 函数信息}
            threshold: 相似度阈值
            options: 选项

        Returns:
            重命名函数对列表 [(旧名称, 新名称, 相似度), ...]
        """
        renamed_pairs = []

        # 如果一个被删除的函数与一个新增的函数非常相似，则认为是重命名
        for old_name, old_func in removed_functions.items():
            best_match = None
            best_similarity = 0.0

            for new_name, new_func in added_functions.items():
                # 比较函数
                result = self.similarity_analyzer.compare_functions(
                    old_func, new_func, options=options
                )

                if result.composite_score > best_similarity:
                    best_similarity = result.composite_score
                    best_match = new_name

            # 如果找到足够相似的函数，认为是重命名
            if best_match and best_similarity >= threshold:
                renamed_pairs.append((old_name, best_match, best_similarity))

        return renamed_pairs

    def analyze_security_patches(
        self, binary1_path: str, binary2_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析安全补丁

        Args:
            binary1_path: 原始二进制文件路径
            binary2_path: 新二进制文件路径
            options: 选项

        Returns:
            补丁分析结果
        """
        options = options or {}

        # 执行基本差异分析
        binary_diff = self.diff_binaries(binary1_path, binary2_path, options)

        if not binary_diff:
            return {"error": "二进制差异分析失败"}

        # 识别可能的安全补丁
        security_patches = []
        security_keywords = options.get(
            "security_keywords",
            [
                "overflow",
                "buffer",
                "stack",
                "heap",
                "memory",
                "leak",
                "disclose",
                "vulnerability",
                "exploit",
                "security",
                "unsafe",
                "validate",
                "bounds",
                "check",
                "authorize",
                "authenticate",
                "permission",
                "privilege",
                "sanitize",
                "escape",
                "encrypt",
                "decrypt",
                "null",
                "race",
                "double free",
                "use after free",
                "malloc",
                "injection",
                "xss",
                "sql",
                "command",
                "insecure",
            ],
        )

        # 查找修改的函数中包含安全关键词的
        for func_name, func_diff in binary_diff.functions_diff.items():
            if func_diff.diff_type in [DiffType.MODIFIED, DiffType.RENAMED]:
                # 检查代码差异中是否包含安全相关关键词
                security_related = False
                security_matches = []

                if func_diff.code_diff and "diff_text" in func_diff.code_diff:
                    diff_text = func_diff.code_diff["diff_text"].lower()

                    for keyword in security_keywords:
                        if keyword.lower() in diff_text:
                            security_related = True
                            security_matches.append(keyword)

                if security_related:
                    patch_info = {
                        "function_name": func_name,
                        "diff_type": str(func_diff.diff_type),
                        "security_keywords": list(set(security_matches)),
                        "similarity": func_diff.similarity,
                        "code_changes": (
                            func_diff.code_diff["total_changes"] if func_diff.code_diff else 0
                        ),
                        "asm_changes": (
                            func_diff.asm_diff["total_changes"] if func_diff.asm_diff else 0
                        ),
                    }

                    security_patches.append(patch_info)

        # 对补丁进行安全性评分
        for patch in security_patches:
            # 简单启发式评分
            security_score = min(
                1.0, len(patch["security_keywords"]) * 0.2
            )  # 每个关键词增加0.2分，最高1分
            security_score += min(
                0.5, patch["code_changes"] * 0.02
            )  # 每个代码变更增加0.02分，最高0.5分

            # 相似度越低，变化越大，分数越高
            similarity_factor = 1.0 - patch["similarity"]
            security_score += similarity_factor * 0.5  # 最高0.5分

            # 最终分数
            patch["security_score"] = min(1.0, security_score)

        # 按安全分数排序
        security_patches.sort(key=lambda x: x["security_score"], reverse=True)

        # 生成分析报告
        report = {
            "binary1_path": binary1_path,
            "binary2_path": binary2_path,
            "total_functions": binary_diff.stats["total_functions"],
            "modified_functions": binary_diff.stats["modified_functions"],
            "security_patches_count": len(security_patches),
            "security_patches": security_patches,
            "timestamp": time.time(),
        }

        # 保存报告
        timestamp = int(time.time())
        report_path = (
            self.output_dir
            / f"security_patches_{os.path.basename(binary1_path)}_{os.path.basename(binary2_path)}_{timestamp}.json"
        )

        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)

            logger.info(f"安全补丁分析报告已保存到: {report_path}")
        except Exception as e:
            logger.error(f"保存安全补丁分析报告失败: {e}")

        return report

    def generate_diff_report(
        self,
        binary_diff: BinaryDiff,
        output_path: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """
        生成差异报告

        Args:
            binary_diff: 二进制差异对象
            output_path: 输出路径
            options: 选项

        Returns:
            报告输出路径
        """
        options = options or {}

        # 确定输出路径
        if not output_path:
            timestamp = int(time.time())
            basename1 = os.path.basename(binary_diff.binary1_path)
            basename2 = os.path.basename(binary_diff.binary2_path)
            output_path = str(
                self.output_dir / f"report_{basename1}_vs_{basename2}_{timestamp}.html"
            )

        # 报告配置
        max_functions = options.get("max_functions", 100)
        include_unchanged = options.get("include_unchanged", False)

        # 准备报告数据
        report_data = {
            "title": f"二进制差异分析报告: {os.path.basename(binary_diff.binary1_path)} vs {os.path.basename(binary_diff.binary2_path)}",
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

        # 添加文件信息
        if "binary1_info" in binary_diff.metadata:
            report_data["binary1"].update(binary_diff.metadata["binary1_info"])

        if "binary2_info" in binary_diff.metadata:
            report_data["binary2"].update(binary_diff.metadata["binary2_info"])

        # 筛选和处理函数差异
        functions = []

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
            if func_diff.function1:
                func_info["function1"] = {
                    "name": func_diff.function1.name,
                    "address": func_diff.function1.address,
                }

            if func_diff.function2:
                func_info["function2"] = {
                    "name": func_diff.function2.name,
                    "address": func_diff.function2.address,
                }

            # 添加差异统计
            if func_diff.code_diff:
                func_info["code_changes"] = func_diff.code_diff["total_changes"]

                # 对于修改的函数，添加差异文本
                if func_diff.diff_type in [DiffType.MODIFIED, DiffType.RENAMED]:
                    func_info["code_diff_text"] = func_diff.code_diff["diff_text"]

            if func_diff.asm_diff:
                func_info["asm_changes"] = func_diff.asm_diff["total_changes"]

                # 对于修改的函数，添加差异文本
                if func_diff.diff_type in [DiffType.MODIFIED, DiffType.RENAMED]:
                    func_info["asm_diff_text"] = func_diff.asm_diff["diff_text"]

            functions.append(func_info)

        # 按差异类型和变更量排序
        def sort_key(func: Any) -> Any:
            # 优先级顺序：修改 > 新增 > 删除 > 重命名 > 未变更
            type_order = {"modified": 0, "added": 1, "removed": 2, "renamed": 3, "unchanged": 4}

            # 获取变更量（优先代码变更，其次汇编变更）
            changes = func.get("code_changes", 0) or func.get("asm_changes", 0) or 0

            return (type_order.get(func["diff_type"], 999), -changes)

        functions.sort(key=sort_key)

        # 限制函数数量
        if max_functions > 0 and len(functions) > max_functions:
            functions = functions[:max_functions]

        report_data["functions"] = functions

        # 生成HTML报告
        try:
            from jinja2 import Environment, FileSystemLoader, select_autoescape

            # 检查模板目录
            template_dir = Path(__file__).parent / "templates"
            if not template_dir.exists():
                template_dir.mkdir(parents=True, exist_ok=True)
                self._create_default_templates()

            # 创建Jinja2环境
            env = Environment(
                loader=FileSystemLoader(template_dir), autoescape=select_autoescape(["html", "xml"])
            )

            # 加载模板
            template = env.get_template("binary_diff_report.html")

            # 渲染报告
            output = template.render(**report_data)

            # 保存报告
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(output)

            logger.info(f"差异报告已生成到: {output_path}")

            return output_path
        except Exception as e:
            logger.error(f"生成差异报告失败: {e}")
            return None

    def _create_default_templates(self) -> None:
        """创建默认模板文件"""
        # 创建模板目录
        template_dir = Path(__file__).parent / "templates"
        template_dir.mkdir(parents=True, exist_ok=True)

        # 创建报告模板
        report_template = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }}</title>
    <style>
        :root {
            --bg-color: #1e1e1e;
            --text-color: #e0e0e0;
            --header-bg: #252526;
            --border-color: #444444;
            --hover-color: #2a2a2a;
            --highlight-color: #0078d4;
            --added-color: #4CAF50;
            --removed-color: #F44336;
            --modified-color: #FF9800;
            --renamed-color: #9C27B0;
            --unchanged-color: #9E9E9E;
            --box-shadow: 0 2px 6px rgba(0, 0, 0, 0.5);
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
            box-shadow: var(--box-shadow);
        }

        h1 {
            margin: 0;
            font-size: 24px;
            color: var(--highlight-color);
        }

        .summary {
            background-color: var(--header-bg);
            padding: 20px;
            margin-bottom: 20px;
            border-radius: 5px;
            box-shadow: var(--box-shadow);
        }

        .binary-info {
            display: flex;
            justify-content: space-between;
            margin-bottom: 20px;
        }

        .binary-card {
            background-color: var(--bg-color);
            padding: 15px;
            border-radius: 5px;
            width: 48%;
            box-shadow: var(--box-shadow);
        }

        .binary-card h3 {
            margin-top: 0;
            color: var(--highlight-color);
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }

        .stat-card {
            background-color: var(--bg-color);
            padding: 15px;
            border-radius: 5px;
            text-align: center;
            box-shadow: var(--box-shadow);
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

        .functions-section {
            background-color: var(--header-bg);
            padding: 20px;
            border-radius: 5px;
            box-shadow: var(--box-shadow);
        }

        .functions-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }

        .functions-filter {
            display: flex;
            gap: 10px;
        }

        .filter-button {
            background-color: var(--bg-color);
            color: var(--text-color);
            border: none;
            padding: 5px 10px;
            border-radius: 3px;
            cursor: pointer;
        }

        .filter-button.active {
            background-color: var(--highlight-color);
        }

        .functions-list {
            max-height: 500px;
            overflow-y: auto;
        }

        .function-item {
            margin-bottom: 10px;
            border-radius: 5px;
            background-color: var(--bg-color);
            box-shadow: var(--box-shadow);
            overflow: hidden;
        }

        .function-header {
            padding: 10px 15px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border-color);
            cursor: pointer;
        }

        .function-name {
            font-weight: bold;
        }

        .function-meta {
            display: flex;
            gap: 15px;
            font-size: 14px;
        }

        .function-type {
            padding: 2px 6px;
            border-radius: 3px;
            text-transform: uppercase;
            font-size: 12px;
        }

        .type-added {
            background-color: var(--added-color);
            color: white;
        }

        .type-removed {
            background-color: var(--removed-color);
            color: white;
        }

        .type-modified {
            background-color: var(--modified-color);
            color: white;
        }

        .type-renamed {
            background-color: var(--renamed-color);
            color: white;
        }

        .type-unchanged {
            background-color: var(--unchanged-color);
            color: white;
        }

        .function-content {
            padding: 0;
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.3s ease-out;
        }

        .function-content.active {
            max-height: 600px;
            padding: 15px;
        }

        .tabs {
            display: flex;
            margin-bottom: 15px;
            border-bottom: 1px solid var(--border-color);
        }

        .tab {
            padding: 8px 15px;
            cursor: pointer;
            border-bottom: 2px solid transparent;
        }

        .tab.active {
            border-bottom-color: var(--highlight-color);
            color: var(--highlight-color);
        }

        .tab-content {
            display: none;
        }

        .tab-content.active {
            display: block;
        }

        .diff-container {
            background-color: #1d1f21;
            padding: 10px;
            border-radius: 3px;
            overflow-x: auto;
            font-family: 'Consolas', 'Courier New', monospace;
            font-size: 13px;
            line-height: 1.5;
        }

        .diff-line {
            display: block;
            white-space: pre-wrap;
        }

        .diff-added {
            background-color: rgba(76, 175, 80, 0.2);
            color: #4CAF50;
        }

        .diff-removed {
            background-color: rgba(244, 67, 54, 0.2);
            color: #F44336;
        }

        .no-content {
            font-style: italic;
            color: #888;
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
            <h1>{{ title }}</h1>
            <p>生成时间: {{ timestamp|int|strftime('%Y-%m-%d %H:%M:%S') }}</p>
        </header>

        <div class="summary">
            <h2>概览</h2>

            <div class="binary-info">
                <div class="binary-card">
                    <h3>二进制文件 1</h3>
                    <p>文件名: {{ binary1.name }}</p>
                    <p>类型: {{ binary1.type|default('未知') }}</p>
                    <p>大小: {{ binary1.size|format_size }}</p>
                    <p>修改时间: {{ binary1.last_modified|int|strftime('%Y-%m-%d %H:%M:%S') }}</p>
                </div>

                <div class="binary-card">
                    <h3>二进制文件 2</h3>
                    <p>文件名: {{ binary2.name }}</p>
                    <p>类型: {{ binary2.type|default('未知') }}</p>
                    <p>大小: {{ binary2.size|format_size }}</p>
                    <p>修改时间: {{ binary2.last_modified|int|strftime('%Y-%m-%d %H:%M:%S') }}</p>
                </div>
            </div>

            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-value">{{ stats.total_functions }}</div>
                    <div class="stat-label">总函数数</div>
                </div>

                <div class="stat-card">
                    <div class="stat-value">{{ stats.added_functions }}</div>
                    <div class="stat-label">新增函数</div>
                </div>

                <div class="stat-card">
                    <div class="stat-value">{{ stats.removed_functions }}</div>
                    <div class="stat-label">删除函数</div>
                </div>

                <div class="stat-card">
                    <div class="stat-value">{{ stats.modified_functions }}</div>
                    <div class="stat-label">修改函数</div>
                </div>

                <div class="stat-card">
                    <div class="stat-value">{{ stats.renamed_functions }}</div>
                    <div class="stat-label">重命名函数</div>
                </div>

                <div class="stat-card">
                    <div class="stat-value">{{ stats.unchanged_functions }}</div>
                    <div class="stat-label">未变更函数</div>
                </div>

                <div class="stat-card">
                    <div class="stat-value">{{ stats.code_changes.total_changes }}</div>
                    <div class="stat-label">代码变更行数</div>
                </div>

                <div class="stat-card">
                    <div class="stat-value">{{ stats.avg_similarity|format_percent }}</div>
                    <div class="stat-label">平均相似度</div>
                </div>
            </div>
        </div>

        <div class="functions-section">
            <div class="functions-header">
                <h2>函数差异 ({{ functions|length }})</h2>

                <div class="functions-filter">
                    <button class="filter-button active" data-filter="all">全部</button>
                    <button class="filter-button" data-filter="added">新增</button>
                    <button class="filter-button" data-filter="removed">删除</button>
                    <button class="filter-button" data-filter="modified">修改</button>
                    <button class="filter-button" data-filter="renamed">重命名</button>
                    {% if stats.unchanged_functions > 0 %}
                    <button class="filter-button" data-filter="unchanged">未变更</button>
                    {% endif %}
                </div>
            </div>

            <div class="functions-list">
                {% for func in functions %}
                <div class="function-item" data-type="{{ func.diff_type }}">
                    <div class="function-header" onclick="toggleFunction(this)">
                        <div class="function-name">{{ func.name }}</div>
                        <div class="function-meta">
                            <span class="function-type type-{{ func.diff_type }}">{{ func.diff_type }}</span>
                            {% if func.similarity is defined and func.diff_type != 'added' and func.diff_type != 'removed' %}
                            <span>相似度: {{ func.similarity|format_percent }}</span>
                            {% endif %}
                            {% if func.code_changes is defined and func.code_changes > 0 %}
                            <span>代码变更: {{ func.code_changes }}</span>
                            {% endif %}
                            {% if func.asm_changes is defined and func.asm_changes > 0 %}
                            <span>汇编变更: {{ func.asm_changes }}</span>
                            {% endif %}
                        </div>
                    </div>

                    <div class="function-content">
                        {% if func.diff_type in ['modified', 'renamed'] %}
                        <div class="tabs">
                            {% if func.code_diff_text is defined %}
                            <div class="tab active" data-tab="code-diff-{{ loop.index }}">代码差异</div>
                            {% endif %}
                            {% if func.asm_diff_text is defined %}
                            <div class="tab{% if func.code_diff_text is not defined %} active{% endif %}" data-tab="asm-diff-{{ loop.index }}">汇编差异</div>
                            {% endif %}
                        </div>

                        {% if func.code_diff_text is defined %}
                        <div class="tab-content active" id="code-diff-{{ loop.index }}">
                            <div class="diff-container">
                                {% for line in func.code_diff_text.split('\n') %}
                                <span class="diff-line
                                    {%- if line.startswith('+') and not line.startswith('+++') %} diff-added
                                    {%- elif line.startswith('-') and not line.startswith('---') %} diff-removed
                                    {%- endif %}">{{ line }}</span>
                                {% endfor %}
                            </div>
                        </div>
                        {% endif %}

                        {% if func.asm_diff_text is defined %}
                        <div class="tab-content{% if func.code_diff_text is not defined %} active{% endif %}" id="asm-diff-{{ loop.index }}">
                            <div class="diff-container">
                                {% for line in func.asm_diff_text.split('\n') %}
                                <span class="diff-line
                                    {%- if line.startswith('+') and not line.startswith('+++') %} diff-added
                                    {%- elif line.startswith('-') and not line.startswith('---') %} diff-removed
                                    {%- endif %}">{{ line }}</span>
                                {% endfor %}
                            </div>
                        </div>
                        {% endif %}

                        {% elif func.diff_type == 'added' %}
                        <p>此函数在新版本中新增</p>
                        {% if func.function2 is defined %}
                        <p>地址: {{ func.function2.address|default('未知') }}</p>
                        {% endif %}
                        {% elif func.diff_type == 'removed' %}
                        <p>此函数在新版本中被删除</p>
                        {% if func.function1 is defined %}
                        <p>地址: {{ func.function1.address|default('未知') }}</p>
                        {% endif %}
                        {% elif func.diff_type == 'unchanged' %}
                        <p>此函数在新旧版本中完全相同</p>
                        {% endif %}
                    </div>
                </div>
                {% else %}
                <p class="no-content">没有函数差异</p>
                {% endfor %}
            </div>
        </div>

        <footer>
            <p>由 Innora-Sentinel 二进制差异分析器生成</p>
        </footer>
    </div>

    <script>
        // 切换函数内容显示/隐藏
        function toggleFunction(element) {
            const content = element.nextElementSibling;
            content.classList.toggle('active');
        }

        // 切换选项卡
        document.addEventListener('click', function(event) {
            if (event.target.classList.contains('tab')) {
                // 获取选项卡组
                const tabGroup = event.target.parentElement;

                // 移除所有选项卡的活动状态
                tabGroup.querySelectorAll('.tab').forEach(tab => {
                    tab.classList.remove('active');
                });

                // 移除所有内容的活动状态
                tabGroup.parentElement.querySelectorAll('.tab-content').forEach(content => {
                    content.classList.remove('active');
                });

                // 激活当前选项卡
                event.target.classList.add('active');

                // 激活对应内容
                const tabId = event.target.getAttribute('data-tab');
                document.getElementById(tabId).classList.add('active');
            }
        });

        // 函数过滤
        document.addEventListener('click', function(event) {
            if (event.target.classList.contains('filter-button')) {
                // 更新按钮状态
                document.querySelectorAll('.filter-button').forEach(button => {
                    button.classList.remove('active');
                });
                event.target.classList.add('active');

                // 获取过滤器值
                const filter = event.target.getAttribute('data-filter');

                // 过滤函数列表
                document.querySelectorAll('.function-item').forEach(item => {
                    if (filter === 'all' || item.getAttribute('data-type') === filter) {
                        item.style.display = 'block';
                    } else {
                        item.style.display = 'none';
                    }
                });
            }
        });
    </script>
</body>
</html>
"""

        # 保存模板
        with open(template_dir / "binary_diff_report.html", "w", encoding="utf-8") as f:
            f.write(report_template)

    def shutdown(self) -> None:
        """关闭差异分析器，释放资源"""
        # 关闭其他组件
        self.similarity_analyzer.shutdown()
        self.disassembly_collector.shutdown()

        # 关闭线程池
        self._executor.shutdown()

        logger.info("二进制差异分析器已关闭")

    def __del__(self) -> None:
        """析构函数，确保资源释放"""
        try:
            self.shutdown()
        except Exception:
            pass


# 导出
__all__ = ["BinaryDiffer", "BinaryDiff", "FunctionDiff", "DiffType"]
