#!/usr/bin/env python3

"""
Path Fusion Engine - 路径融合引擎

增强符号执行的路径探索能力：
1. 路径合并 (Path Merging)
2. 状态压缩 (State Compression)
3. 路径去重 (Path Deduplication)
4. 约束简化 (Constraint Simplification)
5. 关键路径识别 (Critical Path Detection)

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import hashlib
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple


logger = logging.getLogger("sentinel.path_fusion")


class PathRelationship(Enum):
    """路径关系"""

    EQUAL = "equal"
    SUBSET = "subset"
    SUPERSET = "superset"
    MERGEABLE = "mergeable"
    DISJOINT = "disjoint"


@dataclass
class PathConstraints:
    """路径约束集合"""

    constraints: Tuple[str, ...] = field(default_factory=tuple)
    pc: int = 0  # 程序计数器

    def __hash__(self) -> Any:
        return hash(self.constraints)

    def __eq__(self, other: Any) -> Any:
        return self.constraints == other.constraints


@dataclass
class SymbolicPath:
    """符号执行路径"""

    path_id: str
    constraints: List[str]
    memory_snapshot: Dict[str, Any]
    register_snapshot: Dict[str, Any]
    pc_trace: List[int] = field(default_factory=list)
    depth: int = 0

    def get_constraint_set(self) -> FrozenSet[str]:
        """获取约束集合"""
        return frozenset(self.constraints)

    def compute_hash(self) -> str:
        """计算路径哈希"""
        constraint_str = ",".join(sorted(self.constraints))
        return hashlib.sha256(constraint_str.encode()).hexdigest()[:16]


@dataclass
class MergedPath:
    """合并后的路径"""

    original_paths: List[str]
    merged_constraints: List[str]
    merge_point: int
    efficiency_gain: float  # 合并效率提升


class ConstraintSimplifier:
    """约束简化器"""

    # 可简化模式
    SIMPLIFICATION_PATTERNS = {
        # 常量传播
        (True, "x == x"): "",
        (False, "x != x"): "",
        # 矛盾检测
        ("x > 5", "x < 3"): "UNSAT",
        ("x >= 5", "x <= 2"): "UNSAT",
        # 冗余消除
        ("x > 3", "x > 5"): "x > 5",
        ("x < 10", "x < 15"): "x < 10",
    }

    @staticmethod
    def simplify(constraints: List[str]) -> List[str]:
        """简化约束列表"""
        simplified = []
        seen = set()

        for c in constraints:
            # 去重
            if c in seen:
                continue
            seen.add(c)

            # 布尔简化
            if "== True" in c:
                c = c.replace("== True", "")
            elif "== False" in c:
                c = "not " + c.replace("== False", "")

            simplified.append(c)

        return simplified

    @staticmethod
    def check_satisfiability(constraints: List[str]) -> Tuple[bool, Optional[str]]:
        """检查约束是否可满足"""
        constraint_set = frozenset(constraints)

        # 简单矛盾检测
        for c in constraints:
            # 检测 x > a AND x < b 当 a >= b 时
            import re

            gt_match = re.match(r"(\w+)\s*>\s*(\d+)", c)
            lt_match = re.match(r"(\w+)\s*<\s*(\d+)", c)

            if gt_match and lt_match:
                var1, val1 = gt_match.groups()
                var2, val2 = lt_match.groups()
                if var1 == var2 and int(val1) >= int(val2):
                    return False, f"Conflict: {c}"

            # 检测 x == a AND x != a
            eq_match = re.match(r"(\w+)\s*==\s*(\w+)", c)
            neq_match = re.match(r"(\w+)\s*!=\s*(\w+)", c)

            if eq_match and neq_match:
                var1, val1 = eq_match.groups()
                var2, val2 = neq_match.groups()
                if var1 == var2 and val1 == val2:
                    return False, f"Conflict: {c}"

        return True, None


class PathMerger:
    """路径合并器"""

    def __init__(self, similarity_threshold: float = 0.8) -> None:
        self.similarity_threshold = similarity_threshold
        self.simplifier = ConstraintSimplifier()

    def compute_similarity(self, path1: SymbolicPath, path2: SymbolicPath) -> float:
        """计算两条路径的相似度"""
        constraints1 = path1.get_constraint_set()
        constraints2 = path2.get_constraint_set()

        if not constraints1 or not constraints2:
            return 0.0

        # Jaccard 相似度
        intersection = len(constraints1 & constraints2)
        union = len(constraints1 | constraints2)

        return intersection / union if union > 0 else 0.0

    def can_merge(self, path1: SymbolicPath, path2: SymbolicPath) -> Tuple[bool, Optional[int]]:
        """判断两条路径是否可以合并"""
        # 检查约束是否矛盾
        combined = path1.constraints + path2.constraints
        satisfiable, _ = self.simplifier.check_satisfiability(combined)

        if not satisfiable:
            return False, None

        # 检查相似度
        similarity = self.compute_similarity(path1, path2)

        if similarity >= self.similarity_threshold:
            # 找到合并点
            merge_point = self._find_merge_point(path1, path2)
            return True, merge_point

        return False, None

    def _find_merge_point(self, path1: SymbolicPath, path2: SymbolicPath) -> int:
        """找到两条路径的最近合并点"""
        trace1 = path1.pc_trace
        trace2 = path2.pc_trace

        # 从后往前找共同的PC
        for i in range(1, min(len(trace1), len(trace2)) + 1):
            if trace1[-i] == trace2[-i]:
                return trace1[-i]

        return 0

    def merge_paths(self, path1: SymbolicPath, path2: SymbolicPath) -> MergedPath:
        """合并两条路径"""
        # 简化合并后的约束
        combined_constraints = self.simplifier.simplify(path1.constraints + path2.constraints)

        merge_point = self._find_merge_point(path1, path2)

        # 计算效率提升
        original_states = 2
        merged_states = 1
        efficiency_gain = (original_states - merged_states) / original_states

        return MergedPath(
            original_paths=[path1.path_id, path2.path_id],
            merged_constraints=combined_constraints,
            merge_point=merge_point,
            efficiency_gain=efficiency_gain,
        )


class PathDeduplicator:
    """路径去重器"""

    def __init__(self) -> None:
        self.path_hashes: Dict[str, str] = {}
        self.duplicates: int = 0

    def is_duplicate(self, path: SymbolicPath) -> bool:
        """检查路径是否重复"""
        path_hash = path.compute_hash()

        if path_hash in self.path_hashes:
            self.duplicates += 1
            return True

        self.path_hashes[path_hash] = path.path_id
        return False

    def get_statistics(self) -> Dict[str, int]:
        """获取去重统计"""
        return {
            "unique_paths": len(self.path_hashes),
            "duplicates_removed": self.duplicates,
            "deduplication_rate": (
                self.duplicates / (len(self.path_hashes) + self.duplicates)
                if self.path_hashes
                else 0
            ),
        }


class CriticalPathDetector:
    """关键路径检测器"""

    def __init__(self) -> None:
        self.path_coverages: Dict[str, float] = {}

    def compute_path_coverage(self, path: SymbolicPath, total_instructions: int) -> float:
        """计算路径覆盖率"""
        covered = len(set(path.pc_trace))
        return covered / total_instructions if total_instructions > 0 else 0

    def identify_critical_paths(
        self, paths: List[SymbolicPath], coverage_threshold: float = 0.8
    ) -> List[SymbolicPath]:
        """识别关键路径"""
        critical = []

        # 按深度排序（深度越大通常越关键）
        sorted_paths = sorted(paths, key=lambda p: p.depth, reverse=True)

        covered_instructions: Set[int] = set()

        for path in sorted_paths:
            new_coverage = covered_instructions | set(path.pc_trace)
            coverage_gain = len(new_coverage) - len(covered_instructions)

            # 覆盖率增益大于阈值时认为是关键路径
            if coverage_gain > 0:
                critical.append(path)
                covered_instructions = new_coverage

            # 达到阈值后停止
            if len(covered_instructions) / max(len(path.pc_trace), 1) >= coverage_threshold:
                break

        return critical


class PathFusionEngine:
    """
    路径融合引擎

    整合所有路径优化能力，提供高效的程序路径分析。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

        # 初始化组件
        self.merger = PathMerger(similarity_threshold=self.config.get("similarity_threshold", 0.8))
        self.deduplicator = PathDeduplicator()
        self.critical_detector = CriticalPathDetector()
        self.simplifier = ConstraintSimplifier()

        # 统计
        self.stats = {
            "total_paths": 0,
            "merged_paths": 0,
            "deduplicated_paths": 0,
            "critical_paths": 0,
            "unsat_paths": 0,
        }

        logger.info("PathFusionEngine initialized")

    def add_path(self, path: SymbolicPath) -> Dict[str, Any]:
        """
        添加路径并自动优化

        Returns:
            优化结果字典
        """
        self.stats["total_paths"] += 1
        result = {"path_id": path.path_id, "action": "added", "duplicate": False}

        # 去重检查
        if self.deduplicator.is_duplicate(path):
            result["action"] = "deduplicated"
            self.stats["deduplicated_paths"] += 1
            return result

        # 可满足性检查
        satisfiable, reason = self.simplifier.check_satisfiability(path.constraints)
        if not satisfiable:
            result["action"] = "unsat"
            result["reason"] = reason
            self.stats["unsat_paths"] += 1
            return result

        return result

    def merge_similar_paths(self, paths: List[SymbolicPath]) -> List[MergedPath]:
        """合并相似路径"""
        merged = []

        # 按路径ID排序确保一致性
        sorted_paths = sorted(paths, key=lambda p: p.path_id)

        for i in range(len(sorted_paths)):
            for j in range(i + 1, len(sorted_paths)):
                path1 = sorted_paths[i]
                path2 = sorted_paths[j]

                can_merge, merge_point = self.merger.can_merge(path1, path2)

                if can_merge:
                    merged_path = self.merger.merge_paths(path1, path2)
                    merged.append(merged_path)
                    self.stats["merged_paths"] += 1

        return merged

    def find_critical_paths(
        self, paths: List[SymbolicPath], total_instructions: int
    ) -> List[SymbolicPath]:
        """查找关键路径"""
        critical = self.critical_detector.identify_critical_paths(paths, coverage_threshold=0.8)
        self.stats["critical_paths"] = len(critical)
        return critical

    def optimize_paths(
        self, paths: List[SymbolicPath], total_instructions: int = 0
    ) -> Dict[str, Any]:
        """
        完整路径优化流程

        Args:
            paths: 符号执行路径列表
            total_instructions: 总指令数

        Returns:
            优化结果和统计
        """
        # 1. 添加并去重
        optimized_paths = []
        for path in paths:
            result = self.add_path(path)
            if result["action"] in ["added", "duplicate"]:
                if result["action"] == "added":
                    optimized_paths.append(path)

        # 2. 合并相似路径
        merged = self.merge_similar_paths(optimized_paths)

        # 3. 识别关键路径
        critical = self.find_critical_paths(optimized_paths, total_instructions)

        return {
            "original_count": len(paths),
            "optimized_count": len(optimized_paths),
            "merged_count": len(merged),
            "critical_count": len(critical),
            "deduplicated_count": self.stats["deduplicated_paths"],
            "unsat_count": self.stats["unsat_paths"],
            "optimization_ratio": (
                (len(paths) - len(optimized_paths)) / len(paths) if paths else 0
            ),
            "merged_paths": merged,
            "critical_paths": critical,
        }

    def get_statistics(self) -> Dict[str, Any]:
        """获取引擎统计"""
        return {**self.stats, "deduplication_stats": self.deduplicator.get_statistics()}


# 便捷函数
def create_path_fusion_engine(similarity_threshold: float = 0.8) -> PathFusionEngine:
    """创建路径融合引擎"""
    return PathFusionEngine({"similarity_threshold": similarity_threshold})


def optimize_symbolic_execution(
    paths: List[Dict[str, Any]], total_instructions: int = 0
) -> Dict[str, Any]:
    """
    便捷函数：优化符号执行路径

    Args:
        paths: 原始路径列表
        total_instructions: 总指令数

    Returns:
        优化结果
    """
    engine = PathFusionEngine()

    # 转换为 SymbolicPath 对象
    symbolic_paths = []
    for i, p in enumerate(paths):
        path = SymbolicPath(
            path_id=p.get("path_id", f"path_{i}"),
            constraints=p.get("constraints", []),
            memory_snapshot=p.get("memory", {}),
            register_snapshot=p.get("registers", {}),
            pc_trace=p.get("pc_trace", []),
            depth=p.get("depth", 0),
        )
        symbolic_paths.append(path)

    return engine.optimize_paths(symbolic_paths, total_instructions)


if __name__ == "__main__":
    # 示例使用
    engine = PathFusionEngine()

    # 创建测试路径
    paths = [
        SymbolicPath(
            path_id="path_1",
            constraints=["x > 5", "x < 10", "y == x + 1"],
            memory_snapshot={"x": 7},
            register_snapshot={"rax": 8},
            pc_trace=[0, 1, 2, 3, 4],
            depth=5,
        ),
        SymbolicPath(
            path_id="path_2",
            constraints=["x > 5", "x < 10", "y == x + 2"],
            memory_snapshot={"x": 8},
            register_snapshot={"rax": 10},
            pc_trace=[0, 1, 2, 3, 5],
            depth=5,
        ),
        SymbolicPath(
            path_id="path_3",
            constraints=["x > 3", "x < 8"],
            memory_snapshot={"x": 5},
            register_snapshot={"rax": 5},
            pc_trace=[0, 1, 2, 3],
            depth=4,
        ),
    ]

    # 优化
    result = engine.optimize_paths(paths, total_instructions=100)

    print("Path Fusion Optimization Results:")
    print(f"  Original paths: {result['original_count']}")
    print(f"  Optimized paths: {result['optimized_count']}")
    print(f"  Merged paths: {result['merged_count']}")
    print(f"  Critical paths: {result['critical_count']}")
    print(f"  Optimization ratio: {result['optimization_ratio']:.2%}")
    print(f"\nStatistics: {engine.get_statistics()}")
