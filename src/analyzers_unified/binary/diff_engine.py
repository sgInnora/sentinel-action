"""
二进制Diff对比引擎
==============

支持BinDiff风格的二进制差异分析。

功能:
- 函数匹配
- 基本块对比
- 相似度计算
- 差异报告生成
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class MatchType(Enum):
    """匹配类型"""

    EXACT = "exact"
    FUZZY = "fuzzy"
    PARTIAL = "partial"
    NONE = "none"


@dataclass
class Function:
    """函数"""

    address: int
    name: str
    size: int
    basic_blocks: List[int] = field(default_factory=list)
    calls: List[int] = field(default_factory=list)
    bytes_hash: str = ""


@dataclass
class FunctionMatch:
    """函数匹配"""

    func1: Function
    func2: Optional[Function]
    match_type: MatchType
    similarity: float  # 0-1


@dataclass
class DiffResult:
    """Diff结果"""

    function_matches: List[FunctionMatch] = field(default_factory=list)
    added_functions: List[Function] = field(default_factory=list)
    removed_functions: List[Function] = field(default_factory=list)
    similarity_percentage: float = 0.0


class BinaryDiffEngine:
    """二进制Diff引擎"""

    def __init__(self) -> None:
        self.func_db1: Dict[int, Function] = {}
        self.func_db2: Dict[int, Function] = {}

    def load_binary(self, binary_id: int, functions: List[Function]) -> None:
        """加载二进制函数"""
        if binary_id == 1:
            self.func_db1 = {f.address: f for f in functions}
        else:
            self.func_db2 = {f.address: f for f in functions}

    def compute_hash(self, func: Function, data: bytes) -> str:
        """计算函数哈希"""
        # 简单实现: 基于字节哈希
        return hashlib.md5(data, usedforsecurity=False).hexdigest()[:16]

    def match_functions(self) -> List[FunctionMatch]:
        """匹配函数"""
        matches = []

        for addr1, func1 in self.func_db1.items():
            best_match = None
            best_similarity = 0.0

            for addr2, func2 in self.func_db2.items():
                similarity = self._calculate_similarity(func1, func2)

                if similarity > best_similarity:
                    best_similarity = similarity
                    best_match = func2

            if best_match:
                if best_similarity >= 0.95:
                    match_type = MatchType.EXACT
                elif best_similarity >= 0.7:
                    match_type = MatchType.FUZZY
                elif best_similarity >= 0.3:
                    match_type = MatchType.PARTIAL
                else:
                    match_type = MatchType.NONE
            else:
                match_type = MatchType.NONE

            matches.append(
                FunctionMatch(
                    func1=func1, func2=best_match, match_type=match_type, similarity=best_similarity
                )
            )

        return matches

    def _calculate_similarity(self, func1: Function, func2: Function) -> float:
        """计算相似度"""
        if not func1 or not func2:
            return 0.0

        # 基于多个因素计算相似度
        score = 0.0

        # 1. 大小相似度
        if func1.size and func2.size:
            size_ratio = min(func1.size, func2.size) / max(func1.size, func2.size)
            score += size_ratio * 0.3

        # 2. 基本块数量
        bb_ratio = min(len(func1.basic_blocks), len(func2.basic_blocks)) / max(
            len(func1.basic_blocks), len(func2.basic_blocks), 1
        )
        score += bb_ratio * 0.3

        # 3. 调用相似度
        calls1 = set(func1.calls)
        calls2 = set(func2.calls)
        if calls1 and calls2:
            intersection = len(calls1 & calls2)
            union = len(calls1 | calls2)
            jaccard = intersection / union if union else 0
            score += jaccard * 0.4

        return score

    def generate_diff_report(self) -> DiffResult:
        """生成差异报告"""
        matches = self.match_functions()

        added = []
        removed = []
        matched = []

        for m in matches:
            if m.match_type == MatchType.NONE:
                removed.append(m.func1)
            elif m.func2 and m.match_type == MatchType.EXACT:
                matched.append(m)
            elif m.func2:
                matched.append(m)

        # 计算添加的函数
        for addr2, func2 in self.func_db2.items():
            found = False
            for m in matches:
                if m.func2 and m.func2.address == addr2:
                    found = True
                    break
            if not found:
                added.append(func2)

        # 计算总体相似度
        if matched:
            avg_similarity = sum(m.similarity for m in matched) / len(matched)
        else:
            avg_similarity = 0.0

        return DiffResult(
            function_matches=matched,
            added_functions=added,
            removed_functions=removed,
            similarity_percentage=avg_similarity * 100,
        )


def diff_binaries(functions1: List[Function], functions2: List[Function]) -> DiffResult:
    """便捷函数: 对比两个二进制"""
    engine = BinaryDiffEngine()
    engine.load_binary(1, functions1)
    engine.load_binary(2, functions2)
    return engine.generate_diff_report()
