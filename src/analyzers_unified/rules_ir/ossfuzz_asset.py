"""absorption #11: OSS-Fuzz+ClusterFuzz CI 门控模式吸收 (B 口径)

OSS-Fuzz+ClusterFuzz (Google, 直取) — 持续 fuzzing + CI 门控
模式吸收: CI 门控 + 崩溃去重最小化 + corpus 管理
消费方: run_fuzz_gate() 供 CI 管线消费
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class CrashReport:
    """崩溃报告"""

    crash_hash: str  # 崩溃指纹 (去重用)
    stack_hash: str  # 栈指纹
    input_hash: str  # 触发输入哈希
    crash_type: str  # 崩溃类型 (segv/abort/timeout/oom)
    stack_frames: List[str]  # 栈帧
    minimized_input: Optional[bytes] = None  # 最小化输入


@dataclass
class CorpusEntry:
    """语料条目"""

    input_data: bytes
    coverage_hash: str  # 覆盖率指纹
    size: int
    source: str = "generated"  # generated | seed | minimized


@dataclass
class GateResult:
    """门控结果"""

    passed: bool
    total_crashes: int
    unique_crashes: int
    new_crashes: int  # 新崩溃类别
    corpus_size: int
    coverage_gain: float  # 新覆盖率增量
    blocking_reason: str = ""


class CrashDeduplicator:
    """崩溃去重器 (ClusterFuzz 模式)。

    模式吸收要点:
    1. 栈指纹: 去除地址后的栈帧哈希
    2. 崩溃指纹: crash_type + stack_hash 组合
    3. 最小化: 输入缩减 (保留崩溃触发)
    """

    @staticmethod
    def compute_stack_hash(stack_frames: List[str]) -> str:
        """计算栈指纹 (去除地址/偏移, 保留函数名)。"""
        normalized = []
        for frame in stack_frames:
            # 去除十六进制地址
            import re

            clean = re.sub(r"0x[0-9a-fA-F]+", "ADDR", frame)
            # 去除行号
            clean = re.sub(r":\d+", ":LINE", clean)
            normalized.append(clean)
        return hashlib.sha256("\n".join(normalized).encode()).hexdigest()[:16]

    @staticmethod
    def compute_crash_hash(crash_type: str, stack_frames: List[str]) -> str:
        """计算崩溃指纹 (类型+栈)。"""
        stack_hash = CrashDeduplicator.compute_stack_hash(stack_frames)
        return hashlib.sha256(f"{crash_type}:{stack_hash}".encode()).hexdigest()[:16]

    @staticmethod
    def minimize_input(input_data: bytes, test_func: Callable) -> bytes:
        """最小化输入 (delta debugging 简化版)。

        Args:
            input_data: 触发崩溃的输入
            test_func: 测试函数 (返回 True = 仍崩溃)
        """
        if not test_func(input_data):
            return input_data  # 无法复现 → 不最小化

        # 逐字节删除 (简化 delta debugging)
        minimized = input_data
        chunk_size = max(1, len(minimized) // 4)

        while chunk_size >= 1:
            i = 0
            while i < len(minimized):
                candidate = minimized[:i] + minimized[i + chunk_size :]
                if candidate and test_func(candidate):
                    minimized = candidate
                else:
                    i += chunk_size
            chunk_size //= 2
            if chunk_size == 0:
                break

        return minimized


class CorpusManager:
    """语料管理器 (OSS-Fuzz 模式)。

    模式吸收要点:
    1. 覆盖率去重: 相同覆盖指纹的输入只保留一个
    2. 语料增长: 新覆盖 → 添加
    3. 大小优先: 同覆盖时保留小输入
    """

    def __init__(self) -> None:
        self._entries: Dict[str, CorpusEntry] = {}  # coverage_hash → entry

    def add(self, input_data: bytes, coverage_hash: str) -> bool:
        """添加输入 (覆盖率去重)。

        Returns:
            True = 新增 (新覆盖), False = 去重跳过
        """
        entry = CorpusEntry(
            input_data=input_data,
            coverage_hash=coverage_hash,
            size=len(input_data),
        )

        if coverage_hash in self._entries:
            # 已有同覆盖 → 保留更小的
            existing = self._entries[coverage_hash]
            if entry.size < existing.size:
                self._entries[coverage_hash] = entry
                return False
            return False

        self._entries[coverage_hash] = entry
        return True

    def get_corpus(self) -> List[CorpusEntry]:
        """获取全部语料。"""
        return list(self._entries.values())

    @property
    def size(self) -> int:
        return len(self._entries)


class FuzzingGate:
    """fuzzing CI 门控 (OSS-Fuzz 模式)。

    模式吸收要点:
    1. 门控规则: 新崩溃 → 阻断; 覆盖率下降 → 警告
    2. 崩溃分类: 已知 vs 新增
    3. 语料基线: 与上次 CI 对比
    """

    def __init__(self, known_crash_hashes: Optional[set] = None) -> None:
        self.known_crashes = known_crash_hashes or set()

    def run_fuzz_gate(
        self,
        crashes: List[Tuple[str, List[str]]],  # (crash_type, stack_frames)
        corpus_size: int,
        baseline_corpus_size: int = 0,
        coverage_gain: float = 0.0,
    ) -> GateResult:
        """运行门控检查。

        Args:
            crashes: 崩溃列表
            corpus_size: 当前语料大小
            baseline_corpus_size: 基线语料大小
            coverage_gain: 覆盖率增量
        """
        unique_hashes = set()
        new_crashes = 0

        for crash_type, stack_frames in crashes:
            crash_hash = CrashDeduplicator.compute_crash_hash(crash_type, stack_frames)
            unique_hashes.add(crash_hash)
            if crash_hash not in self.known_crashes:
                new_crashes += 1

        # 门控规则
        passed = True
        reason = ""

        if new_crashes > 0:
            passed = False
            reason = f"{new_crashes} new crash(es) detected"

        if corpus_size < baseline_corpus_size:
            passed = False
            reason += f"; corpus regression ({corpus_size} < {baseline_corpus_size})"

        return GateResult(
            passed=passed,
            total_crashes=len(crashes),
            unique_crashes=len(unique_hashes),
            new_crashes=new_crashes,
            corpus_size=corpus_size,
            coverage_gain=coverage_gain,
            blocking_reason=reason,
        )


__all__ = [
    "CrashReport",
    "CorpusEntry",
    "GateResult",
    "CrashDeduplicator",
    "CorpusManager",
    "FuzzingGate",
]
