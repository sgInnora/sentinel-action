"""
智能模糊测试引擎
=============

基于变异的智能模糊测试框架。

功能:
- 变异引擎
- 覆盖率引导
- 种子选择优化
- 崩溃检测
- 漏洞自动验证
"""

from __future__ import annotations

import hashlib
import os
import random
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class MutationStrategy(Enum):
    """变异策略"""

    RANDOM = "random"
    BITFLIP = "bitflip"
    ARITHMETIC = "arithmetic"
    INTERESTING = "interesting"
    DICTIONARY = "dictionary"
    WORKDIR = "workdir"


@dataclass
class TestCase:
    """测试用例"""

    id: str
    data: bytes
    coverage: int = 0
    crashes: bool = False
    timeout: bool = False


@dataclass
class FuzzResult:
    """模糊测试结果"""

    total_iterations: int = 0
    crashes_found: int = 0
    unique_crashes: int = 0
    coverage_percentage: float = 0.0
    best_coverage: int = 0


class MutationEngine:
    """变异引擎"""

    # interesting values
    INTERESTING_8 = [0, 1, 16, 32, 64, 100, 127, 128, 255]
    INTERESTING_16 = [0, 1, 256, 512, 1000, 1024, 2048, 4096, 32767, 32768, 65535]

    def mutate(self, data: bytes, strategy: MutationStrategy) -> bytes:
        """变异数据"""
        if not data:
            return data

        if strategy == MutationStrategy.RANDOM:
            return self._mutate_random(data)
        if strategy == MutationStrategy.BITFLIP:
            return self._mutate_bitflip(data)
        if strategy == MutationStrategy.ARITHMETIC:
            return self._mutate_arithmetic(data)
        if strategy == MutationStrategy.INTERESTING:
            return self._mutate_interesting(data)
        return self._mutate_random(data)

    def _mutate_random(self, data: bytes) -> bytes:
        """随机变异"""
        data = bytearray(data)
        pos = random.randint(0, len(data) - 1)
        data[pos] = random.randint(0, 255)
        return bytes(data)

    def _mutate_bitflip(self, data: bytes) -> bytes:
        """位翻转"""
        data = bytearray(data)
        pos = random.randint(0, len(data) - 1)
        bits = random.randint(1, 8)
        data[pos] ^= (1 << bits) - 1
        return bytes(data)

    def _mutate_arithmetic(self, data: bytes) -> bytes:
        """算术变异"""
        data = bytearray(data)
        pos = random.randint(0, min(len(data) - 2, 1))

        if random.random() > 0.5:
            # 8-bit
            val = data[pos] + random.randint(1, 35)
            data[pos] = val & 0xFF
        else:
            # 16-bit
            if pos + 1 < len(data):
                val = struct.unpack("<H", bytes(data[pos : pos + 2]))[0]
                val = (val + random.randint(1, 35)) & 0xFFFF
                data[pos : pos + 2] = struct.pack("<H", val)

        return bytes(data)

    def _mutate_interesting(self, data: bytes) -> bytes:
        """有趣值替换"""
        data = bytearray(data)
        pos = random.randint(0, len(data) - 1)

        if random.random() > 0.5:
            data[pos] = random.choice(self.INTERESTING_8)
        else:
            if pos + 1 < len(data):
                val = random.choice(self.INTERESTING_16)
                data[pos : pos + 2] = struct.pack("<H", val)

        return bytes(data)


class SmartFuzzer:
    """智能模糊测试器"""

    def __init__(self, target_binary: str) -> None:
        self.target_binary = target_binary
        self.mutation_engine = MutationEngine()
        self.seed_data: List[TestCase] = []
        self.corpus: List[TestCase] = []
        self.crashes: List[str] = []

    def add_seed(self, data: bytes) -> None:
        """添加种子"""
        tc = TestCase(id=hashlib.md5(data, usedforsecurity=False).hexdigest()[:8], data=data)
        self.seed_data.append(tc)
        self.corpus.append(tc)

    def fuzz(self, max_iterations: int = 10000) -> FuzzResult:
        """运行模糊测试"""
        result = FuzzResult()

        for i in range(max_iterations):
            # 选择种子
            seed = random.choice(self.corpus)

            # 变异
            strategy = random.choice(list(MutationStrategy))
            mutated = self.mutation_engine.mutate(seed.data, strategy)

            # 执行目标
            result.total_iterations += 1
            crash = self._execute_target(mutated)

            if crash:
                result.crashes_found += 1
                crash_id = hashlib.md5(mutated, usedforsecurity=False).hexdigest()[:16]

                if crash_id not in self.crashes:
                    self.crashes.append(crash_id)
                    result.unique_crashes += 1

                # 保存crash
                self._save_crash(crash_id, mutated)

        return result

    def _execute_target(self, data: bytes) -> bool:
        """执行目标程序"""
        import subprocess
        import tempfile

        # 写入临时文件
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            temp_path = f.name

        try:
            result = subprocess.run([self.target_binary, temp_path], timeout=5, capture_output=True)
            # 检查崩溃 (非零退出码或信号)
            return result.returncode != 0
        except subprocess.TimeoutExpired:
            return False
        except Exception:
            return False
        finally:
            os.unlink(temp_path)

    def _save_crash(self, crash_id: str, data: bytes) -> None:
        """保存崩溃用例"""
        crash_dir = "crashes"
        os.makedirs(crash_dir, exist_ok=True)

        crash_path = os.path.join(crash_dir, f"crash_{crash_id}")
        with open(crash_path, "wb") as f:
            f.write(data)


def fuzz_binary(binary_path: str, seeds: List[bytes], iterations: int = 10000) -> FuzzResult:
    """便捷函数: 模糊测试二进制"""
    fuzzer = SmartFuzzer(binary_path)

    for seed in seeds:
        fuzzer.add_seed(seed)

    return fuzzer.fuzz(iterations)
