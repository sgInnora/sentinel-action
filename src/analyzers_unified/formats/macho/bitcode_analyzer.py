#!/usr/bin/env python3
"""
LLVM Bitcode 分析引擎 (N15)

纯Python实现的LLVM Bitcode解析和分析引擎。
支持:
- Bitcode段检测和提取（__LLVM,__bitcode section）
- Bitcode版本和编译器信息解析
- 符号表恢复（从Bitcode重建部分符号信息）
- 优化级别检测（O0/O1/O2/O3/Os/Oz）
- 安全相关特征检测：stack protector、ASAN、TSAN、UBSAN标记
- Bitcode strip状态检测
- 风险评分（0-10）和摘要
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Enums and Constants
# ---------------------------------------------------------------------------


class BitcodeStatus(Enum):
    """Bitcode状态枚举"""

    PRESENT = "present"  # Bitcode存在
    STRIPPED = "stripped"  # Bitcode已被删除
    PARTIAL = "partial"  # 部分Bitcode（某些架构缺失）
    MISSING = "missing"  # 未找到Bitcode


class OptimizationLevel(Enum):
    """编译优化级别枚举"""

    O0 = "O0"  # 无优化
    O1 = "O1"  # 最小优化
    O2 = "O2"  # 一般优化
    O3 = "O3"  # 完全优化
    OS = "Os"  # 大小优化
    OZ = "Oz"  # 最小大小优化
    UNKNOWN = "unknown"


class SanitizeFlag(Enum):
    """Sanitizer标记枚举"""

    ASAN = "asan"  # Address Sanitizer
    TSAN = "tsan"  # Thread Sanitizer
    UBSAN = "ubsan"  # Undefined Behavior Sanitizer
    MSAN = "msan"  # Memory Sanitizer
    STACK_PROTECTOR = "stack_protector"  # Stack canary
    NONE = "none"


# Bitcode magic numbers
BITCODE_MAGIC = b"\xde"  # Bitcode wrapper magic
BITCODE_MAGIC_2 = b"BC"  # Alternative bitcode magic

# Feature detection patterns
SANITIZER_PATTERNS = {
    b"__asan_": "asan",
    b"__ubsan_": "ubsan",
    b"__tsan_": "tsan",
    b"__msan_": "msan",
    b"stack_check": "stack_protector",
}

OPTIMIZATION_PATTERNS = {
    b"-O0": OptimizationLevel.O0,
    b"-O1": OptimizationLevel.O1,
    b"-O2": OptimizationLevel.O2,
    b"-O3": OptimizationLevel.O3,
    b"-Os": OptimizationLevel.OS,
    b"-Oz": OptimizationLevel.OZ,
}

COMPILER_PATTERNS = {
    b"clang": "clang",
    b"gcc": "gcc",
    b"swift": "swift",
    b"llvm": "llvm",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class BitcodeInfo:
    """Bitcode信息"""

    status: BitcodeStatus = BitcodeStatus.MISSING
    version: str = ""  # Bitcode版本 (e.g., "3.0")
    compiler: str = ""  # 编译器 (e.g., "clang")
    compiler_version: str = ""  # 编译器版本
    optimization: OptimizationLevel = OptimizationLevel.UNKNOWN
    sanitize_flags: List[SanitizeFlag] = field(default_factory=list)
    symbol_count: int = 0  # 恢复的符号数
    section_size: int = 0  # Bitcode段大小（字节）
    has_debug_info: bool = False  # 是否包含调试信息
    is_stripped: bool = False  # 是否已strip


@dataclass
class BitcodeFinding:
    """Bitcode发现项"""

    finding_type: str  # 发现类型 (e.g., "missing_sanitizer")
    severity: str  # 严重级别 (low, medium, high, critical)
    description: str  # 描述
    evidence: str = ""  # 证据


@dataclass
class BitcodeResult:
    """Bitcode分析结果"""

    bitcode_info: BitcodeInfo = field(default_factory=BitcodeInfo)
    findings: List[BitcodeFinding] = field(default_factory=list)
    recovered_symbols: List[str] = field(default_factory=list)
    risk_score: float = 0.0  # 风险评分 0-10
    risk_summary: str = ""  # 风险摘要
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Bitcode Analyzer
# ---------------------------------------------------------------------------


class BitcodeAnalyzer:
    """LLVM Bitcode分析引擎"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.verifier_record_offset = 0

    def analyze(
        self,
        sections: Dict[str, bytes],
        symbols: List[str],
        binary_info: Dict[str, Any],
        strings: List[str],
    ) -> BitcodeResult:
        """
        分析Bitcode段并生成结果。

        Args:
            sections: 二进制段数据 {segment_name: data}
            symbols: 符号列表
            binary_info: 二进制文件信息
            strings: 字符串列表

        Returns:
            BitcodeResult: 分析结果
        """
        result = BitcodeResult()

        # 查找Bitcode段
        bitcode_data = self._find_bitcode_section(sections)

        if bitcode_data is None:
            result.bitcode_info.status = BitcodeStatus.MISSING
            result.findings.append(
                BitcodeFinding(
                    finding_type="no_bitcode",
                    severity="high",
                    description="No LLVM bitcode found in binary",
                    evidence="Searched __LLVM,__bitcode section but not found",
                )
            )
            result.risk_score = 7.0
            result.risk_summary = (
                "Binary does not contain LLVM bitcode for reverse engineering protection"
            )
            return result

        result.bitcode_info.section_size = len(bitcode_data)
        result.bitcode_info.status = BitcodeStatus.PRESENT

        # 解析bitcode版本和编译器信息
        self._parse_bitcode_header(bitcode_data, result)

        # 检测优化级别
        self._detect_optimization_level(bitcode_data, strings, result)

        # 检测安全特性
        self._detect_sanitizers(bitcode_data, strings, result)

        # 恢复符号表
        self._recover_symbols(bitcode_data, symbols, result)

        # 检测strip状态
        self._detect_strip_status(bitcode_data, result)

        # 生成发现项和评分
        self._generate_findings(result)

        # 计算风险评分
        self._calculate_risk_score(result)

        return result

    def _find_bitcode_section(self, sections: Dict[str, bytes]) -> Optional[bytes]:
        """查找Bitcode段"""
        # 常见的Bitcode段名称
        bitcode_names = [
            "__LLVM,__bitcode",
            "__LLVM.__bitcode",
            "__bitcode",
            "__llvm_bitcode",
        ]

        for name in bitcode_names:
            if name in sections:
                return sections[name]

        # 尝试查找包含BC magic的任何段
        for name, data in sections.items():
            if b"BC\xc0\xde" in data or data.startswith(b"\xde"):
                return data

        return None

    def _parse_bitcode_header(self, data: bytes, result: BitcodeResult) -> None:
        """解析Bitcode头部信息"""
        if len(data) < 4:
            result.warnings.append("Bitcode data too small")
            return

        # 检查bitcode magic
        if data.startswith(b"BC\xc0\xde"):
            # Wrapped bitcode format
            result.bitcode_info.version = "3.0"
            offset = 4

            # 尝试提取版本信息
            if len(data) >= 8:
                try:
                    version_num = struct.unpack("<I", data[4:8])[0]
                    major = version_num >> 4
                    minor = version_num & 0xF
                    if major > 0 or minor > 0:
                        result.bitcode_info.version = f"{major}.{minor}"
                except Exception:
                    pass
        elif data[0:1] == b"\xde":
            # Raw bitcode
            result.bitcode_info.version = "2.0"

        # 从bitcode内容推断编译器信息
        for compiler_magic, compiler_name in COMPILER_PATTERNS.items():
            if compiler_magic in data:
                result.bitcode_info.compiler = compiler_name
                break

        # 检测调试信息
        result.bitcode_info.has_debug_info = b"DBG" in data or b"debug" in data.lower()

    def _detect_optimization_level(
        self, data: bytes, strings: List[str], result: BitcodeResult
    ) -> None:
        """检测编译优化级别"""
        # 从strings中查找优化级别标记
        for opt_pattern, opt_level in OPTIMIZATION_PATTERNS.items():
            for s in strings:
                if opt_pattern.decode("utf-8", errors="ignore") in s:
                    result.bitcode_info.optimization = opt_level
                    return

        # 从bitcode数据中查找优化标记
        for opt_pattern, opt_level in OPTIMIZATION_PATTERNS.items():
            if opt_pattern in data:
                result.bitcode_info.optimization = opt_level
                return

        # 基于bitcode大小和结构的启发式检测
        # 未优化的bitcode通常更大
        if len(data) > 100000:
            result.bitcode_info.optimization = OptimizationLevel.O0
        else:
            result.bitcode_info.optimization = OptimizationLevel.O2

    def _detect_sanitizers(self, data: bytes, strings: List[str], result: BitcodeResult) -> None:
        """检测Sanitizer标记"""
        detected_sanitizers = set()

        # 从strings中查找sanitizer符号
        for s in strings:
            for pattern, sanitizer_name in SANITIZER_PATTERNS.items():
                if pattern.decode("utf-8", errors="ignore") in s:
                    detected_sanitizers.add(sanitizer_name)

        # 从bitcode数据中查找sanitizer符号
        for pattern, sanitizer_name in SANITIZER_PATTERNS.items():
            if pattern in data:
                detected_sanitizers.add(sanitizer_name)

        # 转换为枚举
        for sanitizer in detected_sanitizers:
            try:
                result.bitcode_info.sanitize_flags.append(SanitizeFlag(sanitizer))
            except ValueError:
                pass

        # 如果没有检测到sanitizer，默认为NONE
        if not result.bitcode_info.sanitize_flags:
            result.bitcode_info.sanitize_flags = [SanitizeFlag.NONE]

    def _recover_symbols(self, data: bytes, symbols: List[str], result: BitcodeResult) -> None:
        """恢复符号表"""
        recovered = []

        # 从bitcode中提取可能的函数名和变量名
        # 查找常见的符号模式
        patterns = [
            rb"_Z[\w\d_]+",  # Mangled C++ symbols
            rb"[_a-zA-Z][_a-zA-Z0-9]{2,}",  # General identifiers
        ]

        for pattern_bytes in patterns:
            try:
                import re as regex_module

                # 简化的正则表达式
                if pattern_bytes == rb"_Z[\w\d_]+":
                    # 查找mangled symbols
                    matches = regex_module.findall(rb"_Z[a-zA-Z0-9_]{4,}", data)
                    for match in matches:
                        try:
                            sym = match.decode("utf-8", errors="ignore")
                            if sym not in recovered and len(sym) > 3:
                                recovered.append(sym)
                        except Exception:
                            pass
            except Exception:
                pass

        # 从输入symbols中也恢复一些
        for sym in symbols:
            if len(sym) > 2 and sym not in recovered:
                recovered.append(sym)

        # 限制返回的数量
        result.recovered_symbols = recovered[:50]
        result.bitcode_info.symbol_count = len(result.recovered_symbols)

    def _detect_strip_status(self, data: bytes, result: BitcodeResult) -> None:
        """检测Bitcode是否被strip"""
        # 检查调试信息
        if not result.bitcode_info.has_debug_info:
            result.bitcode_info.is_stripped = True
        else:
            result.bitcode_info.is_stripped = False

    def _generate_findings(self, result: BitcodeResult) -> None:
        """生成安全发现项"""
        # 检查缺失的安全特性
        if SanitizeFlag.ASAN not in result.bitcode_info.sanitize_flags:
            result.findings.append(
                BitcodeFinding(
                    finding_type="missing_asan",
                    severity="medium",
                    description="Address Sanitizer (ASAN) not enabled during compilation",
                    evidence="No __asan_ symbols found in bitcode",
                )
            )

        if SanitizeFlag.UBSAN not in result.bitcode_info.sanitize_flags:
            result.findings.append(
                BitcodeFinding(
                    finding_type="missing_ubsan",
                    severity="medium",
                    description="Undefined Behavior Sanitizer (UBSAN) not enabled",
                    evidence="No __ubsan_ symbols found in bitcode",
                )
            )

        # 检查strip状态
        if result.bitcode_info.is_stripped:
            result.findings.append(
                BitcodeFinding(
                    finding_type="bitcode_stripped",
                    severity="low",
                    description="Bitcode debug information has been stripped",
                    evidence="No debug symbols found in bitcode",
                )
            )

        # 检查优化级别
        if result.bitcode_info.optimization == OptimizationLevel.O0:
            result.findings.append(
                BitcodeFinding(
                    finding_type="no_optimization",
                    severity="medium",
                    description="Binary compiled without optimization (O0)",
                    evidence=f"Detected optimization level: {result.bitcode_info.optimization.value}",
                )
            )

        # 检查栈保护
        if SanitizeFlag.STACK_PROTECTOR not in result.bitcode_info.sanitize_flags:
            result.findings.append(
                BitcodeFinding(
                    finding_type="missing_stack_protector",
                    severity="low",
                    description="Stack canary/protector not detected",
                    evidence="No stack protection symbols in bitcode",
                )
            )

    def _calculate_risk_score(self, result: BitcodeResult) -> None:
        """计算风险评分"""
        score = 0.0

        # 基础分：状态
        if result.bitcode_info.status == BitcodeStatus.MISSING:
            score = 7.0  # 无bitcode可能允许反编译
        elif result.bitcode_info.status == BitcodeStatus.STRIPPED:
            score = 3.0  # Strip降低可分析性
        elif result.bitcode_info.status == BitcodeStatus.PARTIAL:
            score = 5.0  # 部分bitcode
        else:
            score = 4.0  # 完整bitcode存在

        # 优化级别加分（O0最坏）
        if result.bitcode_info.optimization == OptimizationLevel.O0:
            score += 2.0
        elif result.bitcode_info.optimization == OptimizationLevel.O3:
            score -= 1.0  # O3优化有助于保护

        # 安全特性减分
        sanitizer_count = len(
            [s for s in result.bitcode_info.sanitize_flags if s != SanitizeFlag.NONE]
        )
        if sanitizer_count >= 2:
            score -= 2.0
        elif sanitizer_count == 1:
            score -= 1.0

        # 符号数量加分（更多符号意味着更容易分析）
        if result.bitcode_info.symbol_count > 100:
            score += 2.0
        elif result.bitcode_info.symbol_count > 50:
            score += 1.0

        # 调试信息加分
        if result.bitcode_info.has_debug_info:
            score += 2.0

        # 限制在0-10范围内
        result.risk_score = max(0.0, min(10.0, score))

        # 生成摘要
        if result.risk_score >= 8.0:
            result.risk_summary = (
                "Very high risk - bitcode highly vulnerable to reverse engineering"
            )
        elif result.risk_score >= 6.0:
            result.risk_summary = (
                "High risk - bitcode vulnerable to analysis and reverse engineering"
            )
        elif result.risk_score >= 4.0:
            result.risk_summary = (
                "Medium risk - bitcode provides some protection but has weaknesses"
            )
        elif result.risk_score >= 2.0:
            result.risk_summary = "Low risk - bitcode reasonably protected against analysis"
        else:
            result.risk_summary = (
                "Very low risk - bitcode well protected against reverse engineering"
            )

    def get_summary(self) -> str:
        """获取分析摘要（用于对象方法调用）"""
        return "BitcodeAnalyzer - LLVM Bitcode analysis engine"
