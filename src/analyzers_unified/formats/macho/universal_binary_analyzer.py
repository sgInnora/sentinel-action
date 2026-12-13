#!/usr/bin/env python3
"""
Mach-O Universal Binary Analyzer (N13: Universal Binary分析器)

纯Python实现的Mach-O Fat/Universal Binary分析引擎。
支持:
- Fat Binary 结构解析 (magic, nfat_arch, 各架构信息)
- 架构识别 (x86_64, arm64, arm64e, armv7, i386 等)
- 架构间差异检测 (大小差异、section差异、导入差异)
- 安全特性跨架构比较 (PIE, ARC, Stack Canary 状态)
- 可疑架构包含检测 (不常见架构组合)
- 隐藏payload检测 (架构间gap空间、异常偏移)
- 风险评估 (0-10分)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# CPU Type Constants
# ---------------------------------------------------------------------------


class CpuType(IntEnum):
    """CPU类型枚举。"""

    I386 = 7
    X86_64 = 0x01000007
    POWERPC = 18
    POWERPC64 = 0x01000012
    ARM = 12
    ARMV7 = 12
    ARM64 = 0x0100000C
    ARM64E = 0x0200000C
    UNKNOWN = 0


CPU_TYPE_NAMES = {
    7: "i386",
    18: "ppc",
    12: "armv7",
    0x01000007: "x86_64",
    0x01000012: "ppc64",
    0x0100000C: "arm64",
    0x0200000C: "arm64e",
}

CPU_SUBTYPE_NAMES = {
    (7, 3): "i386",
    (0x01000007, 3): "x86_64",
    (12, 9): "armv7k",
    (12, 14): "armv7m",
    (12, 15): "armv7em",
    (0x0100000C, 0): "arm64",
    (0x0100000C, 1): "arm64e",
    (0x0100000C, 2): "arm64_32",
}

# FAT Binary Magic Numbers
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM = 0xBEBAFECA  # Swapped magic


# Common and suspicious architecture combinations
COMMON_ARCH_COMBOS = [
    ("x86_64", "arm64"),
    ("arm64", "armv7"),
    ("x86_64", "i386"),
]

SUSPICIOUS_ARCH_COMBOS = [
    # Too many architectures
    ("x86_64", "arm64", "armv7", "arm64e", "i386"),
    ("x86_64", "armv7", "arm64"),  # Missing i386, unusual combo
]


class ArchSeverity(IntEnum):
    """架构差异严重级别。"""

    CRITICAL = 9
    HIGH = 7
    MEDIUM = 5
    LOW = 3
    INFO = 1


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ArchSlice:
    """单个架构切片信息。"""

    cpu_type: int
    cpu_subtype: int
    offset: int
    size: int
    align: int
    name: str = ""

    def __post_init__(self) -> None:
        if not self.name:
            self.name = CPU_TYPE_NAMES.get(self.cpu_type, f"unknown_{self.cpu_type:#x}")


@dataclass
class ArchDifference:
    """架构间的差异。"""

    field: str
    arch1_name: str
    arch1_value: Any
    arch2_name: str
    arch2_value: Any
    severity: int
    description: str


@dataclass
class GapAnalysis:
    """架构间的gap分析。"""

    gap_start: int
    gap_size: int
    between_archs: Tuple[str, str]
    suspicious: bool = False


@dataclass
class UniversalBinaryResult:
    """Universal Binary分析结果。"""

    slices: List[ArchSlice] = field(default_factory=list)
    arch_count: int = 0
    total_size: int = 0
    arch_names: List[str] = field(default_factory=list)
    differences: List[ArchDifference] = field(default_factory=list)
    suspicious_findings: List[str] = field(default_factory=list)
    gap_analysis: List[GapAnalysis] = field(default_factory=list)
    risk_score: float = 0.0
    risk_summary: str = ""
    is_valid_fat: bool = False
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Universal Binary Analyzer
# ---------------------------------------------------------------------------


class UniversalBinaryAnalyzer:
    """Mach-O Universal Binary分析引擎。"""

    def analyze(
        self,
        fat_header: Optional[Dict] = None,
        slices: Optional[List[Dict]] = None,
        arch_features: Optional[Dict[str, Dict]] = None,
    ) -> UniversalBinaryResult:
        """分析Universal Binary。

        Args:
            fat_header: Fat header信息字典
                {
                    'magic': int,
                    'nfat_arch': int,
                }
            slices: 架构切片列表
                [
                    {
                        'cpu_type': int,
                        'cpu_subtype': int,
                        'offset': int,
                        'size': int,
                        'align': int,
                    },
                    ...
                ]
            arch_features: 各架构的安全特性
                {
                    'arm64': {
                        'has_pie': bool,
                        'has_arc': bool,
                        'has_canary': bool,
                    },
                    ...
                }
        """
        result = UniversalBinaryResult()

        # Validate and parse fat header
        if fat_header:
            self._process_fat_header(fat_header, result)
        else:
            result.is_valid_fat = False

        # Process architecture slices
        if slices:
            self._process_slices(slices, result)

        # Analyze architecture differences
        if len(result.slices) > 1:
            self._analyze_differences(result)

        # Compare security features
        if arch_features:
            self._compare_security_features(arch_features, result)

        # Detect suspicious patterns
        self._detect_suspicious_patterns(result)

        # Analyze gaps between architectures
        self._analyze_gaps(result)

        # Assess risk
        self._assess_risk(result)

        return result

    def analyze_raw(self, data: bytes) -> UniversalBinaryResult:
        """从原始二进制数据解析Universal Binary。

        Args:
            data: 完整的Fat Binary数据
        """
        result = UniversalBinaryResult()

        if len(data) < 8:
            result.warnings.append("Data too small to contain FAT header")
            return result

        # Parse FAT header
        magic = struct.unpack_from(">I", data, 0)[0]
        is_swapped = magic == FAT_CIGAM
        endian = "<" if is_swapped else ">"

        if magic not in (FAT_MAGIC, FAT_MAGIC_64, FAT_CIGAM):
            result.warnings.append(f"Invalid FAT magic: 0x{magic:08X}")
            return result

        result.is_valid_fat = True

        # Parse nfat_arch
        nfat_arch = struct.unpack_from(f"{endian}I", data, 4)[0]
        result.fat_header = {"magic": magic, "nfat_arch": nfat_arch}

        # Check if 64-bit FAT
        is_fat64 = magic == FAT_MAGIC_64

        # Parse architecture records
        offset = 8
        arch_records = []

        for i in range(nfat_arch):
            if is_fat64:
                # 64-bit FAT arch record: 4 + 4 + 8 + 8 + 4 + 4 = 32 bytes
                if offset + 32 > len(data):
                    break
                cpu_type = struct.unpack_from(f"{endian}I", data, offset)[0]
                cpu_subtype = struct.unpack_from(f"{endian}I", data, offset + 4)[0]
                arch_offset = struct.unpack_from(f"{endian}Q", data, offset + 8)[0]
                arch_size = struct.unpack_from(f"{endian}Q", data, offset + 16)[0]
                align = struct.unpack_from(f"{endian}I", data, offset + 24)[0]
                reserved = struct.unpack_from(f"{endian}I", data, offset + 28)[0]
                offset += 32
            else:
                # 32-bit FAT arch record: 4 + 4 + 4 + 4 + 4 = 20 bytes
                if offset + 20 > len(data):
                    break
                cpu_type = struct.unpack_from(f"{endian}I", data, offset)[0]
                cpu_subtype = struct.unpack_from(f"{endian}I", data, offset + 4)[0]
                arch_offset = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
                arch_size = struct.unpack_from(f"{endian}I", data, offset + 12)[0]
                align = struct.unpack_from(f"{endian}I", data, offset + 16)[0]
                offset += 20

            arch_name = CPU_TYPE_NAMES.get(cpu_type, f"unknown_{cpu_type:#x}")
            slice_info = ArchSlice(
                cpu_type=cpu_type,
                cpu_subtype=cpu_subtype,
                offset=arch_offset,
                size=arch_size,
                align=align,
                name=arch_name,
            )
            arch_records.append(slice_info)
            result.slices.append(slice_info)
            result.arch_names.append(arch_name)

        result.arch_count = len(arch_records)
        result.total_size = len(data)

        # Analyze architecture differences
        if len(result.slices) > 1:
            self._analyze_differences(result)

        # Detect suspicious patterns
        self._detect_suspicious_patterns(result)

        # Analyze gaps between architectures
        self._analyze_gaps(result)

        # Assess risk
        self._assess_risk(result)

        return result

    def get_summary(self, result: UniversalBinaryResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "is_valid_fat": result.is_valid_fat,
            "arch_count": result.arch_count,
            "arch_names": result.arch_names,
            "total_size": result.total_size,
            "slices": [
                {
                    "name": s.name,
                    "offset": s.offset,
                    "size": s.size,
                    "align": s.align,
                }
                for s in result.slices
            ],
            "differences_count": len(result.differences),
            "suspicious_findings": result.suspicious_findings,
            "gap_count": len(result.gap_analysis),
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: FAT Header Processing
    # -----------------------------------------------------------------------

    def _process_fat_header(self, fat_header: Dict, result: UniversalBinaryResult) -> None:
        """Process FAT header information."""
        magic = fat_header.get("magic", 0)

        if magic not in (FAT_MAGIC, FAT_MAGIC_64, FAT_CIGAM):
            result.warnings.append(f"Invalid FAT magic: 0x{magic:08X}")
            return

        result.is_valid_fat = True
        result.fat_header = fat_header

    # -----------------------------------------------------------------------
    # Internal: Slice Processing
    # -----------------------------------------------------------------------

    def _process_slices(self, slices: List[Dict], result: UniversalBinaryResult) -> None:
        """Process architecture slices."""
        for slice_dict in slices:
            cpu_type = slice_dict.get("cpu_type", 0)
            cpu_subtype = slice_dict.get("cpu_subtype", 0)
            offset = slice_dict.get("offset", 0)
            size = slice_dict.get("size", 0)
            align = slice_dict.get("align", 0)

            arch_name = CPU_TYPE_NAMES.get(cpu_type, f"unknown_{cpu_type:#x}")

            slice_info = ArchSlice(
                cpu_type=cpu_type,
                cpu_subtype=cpu_subtype,
                offset=offset,
                size=size,
                align=align,
                name=arch_name,
            )

            result.slices.append(slice_info)
            result.arch_names.append(arch_name)

        result.arch_count = len(result.slices)

    # -----------------------------------------------------------------------
    # Internal: Architecture Difference Analysis
    # -----------------------------------------------------------------------

    def _analyze_differences(self, result: UniversalBinaryResult) -> None:
        """Analyze differences between architectures."""
        if len(result.slices) < 2:
            return

        slices = result.slices

        # Compare each pair of architectures
        for i in range(len(slices)):
            for j in range(i + 1, len(slices)):
                slice1 = slices[i]
                slice2 = slices[j]

                # Size difference
                size_diff = abs(slice1.size - slice2.size)
                if size_diff > 0:
                    # Avoid division by zero
                    size_percentage = 0
                    if slice1.size > 0:
                        size_percentage = size_diff * 100 // slice1.size

                    severity = (
                        ArchSeverity.HIGH
                        if slice1.size > 0 and size_diff > slice1.size * 0.5
                        else (
                            ArchSeverity.MEDIUM
                            if slice1.size > 0 and size_diff > slice1.size * 0.1
                            else ArchSeverity.LOW
                        )
                    )
                    result.differences.append(
                        ArchDifference(
                            field="size",
                            arch1_name=slice1.name,
                            arch1_value=slice1.size,
                            arch2_name=slice2.name,
                            arch2_value=slice2.size,
                            severity=severity,
                            description=f"Size difference: {size_diff} bytes ({size_percentage}%)",
                        )
                    )

                # Offset gap analysis
                if slice1.offset + slice1.size != slice2.offset:
                    gap = slice2.offset - (slice1.offset + slice1.size)
                    if gap > 0:
                        result.differences.append(
                            ArchDifference(
                                field="gap",
                                arch1_name=slice1.name,
                                arch1_value=slice1.offset + slice1.size,
                                arch2_name=slice2.name,
                                arch2_value=slice2.offset,
                                severity=ArchSeverity.MEDIUM if gap > 1024 else ArchSeverity.LOW,
                                description=f"Gap of {gap} bytes between architectures",
                            )
                        )

    # -----------------------------------------------------------------------
    # Internal: Security Features Comparison
    # -----------------------------------------------------------------------

    def _compare_security_features(
        self, arch_features: Dict[str, Dict], result: UniversalBinaryResult
    ) -> None:
        """Compare security features across architectures."""
        arch_names = list(arch_features.keys())

        for i in range(len(arch_names)):
            for j in range(i + 1, len(arch_names)):
                arch1_name = arch_names[i]
                arch2_name = arch_names[j]
                features1 = arch_features[arch1_name]
                features2 = arch_features[arch2_name]

                # Compare PIE
                pie1 = features1.get("has_pie", False)
                pie2 = features2.get("has_pie", False)
                if pie1 != pie2:
                    result.suspicious_findings.append(
                        f"PIE mismatch: {arch1_name}={pie1}, {arch2_name}={pie2}"
                    )

                # Compare ARC
                arc1 = features1.get("has_arc", False)
                arc2 = features2.get("has_arc", False)
                if arc1 != arc2:
                    result.suspicious_findings.append(
                        f"ARC mismatch: {arch1_name}={arc1}, {arch2_name}={arc2}"
                    )

                # Compare Stack Canary
                canary1 = features1.get("has_canary", False)
                canary2 = features2.get("has_canary", False)
                if canary1 != canary2:
                    result.suspicious_findings.append(
                        f"Stack Canary mismatch: {arch1_name}={canary1}, {arch2_name}={canary2}"
                    )

    # -----------------------------------------------------------------------
    # Internal: Suspicious Pattern Detection
    # -----------------------------------------------------------------------

    def _detect_suspicious_patterns(self, result: UniversalBinaryResult) -> None:
        """Detect suspicious architecture combinations."""
        arch_combo = tuple(sorted(result.arch_names))

        # Check for suspicious combinations
        if arch_combo in SUSPICIOUS_ARCH_COMBOS:
            result.suspicious_findings.append(f"Suspicious architecture combination: {arch_combo}")

        # Check for unusual architectures
        unusual_archs = {arch for arch in result.arch_names if arch not in CPU_TYPE_NAMES.values()}
        if unusual_archs:
            result.suspicious_findings.append(f"Unusual architecture(s) detected: {unusual_archs}")

        # Check for excessive architectures
        if len(result.slices) > 4:
            result.suspicious_findings.append(
                f"Excessive architectures: {len(result.slices)} (typical: 2-3)"
            )

    # -----------------------------------------------------------------------
    # Internal: Gap Analysis
    # -----------------------------------------------------------------------

    def _analyze_gaps(self, result: UniversalBinaryResult) -> None:
        """Analyze gaps between architecture slices."""
        if len(result.slices) < 2:
            return

        sorted_slices = sorted(result.slices, key=lambda s: s.offset)

        for i in range(len(sorted_slices) - 1):
            current = sorted_slices[i]
            next_slice = sorted_slices[i + 1]

            gap_start = current.offset + current.size
            gap_size = next_slice.offset - gap_start

            if gap_size > 0:
                # Large gaps might indicate hidden payload
                suspicious = gap_size > 4096 or gap_size % 4096 != 0

                gap_info = GapAnalysis(
                    gap_start=gap_start,
                    gap_size=gap_size,
                    between_archs=(current.name, next_slice.name),
                    suspicious=suspicious,
                )
                result.gap_analysis.append(gap_info)

                if suspicious:
                    result.suspicious_findings.append(
                        f"Suspicious gap of {gap_size} bytes between {current.name} and {next_slice.name}"
                    )

    # -----------------------------------------------------------------------
    # Internal: Risk Assessment
    # -----------------------------------------------------------------------

    def _assess_risk(self, result: UniversalBinaryResult) -> None:
        """Assess overall risk score."""
        score = 0.0

        if not result.is_valid_fat:
            score = 3.0  # Set score directly, not add
            result.risk_summary = "Invalid FAT header"
            result.risk_score = min(score, 10.0)
            return

        # Unusual architecture count
        if len(result.slices) < 2:
            score += 1.0
        elif len(result.slices) > 4:
            score += 2.5

        # Suspicious findings
        score += len(result.suspicious_findings) * 1.5

        # Gap analysis
        for gap in result.gap_analysis:
            if gap.suspicious:
                score += 2.0

        # Architecture differences
        for diff in result.differences:
            if diff.severity >= ArchSeverity.HIGH:
                score += 1.5
            elif diff.severity >= ArchSeverity.MEDIUM:
                score += 0.8

        result.risk_score = min(score, 10.0)

        # Generate summary
        if result.risk_score >= 7.0:
            result.risk_summary = "CRITICAL: Multiple suspicious patterns detected"
        elif result.risk_score >= 5.0:
            result.risk_summary = "HIGH: Significant anomalies in architecture structure"
        elif result.risk_score >= 3.0:
            result.risk_summary = "MEDIUM: Some unusual characteristics detected"
        elif result.risk_score > 0:
            result.risk_summary = "LOW: Minor anomalies detected"
        else:
            result.risk_summary = "No significant risks detected"
