#!/usr/bin/env python3
"""
编译器识别器
============

通过特征模式识别二进制中使用的编译器、版本、优化级别和安全编译选项。

支持功能：
- 编译器检测 (GCC, Clang, MSVC, Go, Rust, Intel, ARM)
- 编译器版本识别
- 优化级别检测 (O0, O1, O2, O3, Os)
- 目标架构识别 (x86, x64, ARM, MIPS等)
- 编译标志提取
- 安全编译选项检测 (FORTIFY_SOURCE, Stack Canaries, RELRO, PIE, NX, ASLR)
- 缺失的安全保护识别

参考标准：
- GCC version signatures
- Clang/LLVM version patterns
- MSVC version codes
- GNU Binutils conventions
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class CompilerType(Enum):
    """编译器类型"""

    GCC = "gcc"
    CLANG = "clang"
    MSVC = "msvc"
    LLVM = "llvm"
    GO = "go"
    RUST = "rust"
    INTEL = "intel"
    ARM = "arm"
    UNKNOWN = "unknown"


class OptimizationLevel(Enum):
    """优化级别"""

    O0 = "O0"  # 无优化
    O1 = "O1"  # 基础优化
    O2 = "O2"  # 标准优化
    O3 = "O3"  # 最大优化
    OS = "Os"  # 大小优化
    OZ = "Oz"  # 极限大小优化
    UNKNOWN = "unknown"


class TargetArch(Enum):
    """目标架构"""

    X86 = "i386"
    X86_64 = "x86_64"
    ARM = "arm"
    AARCH64 = "aarch64"
    MIPS = "mips"
    MIPS64 = "mips64"
    PPC = "powerpc"
    SPARC = "sparc"
    UNKNOWN = "unknown"


class SecurityLevel(Enum):
    """安全级别"""

    VERY_HIGH = "very_high"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    CRITICAL_MISSING = "critical_missing"


# ─── Data Classes ────────────────────────────────────────────────────


@dataclass
class CompilerInfo:
    """编译器信息"""

    name: CompilerType
    version: str = "unknown"
    optimization_level: OptimizationLevel = OptimizationLevel.UNKNOWN
    target_arch: TargetArch = TargetArch.UNKNOWN
    flags: List[str] = field(default_factory=list)
    confidence: float = 0.0  # 0.0-1.0


@dataclass
class SecurityFlags:
    """安全编译标志"""

    has_fortify_source: bool = False
    has_stack_canary: bool = False
    has_relro: bool = False  # RELRO (Read-Only Relocations)
    has_pie: bool = False  # Position Independent Executable
    has_nx: bool = False  # NX bit / DEP
    has_aslr: bool = False  # Address Space Layout Randomization
    has_rpath_hardening: bool = False
    has_ubsan: bool = False  # UndefinedBehaviorSanitizer
    has_asan: bool = False  # AddressSanitizer
    has_msan: bool = False  # MemorySanitizer
    has_tsan: bool = False  # ThreadSanitizer
    has_cfi: bool = False  # Control Flow Integrity


@dataclass
class CompilerIdResult:
    """编译器识别结果"""

    compiler: CompilerInfo = field(default_factory=lambda: CompilerInfo(CompilerType.UNKNOWN))
    linker: str = ""  # 链接器名称
    build_system: str = ""  # 构建系统 (make, cmake, ninja等)
    security_flags: SecurityFlags = field(default_factory=SecurityFlags)
    missing_protections: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    overall_security_level: SecurityLevel = SecurityLevel.MEDIUM


# ─── Detection Patterns ────────────────────────────────────────────────

# GCC特征
GCC_PATTERNS = [
    rb"GCC: \(GNU\)",
    rb"gcc version",
    rb"GNU C Compiler",
    rb".LC\d+",  # GCC string table marker
    rb"__gmon_start__",  # GCC初始化标记
]

# Clang特征
CLANG_PATTERNS = [
    rb"clang",
    rb"Clang",
    rb"LLVM",
    rb"__clang__",
]

# MSVC特征
MSVC_PATTERNS = [
    rb"Microsoft",
    rb"Visual C\+\+",
    rb"MSVC",
    rb"PDBStream",
]

# Go特征
GO_PATTERNS = [
    rb"go\.string",
    rb"Go build ID:",
    rb"runtime\.",
    rb"go version",
]

# Rust特征
RUST_PATTERNS = [
    rb"rustc",
    rb"Rust",
    rb"_ZN4core",
    rb"_ZN5alloc",
    rb"_ZN3std",
]

# 优化级别模式
OPTIMIZATION_PATTERNS = {
    OptimizationLevel.O0: [rb"-O0", rb"/Od"],
    OptimizationLevel.O1: [rb"-O1"],
    OptimizationLevel.O2: [rb"-O2", rb"/O2"],
    OptimizationLevel.O3: [rb"-O3", rb"/O3"],
    OptimizationLevel.OS: [rb"-Os", rb"/Oy"],
}

# 架构模式
ARCH_PATTERNS = {
    TargetArch.X86: [rb"i386", rb"i686", rb"x86"],
    TargetArch.X86_64: [rb"x86_64", rb"x86-64", rb"amd64"],
    TargetArch.ARM: [rb"arm", rb"armv[5-8]", rb"ARM"],
    TargetArch.AARCH64: [rb"aarch64", rb"ARM64"],
    TargetArch.MIPS: [rb"mips", rb"MIPS"],
    TargetArch.MIPS64: [rb"mips64"],
    TargetArch.PPC: [rb"powerpc", rb"ppc"],
}

# 安全标志模式
SECURITY_FLAG_PATTERNS = {
    "has_fortify_source": [rb"_FORTIFY_SOURCE", rb"__fortify_function"],
    "has_stack_canary": [rb"__stack_chk_fail", rb"__stack_chk_guard"],
    "has_relro": [rb"GNU_RELRO", rb"\.relro"],
    "has_pie": [rb"Position Independent Executable", rb"PIE"],
    "has_nx": [rb"NX", rb"DEP", rb"W\^X"],
    "has_aslr": [rb"ASLR", rb"Address Space Layout"],
    "has_ubsan": [rb"ubsan", rb"UndefinedBehaviorSanitizer"],
    "has_asan": [rb"asan", rb"AddressSanitizer"],
    "has_msan": [rb"msan", rb"MemorySanitizer"],
    "has_tsan": [rb"tsan", rb"ThreadSanitizer"],
    "has_cfi": [rb"CFI", rb"Control Flow Guard"],
}


# ─── Compiler Identifier ──────────────────────────────────────────────


class CompilerIdentifier:
    """编译器识别器"""

    def __init__(self) -> None:
        """初始化识别器"""
        self.gcc_patterns = [re.compile(p, re.IGNORECASE) for p in GCC_PATTERNS]
        self.clang_patterns = [re.compile(p, re.IGNORECASE) for p in CLANG_PATTERNS]
        self.msvc_patterns = [re.compile(p, re.IGNORECASE) for p in MSVC_PATTERNS]
        self.go_patterns = [re.compile(p, re.IGNORECASE) for p in GO_PATTERNS]
        self.rust_patterns = [re.compile(p, re.IGNORECASE) for p in RUST_PATTERNS]

    def analyze(
        self,
        binary_content: bytes,
        strings: Optional[List[str]] = None,
    ) -> CompilerIdResult:
        """
        完整的编译器识别分析

        Args:
            binary_content: ELF二进制数据
            strings: 二进制中提取的字符串（可选）

        Returns:
            CompilerIdResult: 识别结果
        """
        result = CompilerIdResult()

        try:
            # 检测编译器
            compiler = self.detect_compiler(binary_content, strings)
            result.compiler = compiler

            # 检测版本
            version = self.extract_version(binary_content)
            result.compiler.version = version

            # 检测优化级别
            opt_level = self.detect_optimization_level(binary_content)
            result.compiler.optimization_level = opt_level

            # 检测架构
            arch = self.detect_architecture(binary_content)
            result.compiler.target_arch = arch

            # 检测链接器
            linker = self.detect_linker(binary_content)
            result.linker = linker

            # 检测构建系统
            build_sys = self.detect_build_system(binary_content)
            result.build_system = build_sys

            # 检测安全标志
            security_flags = self.detect_security_flags(binary_content)
            result.security_flags = security_flags

            # 计算缺失的保护
            result.missing_protections = self.identify_missing_protections(security_flags)

            # 生成建议
            result.recommendations = self.generate_recommendations(
                compiler,
                security_flags,
                result.missing_protections,
            )

            # 计算总体安全级别
            result.overall_security_level = self.calculate_security_level(security_flags)

        except Exception as e:
            logger.error(f"编译器识别失败: {e}")

        return result

    def detect_compiler(
        self,
        binary_content: bytes,
        strings: Optional[List[str]] = None,
    ) -> CompilerInfo:
        """
        检测编译器类型

        Args:
            binary_content: ELF二进制数据
            strings: 提取的字符串

        Returns:
            编译器信息
        """
        # 检查字符串
        if strings:
            binary_str = " ".join(strings).lower()
        else:
            binary_str = binary_content.decode("latin1", errors="ignore").lower()

        # Go检测
        if self.count_matches(binary_content, GO_PATTERNS) >= 2:
            return CompilerInfo(
                name=CompilerType.GO,
                confidence=0.95,
            )

        # Rust检测
        if self.count_matches(binary_content, RUST_PATTERNS) >= 2:
            return CompilerInfo(
                name=CompilerType.RUST,
                confidence=0.95,
            )

        # Clang检测
        clang_score = self.count_matches(binary_content, CLANG_PATTERNS)
        if clang_score >= 2 or "clang" in binary_str:
            return CompilerInfo(
                name=CompilerType.CLANG,
                confidence=min(0.95, clang_score / 5),
            )

        # GCC检测
        gcc_score = self.count_matches(binary_content, GCC_PATTERNS)
        if gcc_score >= 2 or "gcc" in binary_str or "__gmon_start__" in binary_str:
            return CompilerInfo(
                name=CompilerType.GCC,
                confidence=min(0.95, gcc_score / 5),
            )

        # MSVC检测
        if self.count_matches(binary_content, MSVC_PATTERNS) >= 1:
            return CompilerInfo(
                name=CompilerType.MSVC,
                confidence=0.85,
            )

        # 默认
        return CompilerInfo(
            name=CompilerType.UNKNOWN,
            confidence=0.0,
        )

    def extract_version(self, binary_content: bytes) -> str:
        """
        提取编译器版本

        Args:
            binary_content: ELF二进制数据

        Returns:
            版本字符串
        """
        # GCC版本模式
        gcc_version_pattern = rb"gcc\s+version\s+([\d.]+)"
        match = re.search(gcc_version_pattern, binary_content, re.IGNORECASE)
        if match:
            return match.group(1).decode("latin1", errors="ignore")

        # Clang版本模式
        clang_version_pattern = rb"clang\s+version\s+([\d.]+)"
        match = re.search(clang_version_pattern, binary_content, re.IGNORECASE)
        if match:
            return match.group(1).decode("latin1", errors="ignore")

        # Rust版本模式
        rust_version_pattern = rb"rustc\s+([\d.]+)"
        match = re.search(rust_version_pattern, binary_content, re.IGNORECASE)
        if match:
            return match.group(1).decode("latin1", errors="ignore")

        return "unknown"

    def detect_optimization_level(self, binary_content: bytes) -> OptimizationLevel:
        """
        检测优化级别

        Args:
            binary_content: ELF二进制数据

        Returns:
            优化级别
        """
        # 检查优化标志
        for opt_level, patterns in OPTIMIZATION_PATTERNS.items():
            for pattern in patterns:
                if pattern in binary_content:
                    return opt_level

        # 启发式：检查节大小和符号数量推断优化级别
        if b".debug_info" in binary_content:
            return OptimizationLevel.O0

        # 计算节的压缩率推断优化级别
        text_section = binary_content.find(b".text")
        if text_section > 0:
            # 简化估计
            return OptimizationLevel.O2

        return OptimizationLevel.UNKNOWN

    def detect_architecture(self, binary_content: bytes) -> TargetArch:
        """
        检测目标架构

        Args:
            binary_content: ELF二进制数据

        Returns:
            目标架构
        """
        # ELF header machine type
        if len(binary_content) > 20:
            machine_type = int.from_bytes(binary_content[18:20], byteorder="little")

            # x86_64
            if machine_type == 0x3E:
                return TargetArch.X86_64
            # x86 (i386)
            if machine_type == 0x03:
                return TargetArch.X86
            # ARM
            if machine_type == 0x28:
                return TargetArch.ARM
            # AARCH64
            if machine_type == 0xB7:
                return TargetArch.AARCH64
            # MIPS
            if machine_type == 0x08:
                return TargetArch.MIPS

        # 基于字符串匹配的后备方案
        for arch, patterns in ARCH_PATTERNS.items():
            for pattern in patterns:
                if pattern in binary_content:
                    return arch

        return TargetArch.UNKNOWN

    def detect_linker(self, binary_content: bytes) -> str:
        """
        检测链接器

        Args:
            binary_content: ELF二进制数据

        Returns:
            链接器名称
        """
        linker_patterns = {
            "ld-linux": rb"ld-linux",
            "ld-musl": rb"ld-musl",
            "lld": rb"lld",
            "gold": rb"gold",
            "mold": rb"mold",
        }

        for linker_name, pattern in linker_patterns.items():
            if pattern in binary_content:
                return linker_name

        return "unknown"

    def detect_build_system(self, binary_content: bytes) -> str:
        """
        检测构建系统

        Args:
            binary_content: ELF二进制数据

        Returns:
            构建系统名称
        """
        build_systems = {
            "cmake": rb"CMakeLists",
            "make": rb"Makefile",
            "ninja": rb"ninja",
            "bazel": rb"WORKSPACE",
            "cargo": rb"Cargo.toml",
        }

        for build_sys, marker in build_systems.items():
            if marker in binary_content:
                return build_sys

        return "unknown"

    def detect_security_flags(self, binary_content: bytes) -> SecurityFlags:
        """
        检测安全编译标志

        Args:
            binary_content: ELF二进制数据

        Returns:
            安全标志
        """
        flags = SecurityFlags()

        for flag_name, patterns in SECURITY_FLAG_PATTERNS.items():
            for pattern in patterns:
                if pattern in binary_content:
                    setattr(flags, flag_name, True)
                    break

        return flags

    def identify_missing_protections(self, flags: SecurityFlags) -> List[str]:
        """
        识别缺失的安全保护

        Args:
            flags: 安全标志

        Returns:
            缺失保护列表
        """
        missing = []

        if not flags.has_stack_canary:
            missing.append("Stack Canaries (-fstack-protector)")

        if not flags.has_pie:
            missing.append("Position Independent Executable (-fPIE)")

        if not flags.has_relro:
            missing.append("RELRO (-Wl,-z,relro)")

        if not flags.has_fortify_source:
            missing.append("FORTIFY_SOURCE (-D_FORTIFY_SOURCE=2)")

        if not flags.has_nx:
            missing.append("NX bit (-Wl,-z,noexecstack)")

        return missing

    def generate_recommendations(
        self,
        compiler: CompilerInfo,
        flags: SecurityFlags,
        missing: List[str],
    ) -> List[str]:
        """
        生成安全建议

        Args:
            compiler: 编译器信息
            flags: 安全标志
            missing: 缺失保护

        Returns:
            建议列表
        """
        recommendations = []

        if missing:
            recommendations.append(f"启用缺失的安全标志: {', '.join(missing[:2])}")

        if compiler.optimization_level == OptimizationLevel.O0:
            recommendations.append("考虑使用更高的优化级别（O2/O3）")

        if not flags.has_asan and not flags.has_msan:
            recommendations.append("考虑启用Sanitizers用于开发和测试")

        if not flags.has_cfi:
            recommendations.append("在支持的编译器上启用Control Flow Integrity (CFI)")

        if (
            compiler.name == CompilerType.GCC
            and float(compiler.version.split(".")[0] if compiler.version != "unknown" else "0") < 9
        ):
            recommendations.append("升级到较新的GCC版本以获得更好的安全支持")

        return recommendations

    def calculate_security_level(self, flags: SecurityFlags) -> SecurityLevel:
        """
        计算总体安全级别

        Args:
            flags: 安全标志

        Returns:
            安全级别
        """
        enabled_count = sum(
            [
                flags.has_stack_canary,
                flags.has_pie,
                flags.has_relro,
                flags.has_fortify_source,
                flags.has_nx,
                flags.has_asan,
                flags.has_ubsan,
            ]
        )

        if enabled_count >= 6:
            return SecurityLevel.VERY_HIGH
        if enabled_count >= 4:
            return SecurityLevel.HIGH
        if enabled_count >= 2:
            return SecurityLevel.MEDIUM
        if enabled_count >= 1:
            return SecurityLevel.LOW
        return SecurityLevel.CRITICAL_MISSING

    @staticmethod
    def count_matches(binary_content: bytes, patterns: List[bytes]) -> int:
        """
        计算匹配数

        Args:
            binary_content: 二进制数据
            patterns: 模式列表

        Returns:
            匹配计数
        """
        count = 0
        for pattern in patterns:
            if pattern in binary_content:
                count += 1
        return count

    def get_summary(self, result: CompilerIdResult) -> Dict[str, Any]:
        """
        获取识别摘要

        Args:
            result: 识别结果

        Returns:
            摘要字典
        """
        return {
            "compiler": result.compiler.name.value,
            "version": result.compiler.version,
            "optimization_level": result.compiler.optimization_level.value,
            "architecture": result.compiler.target_arch.value,
            "linker": result.linker,
            "build_system": result.build_system,
            "security_level": result.overall_security_level.value,
            "missing_protections": result.missing_protections,
            "has_sanitizers": (
                result.security_flags.has_asan
                or result.security_flags.has_msan
                or result.security_flags.has_ubsan
            ),
        }
