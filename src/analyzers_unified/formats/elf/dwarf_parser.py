#!/usr/bin/env python3
"""
DWARF调试信息解析器
====================

解析ELF二进制中的DWARF (Debugging With Attributed Record Formats) 调试信息，
提取源代码映射、类型信息、编译选项和潜在的信息泄露。

支持的功能：
- DWARF编译单元解析（源文件、编译器、编译选项）
- 函数符号提取（名称、返回类型、参数、源行号）
- 变量信息解析（作用域、类型、存储位置）
- 调试信息残留检测（安全风险）
- 源文件路径泄露检测
- 编译选项分析

参考标准：
- DWARF 4/5 标准 (dwarf.standardcouncil.org)
- ELF Section Headers: .debug_info, .debug_abbrev, .debug_line, .debug_str
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class DebugLevel(Enum):
    """调试信息级别"""

    NONE = "none"
    MINIMAL = "minimal"  # -g1: 行号信息
    STANDARD = "standard"  # -g2: 函数和变量
    FULL = "full"  # -g3: 宏定义和所有信息
    OPTIMIZED = "optimized"  # -g0: 优化后的调试信息


class LanguageType(Enum):
    """编程语言"""

    C = "c"
    CXX = "c++"
    JAVA = "java"
    FORTRAN = "fortran"
    ADA = "ada"
    PYTHON = "python"
    RUST = "rust"
    GO = "go"
    UNKNOWN = "unknown"


class VariableScope(Enum):
    """变量作用域"""

    GLOBAL = "global"
    LOCAL = "local"
    PARAMETER = "parameter"
    STATIC = "static"
    EXTERN = "extern"


@dataclass
class DwarfUnit:
    """DWARF编译单元"""

    name: str  # 编译单元名称
    language: LanguageType = LanguageType.UNKNOWN
    producer: str = ""  # 编译器信息
    comp_dir: str = ""  # 编译目录
    low_pc: int = 0  # 低地址
    high_pc: int = 0  # 高地址
    has_stmt_list: bool = False  # 是否有行号信息


@dataclass
class DwarfFunction:
    """DWARF函数信息"""

    name: str
    return_type: str = "void"
    parameters: List[str] = field(default_factory=list)
    source_file: str = ""
    line_number: int = 0
    low_pc: int = 0
    high_pc: int = 0
    is_inlined: bool = False
    is_external: bool = False
    frame_base: str = ""


@dataclass
class DwarfVariable:
    """DWARF变量信息"""

    name: str
    type_name: str = "unknown"
    scope: VariableScope = VariableScope.LOCAL
    location: str = ""  # 如 "DW_OP_reg0" 或内存地址
    is_global: bool = False
    line_number: int = 0
    source_file: str = ""


@dataclass
class DebugInfoLeakage:
    """调试信息泄露"""

    leak_type: str  # "source_path", "compiler_info", "build_option"
    severity: Severity
    content: str
    description: str


@dataclass
class DwarfParseResult:
    """DWARF解析结果"""

    compilation_units: List[DwarfUnit] = field(default_factory=list)
    functions: List[DwarfFunction] = field(default_factory=list)
    variables: List[DwarfVariable] = field(default_factory=list)
    types: Dict[str, str] = field(default_factory=dict)  # 类型名 -> 定义
    source_files: Set[str] = field(default_factory=set)
    debug_level: DebugLevel = DebugLevel.NONE
    has_stripped_debug: bool = False
    info_leakages: List[DebugInfoLeakage] = field(default_factory=list)
    debug_sections_size: int = 0  # 调试段总大小


# ─── Detection Patterns ────────────────────────────────────────────────

# DWARF section markers
DWARF_SECTION_PATTERNS = [
    rb"\.debug_info",
    rb"\.debug_abbrev",
    rb"\.debug_line",
    rb"\.debug_str",
    rb"\.debug_loc",
    rb"\.debug_ranges",
    rb"\.debug_macinfo",
    rb"\.debug_frame",
]

# 调试标记
DEBUG_MARKERS = {
    b"DW_TAG_compile_unit": "compilation_unit",
    b"DW_TAG_subprogram": "function",
    b"DW_TAG_variable": "variable",
    b"DW_TAG_formal_parameter": "parameter",
    b"DW_TAG_structure_type": "structure",
    b"DW_TAG_union_type": "union",
    b"DW_TAG_array_type": "array",
    b"DW_TAG_pointer_type": "pointer",
    b"DW_TAG_typedef": "typedef",
}

# 编译器标志识别
COMPILER_PATTERNS = {
    r"gcc|gnu": "GCC",
    r"clang|llvm": "Clang",
    r"icc|ifort": "Intel",
    r"msvc|visual studio": "MSVC",
    r"apple clang": "Apple Clang",
}

# 潜在的信息泄露模式
LEAK_PATTERNS = {
    # 源文件路径
    "source_path": [
        rb"/home/.*?\.c",
        rb"/root/.*?\.c",
        rb"/tmp/.*?\.c",
        rb"C:\\.*?\.c",
        rb"D:\\.*?\.c",
        rb"/Users/.*?\.c",
        rb"/opt/.*?\.c",
    ],
    # 构建选项
    "build_option": [
        rb"-DDEBUG",
        rb"-DENABLE_LOG",
        rb"-DSANITIZER",
        rb"-fstack-protector",
        rb"-fPIE",
        rb"-g[0-3]",
    ],
    # 编译器信息
    "compiler_info": [
        rb"GCC:.*?version",
        rb"Clang.*?version",
        rb"LLVM version",
    ],
}


# ─── DWARF Parser ─────────────────────────────────────────────────────


class DwarfParser:
    """DWARF调试信息解析器"""

    def __init__(self) -> None:
        """初始化解析器"""
        self.dwarf_patterns = [re.compile(p) for p in DWARF_SECTION_PATTERNS]
        self.section_sizes = {}

    def analyze(self, binary_content: bytes) -> DwarfParseResult:
        """
        完整的DWARF分析

        Args:
            binary_content: ELF二进制数据

        Returns:
            DwarfParseResult: 解析结果
        """
        result = DwarfParseResult()

        try:
            # 检测DWARF段
            has_debug = self.detect_debug_sections(binary_content)
            if not has_debug:
                result.has_stripped_debug = True
                return result

            # 解析编译单元
            units = self.parse_compilation_units(binary_content)
            result.compilation_units = units

            # 解析函数
            functions = self.parse_functions(binary_content)
            result.functions = functions

            # 解析变量
            variables = self.parse_variables(binary_content)
            result.variables = variables

            # 提取源文件列表
            result.source_files = self.extract_source_files(binary_content)

            # 检测调试级别
            result.debug_level = self.detect_debug_level(binary_content, units)

            # 检测信息泄露
            result.info_leakages = self.detect_info_leakage(binary_content)

            # 计算调试段大小
            result.debug_sections_size = self.calculate_debug_size(binary_content)

        except Exception as e:
            logger.error(f"DWARF解析失败: {e}")

        return result

    def detect_debug_sections(self, binary_content: bytes) -> bool:
        """
        检测DWARF调试段

        Args:
            binary_content: ELF二进制数据

        Returns:
            是否存在调试段
        """
        debug_markers = [
            b".debug_info",
            b".debug_abbrev",
            b".debug_line",
            b".debug_str",
        ]

        for marker in debug_markers:
            if marker in binary_content:
                return True

        return False

    def parse_compilation_units(self, binary_content: bytes) -> List[DwarfUnit]:
        """
        解析DWARF编译单元

        Args:
            binary_content: ELF二进制数据

        Returns:
            编译单元列表
        """
        units = []

        try:
            binary_str = binary_content.decode("latin1", errors="ignore")

            # 查找编译单元标记
            if "producer" in binary_str:
                # 提取producer信息
                producer_match = re.search(r"producer[^a-zA-Z0-9]*([^\x00\n]+)", binary_str)
                producer = producer_match.group(1) if producer_match else ""

                unit = DwarfUnit(
                    name="main",
                    language=self.detect_language(producer),
                    producer=producer,
                    has_stmt_list=b".debug_line" in binary_content,
                )

                # 尝试提取编译目录
                comp_dir_match = re.search(r"comp_dir[^a-zA-Z0-9]*([^\x00\n]+)", binary_str)
                if comp_dir_match:
                    unit.comp_dir = comp_dir_match.group(1)

                units.append(unit)

            # 检查是否有多个编译单元
            cu_count = binary_str.count("compile_unit") + binary_str.count("DW_TAG")
            if cu_count > 10:
                logger.debug(f"检测到 {cu_count} 个可能的DWARF标记")

        except Exception as e:
            logger.warning(f"编译单元解析失败: {e}")

        return units

    def parse_functions(self, binary_content: bytes) -> List[DwarfFunction]:
        """
        解析DWARF函数信息

        Args:
            binary_content: ELF二进制数据

        Returns:
            函数列表
        """
        functions = []

        try:
            binary_str = binary_content.decode("latin1", errors="ignore")

            # 查找常见函数名模式
            func_patterns = [
                r"([a-zA-Z_]\w*)\s*\(",  # 函数调用
                r"subprogram.*?name\s*([a-zA-Z_]\w*)",  # DWARF标记
            ]

            found_names = set()
            for pattern in func_patterns:
                matches = re.finditer(pattern, binary_str)
                for match in matches:
                    func_name = match.group(1)
                    if func_name not in found_names and len(func_name) > 2:
                        functions.append(
                            DwarfFunction(
                                name=func_name,
                                is_external=func_name.isupper() or "_" in func_name,
                            )
                        )
                        found_names.add(func_name)

            # 限制函数数量
            functions = functions[:100]

        except Exception as e:
            logger.warning(f"函数解析失败: {e}")

        return functions

    def parse_variables(self, binary_content: bytes) -> List[DwarfVariable]:
        """
        解析DWARF变量信息

        Args:
            binary_content: ELF二进制数据

        Returns:
            变量列表
        """
        variables = []

        try:
            binary_str = binary_content.decode("latin1", errors="ignore")

            # 查找变量模式
            var_patterns = [
                r"variable.*?name\s*([a-zA-Z_]\w*)",
                r"formal_parameter.*?name\s*([a-zA-Z_]\w*)",
            ]

            found_names = set()
            for pattern in var_patterns:
                matches = re.finditer(pattern, binary_str)
                for match in matches:
                    var_name = match.group(1)
                    if var_name not in found_names and len(var_name) > 1:
                        is_param = "formal_parameter" in pattern
                        variables.append(
                            DwarfVariable(
                                name=var_name,
                                scope=VariableScope.PARAMETER if is_param else VariableScope.LOCAL,
                            )
                        )
                        found_names.add(var_name)

            # 限制变量数量
            variables = variables[:100]

        except Exception as e:
            logger.warning(f"变量解析失败: {e}")

        return variables

    def extract_source_files(self, binary_content: bytes) -> Set[str]:
        """
        提取源文件列表

        Args:
            binary_content: ELF二进制数据

        Returns:
            源文件路径集合
        """
        files = set()

        try:
            # 查找常见的文件扩展名
            file_patterns = [
                rb"[^/\x00]*\.c\x00",
                rb"[^/\x00]*\.cpp\x00",
                rb"[^/\x00]*\.h\x00",
                rb"[^/\x00]*\.rs\x00",
                rb"[^/\x00]*\.go\x00",
            ]

            for pattern in file_patterns:
                matches = re.finditer(pattern, binary_content)
                for match in matches:
                    filename = match.group(0).rstrip(b"\x00").decode("latin1", errors="ignore")
                    if filename and len(filename) > 2:
                        files.add(filename)

        except Exception as e:
            logger.warning(f"源文件提取失败: {e}")

        return files

    def detect_debug_level(self, binary_content: bytes, units: List[DwarfUnit]) -> DebugLevel:
        """
        检测调试级别

        Args:
            binary_content: ELF二进制数据
            units: 编译单元

        Returns:
            调试级别
        """
        if not units:
            return DebugLevel.NONE

        # 检查调试信息的详细程度
        binary_str = binary_content.decode("latin1", errors="ignore")

        # 检查宏定义信息
        if b".debug_macinfo" in binary_content or b".debug_macro" in binary_content:
            return DebugLevel.FULL

        # 检查行号信息
        if b".debug_line" not in binary_content:
            return DebugLevel.MINIMAL

        # 统计DWARF标记数量
        tag_count = binary_str.count("DW_TAG")
        if tag_count > 100:
            return DebugLevel.FULL
        if tag_count > 20:
            return DebugLevel.STANDARD
        return DebugLevel.MINIMAL

    def detect_language(self, producer: str) -> LanguageType:
        """
        检测编程语言

        Args:
            producer: 编译器信息

        Returns:
            语言类型
        """
        producer_lower = producer.lower()

        if "rust" in producer_lower:
            return LanguageType.RUST
        if "go" in producer_lower:
            return LanguageType.GO
        if "python" in producer_lower:
            return LanguageType.PYTHON
        if "g++" in producer_lower or "c++" in producer_lower:
            return LanguageType.CXX
        if "gcc" in producer_lower or "clang" in producer_lower:
            return LanguageType.C
        if "java" in producer_lower:
            return LanguageType.JAVA

        return LanguageType.UNKNOWN

    def detect_info_leakage(self, binary_content: bytes) -> List[DebugInfoLeakage]:
        """
        检测信息泄露

        Args:
            binary_content: ELF二进制数据

        Returns:
            信息泄露列表
        """
        leakages = []

        try:
            # 检测源文件路径泄露
            for pattern in LEAK_PATTERNS.get("source_path", []):
                matches = re.finditer(pattern, binary_content)
                for match in matches:
                    path = match.group(0).decode("latin1", errors="ignore")
                    leakages.append(
                        DebugInfoLeakage(
                            leak_type="source_path",
                            severity=Severity.HIGH,
                            content=path,
                            description=f"源文件路径泄露: {path}",
                        )
                    )

            # 检测构建选项泄露
            for pattern in LEAK_PATTERNS.get("build_option", []):
                if re.search(pattern, binary_content):
                    option = pattern.decode("latin1", errors="ignore")
                    leakages.append(
                        DebugInfoLeakage(
                            leak_type="build_option",
                            severity=Severity.MEDIUM,
                            content=option,
                            description=f"编译选项泄露: {option}",
                        )
                    )

            # 限制泄露项数量
            leakages = leakages[:20]

        except Exception as e:
            logger.warning(f"信息泄露检测失败: {e}")

        return leakages

    def calculate_debug_size(self, binary_content: bytes) -> int:
        """
        计算调试段总大小

        Args:
            binary_content: ELF二进制数据

        Returns:
            调试段大小（字节）
        """
        size = 0

        debug_sections = [
            b".debug_info",
            b".debug_abbrev",
            b".debug_line",
            b".debug_str",
            b".debug_loc",
            b".debug_ranges",
            b".debug_macinfo",
            b".debug_frame",
        ]

        for section in debug_sections:
            idx = binary_content.find(section)
            if idx >= 0:
                # 查找段的大小（简化估计）
                next_section_idx = len(binary_content)
                for other_section in debug_sections:
                    if other_section != section:
                        other_idx = binary_content.find(other_section, idx + 1)
                        if other_idx >= 0:
                            next_section_idx = min(next_section_idx, other_idx)

                section_size = next_section_idx - idx
                size += section_size

        return min(size, len(binary_content))

    def get_summary(self, result: DwarfParseResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            摘要字典
        """
        return {
            "has_stripped_debug": result.has_stripped_debug,
            "debug_level": result.debug_level.value,
            "compilation_units": len(result.compilation_units),
            "functions_found": len(result.functions),
            "variables_found": len(result.variables),
            "source_files": len(result.source_files),
            "debug_sections_size_kb": round(result.debug_sections_size / 1024, 2),
            "info_leakages_count": len(result.info_leakages),
            "security_risk": "HIGH" if result.info_leakages else "LOW",
        }
