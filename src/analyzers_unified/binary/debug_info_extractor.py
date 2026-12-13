#!/usr/bin/env python3
"""
统一调试信息提取器 (E7 + M5 合并组3)
========================================

统一调试信息提取引擎，支持 DWARF (ELF) 和 Swift 元数据 (Mach-O) 两种格式。
提取源文件映射、函数信息、变量信息、类型定义和编译环境。

支持的功能：
- DWARF 编译单元 / 函数 / 变量 / 类型解析
- Swift 元数据 / 泛型 / 协议一致性解析
- 自动格式检测 (DWARF / Swift / 混合)
- 安全影响分析 (路径泄露 / 凭证检测 / 编译选项)
- 源代码映射构建
- 编译信息摘要
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class DebugFormat(Enum):
    """调试信息格式"""

    DWARF = "dwarf"
    SWIFT = "swift"
    PDB = "pdb"
    STABS = "stabs"
    MIXED = "mixed"
    NONE = "none"


class SecuritySeverity(Enum):
    """安全发现严重级别"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ─── Data Classes ────────────────────────────────────────────────────


@dataclass
class SourceFileInfo:
    """源文件信息"""

    path: str
    language: str
    compiler: str
    compiler_version: str
    compile_options: List[str] = field(default_factory=list)
    line_count: int = 0
    is_sensitive_path: bool = False


@dataclass
class FunctionDebugInfo:
    """函数调试信息"""

    name: str
    return_type: str
    parameters: List[Dict[str, str]] = field(default_factory=list)  # {name, type}
    source_file: str = ""
    start_line: int = 0
    end_line: int = 0
    is_inlined: bool = False
    optimization_level: Optional[str] = None
    demangled_name: Optional[str] = None


@dataclass
class VariableDebugInfo:
    """变量调试信息"""

    name: str
    type_name: str
    scope: str  # global/local/parameter
    location: Optional[str] = None  # register/stack offset
    source_file: Optional[str] = None
    line: Optional[int] = None


@dataclass
class TypeDebugInfo:
    """类型调试信息"""

    name: str
    kind: str  # struct/class/enum/union/typedef/pointer/array
    size: Optional[int] = None
    members: List[Dict[str, Any]] = field(default_factory=list)
    base_types: List[str] = field(default_factory=list)


@dataclass
class CompilationUnit:
    """编译单元信息"""

    name: str
    language: str
    compiler: str
    directory: str
    producer: str


@dataclass
class SecurityFinding:
    """安全发现"""

    category: str  # path_leak/debug_symbols/hardcoded_creds/sensitive_strings
    severity: SecuritySeverity
    description: str
    evidence: str
    recommendation: str


@dataclass
class DebugInfoResult:
    """调试信息提取结果"""

    format: DebugFormat
    source_files: List[SourceFileInfo] = field(default_factory=list)
    functions: List[FunctionDebugInfo] = field(default_factory=list)
    variables: List[VariableDebugInfo] = field(default_factory=list)
    types: List[TypeDebugInfo] = field(default_factory=list)
    compilation_units: List[CompilationUnit] = field(default_factory=list)
    security_findings: List[SecurityFinding] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)


# ─── Security Patterns ────────────────────────────────────────────────

SENSITIVE_PATH_PATTERNS = [
    r"/home/\w+",
    r"/root/",
    r"/Users/\w+",
    r"C:\\Users\\",
    r"/tmp/",
    r"/var/tmp/",
    r"/opt/",
]

CREDENTIAL_PATTERNS = {
    r"password": "password",
    r"passwd": "password",
    r"secret": "secret",
    r"api_key": "api key",
    r"apikey": "api key",
    r"access_token": "access token",
    r"auth_token": "auth token",
    r"token": "token",
    r"key": "cryptographic key",
    r"private_key": "private key",
}

COMPILER_DETECTION = {
    r"gcc|GNU": ("GCC", "GCC"),
    r"clang|LLVM": ("Clang", "LLVM"),
    r"apple clang": ("Apple Clang", "Apple LLVM"),
    r"g\+\+": ("G++", "GCC"),
    r"clang\+\+": ("Clang++", "LLVM"),
    r"rustc": ("Rustc", "Rust"),
    r"go": ("Go", "Go"),
    r"python": ("Python", "Python"),
    r"swift": ("Swift", "Swift"),
}

COMPILE_OPTIONS_SECURITY = {
    r"-fstack-protector": "Stack protection enabled",
    r"-D_FORTIFY_SOURCE": "Fortify source enabled",
    r"-fPIE|-fPIC": "Position independent code",
    r"-fno-stack-protector": "Stack protection disabled",
    r"-DDEBUG": "Debug build",
    r"-g0|-g": "Debug symbols present",
}


# ─── Debug Info Extractor ─────────────────────────────────────────────


class DebugInfoExtractor:
    """统一调试信息提取器 - 支持 DWARF + Swift 元数据"""

    def __init__(self, config: Optional[Dict] = None) -> None:
        """
        初始化提取器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.sensitive_path_patterns = [re.compile(p) for p in SENSITIVE_PATH_PATTERNS]
        self.credential_patterns = {re.compile(p): v for p, v in CREDENTIAL_PATTERNS.items()}

    def extract(self, binary_info: Dict) -> DebugInfoResult:
        """
        自动检测格式并提取调试信息

        Args:
            binary_info: 二进制信息字典 (包含 format, content 等)

        Returns:
            DebugInfoResult: 提取结果
        """
        fmt = self.detect_debug_info_format(binary_info)

        if fmt == DebugFormat.DWARF:
            return self.extract_dwarf(binary_info)
        if fmt == DebugFormat.SWIFT:
            return self.extract_swift_metadata(binary_info)
        if fmt == DebugFormat.MIXED:
            result = self.extract_dwarf(binary_info)
            swift_result = self.extract_swift_metadata(binary_info)
            # 合并结果
            result.source_files.extend(swift_result.source_files)
            result.functions.extend(swift_result.functions)
            result.variables.extend(swift_result.variables)
            result.types.extend(swift_result.types)
            return result
        return DebugInfoResult(format=DebugFormat.NONE)

    def extract_dwarf(self, binary_info: Dict) -> DebugInfoResult:
        """
        提取 DWARF 调试信息

        Args:
            binary_info: 二进制信息字典

        Returns:
            DebugInfoResult: DWARF 提取结果
        """
        result = DebugInfoResult(format=DebugFormat.DWARF)

        try:
            content = binary_info.get("content", b"")
            if isinstance(content, str):
                content = content.encode("latin1", errors="ignore")

            # 编译单元解析
            units = self._parse_dwarf_compilation_units(content)
            result.compilation_units = units

            # 函数信息提取
            functions = self._parse_dwarf_functions(content)
            result.functions = functions

            # 变量信息提取
            variables = self._parse_dwarf_variables(content)
            result.variables = variables

            # 类型信息提取
            types = self._parse_dwarf_types(content)
            result.types = types

            # 源文件提取
            source_files = self._extract_dwarf_source_files(content, units)
            result.source_files = source_files

            # 安全分析
            findings = self.analyze_security_implications(result)
            result.security_findings = findings

            # 统计
            result.statistics = self._build_statistics(result)

        except Exception as e:
            logger.error(f"DWARF 提取失败: {e}")

        return result

    def extract_swift_metadata(self, binary_info: Dict) -> DebugInfoResult:
        """
        提取 Swift 元数据

        Args:
            binary_info: 二进制信息字典

        Returns:
            DebugInfoResult: Swift 提取结果
        """
        result = DebugInfoResult(format=DebugFormat.SWIFT)

        try:
            content = binary_info.get("content", b"")
            if isinstance(content, str):
                content = content.encode("latin1", errors="ignore")

            strings = binary_info.get("strings", [])
            if not strings:
                strings = self._extract_strings_from_binary(content)

            # Swift 类型元数据解析
            types = self._parse_swift_types(strings)
            result.types = types

            # 函数信息 (Swift)
            functions = self._parse_swift_functions(strings)
            result.functions = functions

            # 变量信息 (Swift)
            variables = self._parse_swift_variables(strings)
            result.variables = variables

            # 编译单元
            units = self._parse_swift_compilation_units(strings)
            result.compilation_units = units

            # 源文件
            source_files = self._extract_swift_source_files(strings, units)
            result.source_files = source_files

            # 安全分析
            findings = self.analyze_security_implications(result)
            result.security_findings = findings

            # 统计
            result.statistics = self._build_statistics(result)

        except Exception as e:
            logger.error(f"Swift 元数据提取失败: {e}")

        return result

    def detect_debug_info_format(self, binary_info: Dict) -> DebugFormat:
        """
        检测调试信息格式

        Args:
            binary_info: 二进制信息字典

        Returns:
            DebugFormat: 检测到的格式
        """
        content = binary_info.get("content", b"")
        if isinstance(content, str):
            content = content.encode("latin1", errors="ignore")

        fmt = binary_info.get("format", "unknown").lower()

        has_dwarf = b".debug_info" in content or b"DW_TAG" in content
        has_swift = (
            b"__swift5_types" in content
            or b"__swift5_proto" in content
            or b"_$s" in content
            or b"_T" in content
        )

        if has_dwarf and has_swift:
            return DebugFormat.MIXED
        if has_dwarf:
            return DebugFormat.DWARF
        if has_swift or fmt == "macho":
            return DebugFormat.SWIFT
        if fmt == "pe":
            return DebugFormat.PDB
        return DebugFormat.NONE

    # ─── DWARF Parsing ────────────────────────────────────────

    def _parse_dwarf_compilation_units(self, content: bytes) -> List[CompilationUnit]:
        """解析 DWARF 编译单元"""
        units = []

        try:
            content_str = content.decode("latin1", errors="ignore")

            # 查找 producer 信息
            producer_match = re.search(r"producer\x00([^\x00]{1,500})", content_str)
            producer = producer_match.group(1) if producer_match else ""

            # 检测编译器
            compiler_name = "Unknown"
            compiler_version = ""
            for pattern, (name, _) in COMPILER_DETECTION.items():
                if re.search(pattern, producer, re.IGNORECASE):
                    compiler_name = name
                    # 尝试提取版本
                    version_match = re.search(r"version\s+([\d.]+)", producer)
                    compiler_version = version_match.group(1) if version_match else ""
                    break

            # 查找编译目录
            comp_dir_match = re.search(r"comp_dir\x00([^\x00]{1,500})", content_str)
            comp_dir = comp_dir_match.group(1) if comp_dir_match else ""

            # 检测语言
            language = self._detect_language(producer)

            unit = CompilationUnit(
                name="main",
                language=language,
                compiler=compiler_name,
                directory=comp_dir,
                producer=producer,
            )
            units.append(unit)

        except Exception as e:
            logger.warning(f"DWARF 编译单元解析失败: {e}")

        return units

    def _parse_dwarf_functions(self, content: bytes) -> List[FunctionDebugInfo]:
        """解析 DWARF 函数信息"""
        functions = []

        try:
            content_str = content.decode("latin1", errors="ignore")

            # 查找函数声明
            func_patterns = [
                r"subprogram.*?name\s*(?:\x00)?([a-zA-Z_]\w*)",
                r"DW_TAG_subprogram.*?([a-zA-Z_]\w+)",
                r"(?:^|\s)([a-zA-Z_]\w+)\s*\(",
            ]

            found_names = set()
            for pattern in func_patterns:
                matches = re.finditer(pattern, content_str, re.MULTILINE)
                for match in matches:
                    func_name = match.group(1)
                    if func_name not in found_names and len(func_name) > 2:
                        functions.append(
                            FunctionDebugInfo(
                                name=func_name,
                                return_type="unknown",
                                source_file="",
                                is_inlined=False,
                            )
                        )
                        found_names.add(func_name)

            # 限制数量
            functions = functions[:200]

        except Exception as e:
            logger.warning(f"DWARF 函数解析失败: {e}")

        return functions

    def _parse_dwarf_variables(self, content: bytes) -> List[VariableDebugInfo]:
        """解析 DWARF 变量信息"""
        variables = []

        try:
            content_str = content.decode("latin1", errors="ignore")

            # 查找变量
            var_patterns = [
                r"variable.*?name\s*(?:\x00)?([a-zA-Z_]\w*)",
                r"formal_parameter.*?name\s*(?:\x00)?([a-zA-Z_]\w*)",
            ]

            found_names = set()
            for pattern in var_patterns:
                matches = re.finditer(pattern, content_str)
                for match in matches:
                    var_name = match.group(1)
                    if var_name not in found_names and len(var_name) > 1:
                        scope = "parameter" if "formal_parameter" in pattern else "local"
                        variables.append(
                            VariableDebugInfo(name=var_name, type_name="unknown", scope=scope)
                        )
                        found_names.add(var_name)

            variables = variables[:200]

        except Exception as e:
            logger.warning(f"DWARF 变量解析失败: {e}")

        return variables

    def _parse_dwarf_types(self, content: bytes) -> List[TypeDebugInfo]:
        """解析 DWARF 类型信息"""
        types = []

        try:
            content_str = content.decode("latin1", errors="ignore")

            # 查找类型声明
            type_patterns = {
                r"structure_type.*?name\s*(?:\x00)?([a-zA-Z_]\w*)": "struct",
                r"union_type.*?name\s*(?:\x00)?([a-zA-Z_]\w*)": "union",
                r"enumeration_type.*?name\s*(?:\x00)?([a-zA-Z_]\w*)": "enum",
                r"typedef.*?name\s*(?:\x00)?([a-zA-Z_]\w*)": "typedef",
            }

            found_names = set()
            for pattern, kind in type_patterns.items():
                matches = re.finditer(pattern, content_str)
                for match in matches:
                    type_name = match.group(1)
                    if type_name not in found_names and len(type_name) > 1:
                        types.append(TypeDebugInfo(name=type_name, kind=kind))
                        found_names.add(type_name)

            types = types[:200]

        except Exception as e:
            logger.warning(f"DWARF 类型解析失败: {e}")

        return types

    def _extract_dwarf_source_files(
        self, content: bytes, units: List[CompilationUnit]
    ) -> List[SourceFileInfo]:
        """提取 DWARF 源文件信息"""
        files = []

        try:
            content_str = content.decode("latin1", errors="ignore")

            # 查找文件扩展名
            file_patterns = [
                rb"([^\x00/]+\.c)\x00",
                rb"([^\x00/]+\.cpp)\x00",
                rb"([^\x00/]+\.h)\x00",
                rb"([^\x00/]+\.rs)\x00",
                rb"([^\x00/]+\.go)\x00",
            ]

            found_files = set()
            for pattern in file_patterns:
                matches = re.finditer(pattern, content)
                for match in matches:
                    filename = match.group(1).decode("latin1", errors="ignore")
                    if filename not in found_files:
                        # 检测语言
                        lang = self._detect_language_by_extension(filename)
                        # 检测路径敏感性
                        is_sensitive = self._is_sensitive_path(filename)

                        files.append(
                            SourceFileInfo(
                                path=filename,
                                language=lang,
                                compiler=units[0].compiler if units else "Unknown",
                                compiler_version="",
                                is_sensitive_path=is_sensitive,
                            )
                        )
                        found_files.add(filename)

            files = files[:100]

        except Exception as e:
            logger.warning(f"DWARF 源文件提取失败: {e}")

        return files

    # ─── Swift Parsing ────────────────────────────────────────

    def _parse_swift_types(self, strings: List[str]) -> List[TypeDebugInfo]:
        """解析 Swift 类型元数据"""
        types = []
        found_names = set()

        # 查找 Module.TypeName 模式
        for s in strings:
            if "." in s and any(c.isupper() for c in s):
                parts = s.split(".")
                if len(parts) >= 2:
                    type_name = parts[-1]
                    if (
                        type_name[0].isupper()
                        and len(type_name) > 2
                        and type_name not in found_names
                    ):
                        # 检测类型
                        kind = self._detect_swift_type_kind(s)
                        types.append(TypeDebugInfo(name=type_name, kind=kind))
                        found_names.add(type_name)

        return types[:200]

    def _parse_swift_functions(self, strings: List[str]) -> List[FunctionDebugInfo]:
        """解析 Swift 函数信息"""
        functions = []
        found_names = set()

        for s in strings:
            if re.match(r"^_\$s.*", s) or re.match(r"^_T.*", s):
                # Swift mangled name
                demangled = self.demangle_swift_name(s)
                if demangled and demangled not in found_names:
                    functions.append(
                        FunctionDebugInfo(
                            name=demangled, return_type="unknown", demangled_name=demangled
                        )
                    )
                    found_names.add(demangled)

        return functions[:200]

    def _parse_swift_variables(self, strings: List[str]) -> List[VariableDebugInfo]:
        """解析 Swift 变量信息"""
        variables = []

        # Swift 中变量通常通过属性反映
        property_pattern = re.compile(r"var\s+(\w+)\s*:", re.IGNORECASE)

        found_names = set()
        for s in strings:
            matches = property_pattern.finditer(s)
            for match in matches:
                var_name = match.group(1)
                if var_name not in found_names:
                    variables.append(
                        VariableDebugInfo(name=var_name, type_name="unknown", scope="property")
                    )
                    found_names.add(var_name)

        return variables[:200]

    def _parse_swift_compilation_units(self, strings: List[str]) -> List[CompilationUnit]:
        """解析 Swift 编译单元"""
        units = []

        # 查找 Swift 版本信息
        swift_version = "unknown"
        for s in strings:
            if "Swift" in s:
                version_match = re.search(r"Swift\s+([\d.]+)", s)
                if version_match:
                    swift_version = version_match.group(1)
                    break

        unit = CompilationUnit(
            name="main",
            language="swift",
            compiler="Swift",
            directory="",
            producer=f"Swift {swift_version}",
        )
        units.append(unit)

        return units

    def _extract_swift_source_files(
        self, strings: List[str], units: List[CompilationUnit]
    ) -> List[SourceFileInfo]:
        """提取 Swift 源文件信息"""
        files = []
        found_files = set()

        # 查找 .swift 文件
        for s in strings:
            if s.endswith(".swift") and "/" in s:
                if s not in found_files:
                    is_sensitive = self._is_sensitive_path(s)
                    files.append(
                        SourceFileInfo(
                            path=s,
                            language="swift",
                            compiler="Swift",
                            compiler_version="",
                            is_sensitive_path=is_sensitive,
                        )
                    )
                    found_files.add(s)

        return files[:100]

    # ─── Security Analysis ────────────────────────────────────

    def analyze_security_implications(self, debug_info: DebugInfoResult) -> List[SecurityFinding]:
        """
        分析调试信息的安全影响

        Args:
            debug_info: 调试信息结果

        Returns:
            安全发现列表
        """
        findings = []

        # 检测路径泄露
        path_findings = self._detect_path_leaks(debug_info)
        findings.extend(path_findings)

        # 检测凭证
        cred_findings = self._detect_credentials(debug_info)
        findings.extend(cred_findings)

        # 检测编译选项
        compile_findings = self._check_compilation_security(debug_info)
        findings.extend(compile_findings)

        # 检测调试符号残留
        if debug_info.functions or debug_info.variables:
            findings.append(
                SecurityFinding(
                    category="debug_symbols",
                    severity=SecuritySeverity.HIGH,
                    description="调试符号残留在二进制中",
                    evidence=f"{len(debug_info.functions)} 个函数，{len(debug_info.variables)} 个变量",
                    recommendation="生产版本应剥离调试符号",
                )
            )

        return findings

    def _detect_path_leaks(self, debug_info: DebugInfoResult) -> List[SecurityFinding]:
        """检测路径泄露"""
        findings = []
        leaked_paths = set()

        # 检查源文件路径
        for src_file in debug_info.source_files:
            for pattern in self.sensitive_path_patterns:
                if pattern.search(src_file.path):
                    if src_file.path not in leaked_paths:
                        findings.append(
                            SecurityFinding(
                                category="path_leak",
                                severity=SecuritySeverity.HIGH,
                                description="敏感路径泄露",
                                evidence=src_file.path,
                                recommendation="避免在源文件路径中包含用户名或敏感信息",
                            )
                        )
                        leaked_paths.add(src_file.path)
                    break

        # 检查编译目录
        for unit in debug_info.compilation_units:
            for pattern in self.sensitive_path_patterns:
                if pattern.search(unit.directory):
                    findings.append(
                        SecurityFinding(
                            category="path_leak",
                            severity=SecuritySeverity.MEDIUM,
                            description="编译目录路径泄露",
                            evidence=unit.directory,
                            recommendation="避免在编译目录中包含敏感信息",
                        )
                    )
                    break

        return findings

    def _detect_credentials(self, debug_info: DebugInfoResult) -> List[SecurityFinding]:
        """检测硬编码凭证"""
        findings = []
        found_creds = set()

        # 检查变量名
        for var in debug_info.variables:
            for pattern, cred_type in self.credential_patterns.items():
                if pattern.search(var.name):
                    key = (cred_type, var.name)
                    if key not in found_creds:
                        findings.append(
                            SecurityFinding(
                                category="hardcoded_creds",
                                severity=SecuritySeverity.CRITICAL,
                                description=f"可疑的凭证变量: {cred_type}",
                                evidence=var.name,
                                recommendation="不应在二进制中硬编码凭证信息",
                            )
                        )
                        found_creds.add(key)
                    break

        # 检查函数名
        for func in debug_info.functions:
            for pattern, cred_type in self.credential_patterns.items():
                if pattern.search(func.name):
                    key = (cred_type, func.name)
                    if key not in found_creds:
                        findings.append(
                            SecurityFinding(
                                category="hardcoded_creds",
                                severity=SecuritySeverity.HIGH,
                                description=f"可疑的凭证函数: {cred_type}",
                                evidence=func.name,
                                recommendation="避免在函数名中暴露凭证相关信息",
                            )
                        )
                        found_creds.add(key)
                    break

        return findings

    def _check_compilation_security(self, debug_info: DebugInfoResult) -> List[SecurityFinding]:
        """检查编译选项安全性"""
        findings = []

        for unit in debug_info.compilation_units:
            producer = unit.producer.lower()

            # 检查缺失的安全选项
            if "-fstack-protector" not in producer:
                findings.append(
                    SecurityFinding(
                        category="sensitive_strings",
                        severity=SecuritySeverity.MEDIUM,
                        description="缺失堆栈保护",
                        evidence="未检测到 -fstack-protector",
                        recommendation="启用 -fstack-protector 或 -fstack-protector-all",
                    )
                )

            if "-D_FORTIFY_SOURCE" not in producer:
                findings.append(
                    SecurityFinding(
                        category="sensitive_strings",
                        severity=SecuritySeverity.MEDIUM,
                        description="缺失 Fortify Source",
                        evidence="未检测到 -D_FORTIFY_SOURCE",
                        recommendation="启用 -D_FORTIFY_SOURCE=2",
                    )
                )

        return findings

    # ─── Utility Methods ──────────────────────────────────────

    def demangle_swift_name(self, mangled: str) -> str:
        """
        Swift 名称解修饰

        Args:
            mangled: 混淆的 Swift 符号名

        Returns:
            解修饰后的名称
        """
        name = mangled.lstrip("_")

        # 尝试 $s 格式 (Swift 5+)
        patterns = [
            (r"\$s(\d+)([A-Za-z_]\w*)C", "class"),
            (r"\$s(\d+)([A-Za-z_]\w*)V", "struct"),
            (r"\$s(\d+)([A-Za-z_]\w*)O", "enum"),
            (r"\$s(\d+)([A-Za-z_]\w*)P", "protocol"),
        ]

        for pattern, kind in patterns:
            match = re.search(pattern, name)
            if match:
                try:
                    length = int(match.group(1))
                    type_name = match.group(2)
                    if length == len(type_name):
                        return f"{type_name} ({kind})"
                except (ValueError, IndexError):
                    pass

        # 尝试简单提取
        if name.startswith("$s"):
            parts = re.findall(r"(\d+)([A-Za-z_]\w+)", name)
            readable = []
            for length_str, identifier in parts:
                try:
                    expected_len = int(length_str)
                    if expected_len == len(identifier):
                        readable.append(identifier)
                except ValueError:
                    pass
            if readable:
                return ".".join(readable)

        return mangled

    def parse_dwarf_type(self, type_data: Dict) -> TypeDebugInfo:
        """解析 DWARF 类型信息"""
        return TypeDebugInfo(
            name=type_data.get("name", "unknown"),
            kind=type_data.get("kind", "unknown"),
            size=type_data.get("size"),
            members=type_data.get("members", []),
            base_types=type_data.get("base_types", []),
        )

    def parse_swift_type(self, type_data: Dict) -> TypeDebugInfo:
        """解析 Swift 类型元数据"""
        return TypeDebugInfo(
            name=type_data.get("name", "unknown"),
            kind=type_data.get("kind", "unknown"),
            size=type_data.get("size"),
            members=type_data.get("members", []),
            base_types=type_data.get("base_types", []),
        )

    def build_source_map(self, debug_info: DebugInfoResult) -> Dict:
        """构建地址→源代码映射"""
        source_map = {}

        for func in debug_info.functions:
            if func.source_file:
                key = f"{func.source_file}:{func.start_line}"
                source_map[key] = func.name

        return source_map

    def get_compilation_info(self, debug_info: DebugInfoResult) -> Dict:
        """获取编译环境摘要"""
        if not debug_info.compilation_units:
            return {}

        unit = debug_info.compilation_units[0]
        return {
            "compiler": unit.compiler,
            "language": unit.language,
            "directory": unit.directory,
            "producer": unit.producer,
        }

    # ─── Helper Methods ───────────────────────────────────────

    def _detect_language(self, producer: str) -> str:
        """检测编程语言"""
        producer_lower = producer.lower()

        if "rust" in producer_lower:
            return "rust"
        if "go" in producer_lower:
            return "go"
        if "python" in producer_lower:
            return "python"
        if "g++" in producer_lower or "c++" in producer_lower:
            return "c++"
        if "gcc" in producer_lower or "clang" in producer_lower:
            return "c"
        if "java" in producer_lower:
            return "java"
        if "swift" in producer_lower:
            return "swift"

        return "unknown"

    def _detect_language_by_extension(self, filename: str) -> str:
        """根据文件扩展名检测语言"""
        ext = filename.split(".")[-1].lower()

        ext_map = {
            "c": "c",
            "cpp": "c++",
            "cc": "c++",
            "cxx": "c++",
            "h": "c",
            "hpp": "c++",
            "rs": "rust",
            "go": "go",
            "py": "python",
            "java": "java",
            "swift": "swift",
        }

        return ext_map.get(ext, "unknown")

    def _is_sensitive_path(self, path: str) -> bool:
        """检查路径是否包含敏感信息"""
        for pattern in self.sensitive_path_patterns:
            if pattern.search(path):
                return True
        return False

    def _detect_swift_type_kind(self, s: str) -> str:
        """检测 Swift 类型"""
        if "class" in s:
            return "class"
        if "struct" in s:
            return "struct"
        if "enum" in s:
            return "enum"
        if "protocol" in s:
            return "protocol"
        return "unknown"

    def _extract_strings_from_binary(self, content: bytes) -> List[str]:
        """从二进制提取字符串"""
        strings = []

        # ASCII 字符串
        current = []
        for byte in content:
            if 0x20 <= byte < 0x7F:
                current.append(chr(byte))
            else:
                if len(current) >= 4:
                    strings.append("".join(current))
                current = []
        if len(current) >= 4:
            strings.append("".join(current))

        return strings

    def _build_statistics(self, debug_info: DebugInfoResult) -> Dict[str, Any]:
        """构建统计信息"""
        return {
            "format": debug_info.format.value,
            "compilation_units": len(debug_info.compilation_units),
            "source_files": len(debug_info.source_files),
            "functions": len(debug_info.functions),
            "variables": len(debug_info.variables),
            "types": len(debug_info.types),
            "security_findings": len(debug_info.security_findings),
            "critical_findings": sum(
                1 for f in debug_info.security_findings if f.severity == SecuritySeverity.CRITICAL
            ),
        }
