#!/usr/bin/env python3
"""
PE Debug Information Extractor (N9: Debug/PDB分析)

纯Python实现的PE调试信息/PDB符号提取和安全分析引擎。
分析PE文件中的调试相关特征:
- PDB路径检测 (用户名、项目名、构建路径泄露)
- Debug directory类型 (CodeView, MISC, FPO, REPRO)
- PDB路径信息泄露风险评估
- 调试符号残留检测 (debug section、DWARF info、symbols strip状态)
- Build环境泄露检测 (编译器版本、SDK版本、构建时间戳)
- CWE映射 (CWE-215, CWE-200)
- 风险评估
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class DebugInfoType(Enum):
    """调试信息类型。"""

    PDB_PATH = "pdb_path"
    DEBUG_DIRECTORY = "debug_directory"
    SYMBOL_RESIDUE = "symbol_residue"
    BUILD_ENV_LEAK = "build_env_leak"
    COMPILER_INFO = "compiler_info"
    TIMESTAMP_LEAK = "timestamp_leak"
    USERNAME_LEAK = "username_leak"
    PROJECT_PATH_LEAK = "project_path_leak"


class DebugSeverity(Enum):
    """调试信息泄露严重性。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class DebugDirectoryType(Enum):
    """Debug Directory类型。"""

    CODEVIEW = 20
    MISC = 4
    FPO = 12
    REPRO = 32
    VC_FEATURE = 33


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# PDB路径检测 (Windows/Unix风格)
PDB_PATH_PATTERN = re.compile(
    r"([a-zA-Z]:\\[\w\\]+\.pdb|/home/[\w/]+\.pdb|/users/[\w/]+\.pdb)", re.IGNORECASE
)

# 用户名泄露模式
USERNAME_PATTERNS = [
    (r"C:\\Users\\([a-zA-Z0-9_\-\.]+)", "Windows user home"),
    (r"/home/([a-zA-Z0-9_\-\.]+)", "Unix user home"),
    (r"/Users/([a-zA-Z0-9_\-\.]+)", "macOS user home"),
    (r"\\\\([a-zA-Z0-9_\-]+)\\", "Network share user"),
]

# 项目/构建路径敏感关键词
PROJECT_PATH_KEYWORDS = [
    "src",
    "source",
    "dev",
    "build",
    "project",
    "debug",
    "release",
    "private",
    "secret",
    "internal",
    "classified",
    "confidential",
    "password",
    "credential",
    "token",
    "key",
    "api",
    "server",
]

# 编译器特征
COMPILER_SIGNATURES = {
    "Visual C++": r"MSVC|Microsoft Visual C",
    "GCC": r"GCC:|gcc\s+\(",
    "Clang": r"clang|llvm",
    ".NET": r"\.NET Framework|\.NET Core|\.NET 5|\.NET 6|\.NET 7|\.NET 8",
    "Windows SDK": r"Windows SDK|WinSDK",
}

# 敏感路径关键字
SENSITIVE_PATH_KEYWORDS = [
    "password",
    "secret",
    "internal",
    "private",
    "classified",
    "confidential",
    "credential",
    "token",
    "api_key",
    "apikey",
]

# Debug sections
DEBUG_SECTIONS = [
    ".debug_info",
    ".debug_line",
    ".debug_str",
    ".debug_aranges",
    ".debug_pubnames",
    ".debug_pubtypes",
    ".debug_abbrev",
    ".gnu_debugdata",
    ".gnu_debuglink",
]

# SDK/Framework patterns
SDK_PATTERNS = {
    "Windows SDK": r"Windows SDK|WinSDK|C:\\Program Files.*SDK",
    ".NET SDK": r"\.NET SDK|dotnet SDK|C:\\Program Files.*dotnet",
    "Java SDK": r"Java SDK|JAVA_HOME",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class DebugFinding:
    """单个调试信息发现。"""

    info_type: DebugInfoType
    severity: DebugSeverity
    description: str
    evidence: str
    cwe_id: str = ""
    leaked_data: str = ""


@dataclass
class DebugDirectoryInfo:
    """Debug Directory信息。"""

    type: int
    type_name: str
    debug_data_size: int
    debug_data_rva: int
    raw_data: bytes = b""


@dataclass
class PEDebugResult:
    """PE调试分析结果。"""

    findings: List[DebugFinding] = field(default_factory=list)
    pdb_paths: List[str] = field(default_factory=list)
    debug_types: List[str] = field(default_factory=list)
    leaked_usernames: List[str] = field(default_factory=list)
    leaked_paths: List[str] = field(default_factory=list)
    compiler_info: Dict[str, str] = field(default_factory=dict)
    build_timestamps: List[int] = field(default_factory=list)
    info_type_stats: Dict[str, int] = field(default_factory=dict)
    has_debug_section: bool = False
    has_symbols: bool = False
    is_stripped: bool = False
    risk_score: float = 0.0
    risk_summary: str = "clean"


# ---------------------------------------------------------------------------
# PE Debug Extractor
# ---------------------------------------------------------------------------


class PEDebugExtractor:
    """PE调试信息提取和分析引擎。"""

    def extract(
        self,
        strings: Optional[List[str]] = None,
        sections: Optional[List[str]] = None,
        headers: Optional[Dict] = None,
        debug_dirs: Optional[List[Dict]] = None,
    ) -> PEDebugResult:
        """分析PE文件的调试信息。

        Args:
            strings: 提取的字符串列表
            sections: 节名列表
            headers: PE头信息 (如果有时间戳等)
            debug_dirs: Debug directory列表
        """
        result = PEDebugResult()

        # 1. 分析debug目录
        if debug_dirs:
            self._analyze_debug_directories(debug_dirs, result)

        # 2. 分析节
        if sections:
            self._analyze_sections(sections, result)

        # 3. 分析字符串
        if strings:
            self._analyze_strings(strings, result)

        # 4. 分析头部信息
        if headers:
            self._analyze_headers(headers, result)

        # 5. 计算风险评分
        self._calculate_risk(result)

        return result

    def get_summary(self, result: PEDebugResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "pdb_paths_found": len(result.pdb_paths),
            "debug_types": result.debug_types,
            "leaked_usernames": result.leaked_usernames,
            "leaked_paths": result.leaked_paths,
            "compiler_info": result.compiler_info,
            "build_timestamps": result.build_timestamps,
            "has_debug_section": result.has_debug_section,
            "has_symbols": result.has_symbols,
            "is_stripped": result.is_stripped,
            "findings_count": len(result.findings),
            "findings": [
                {
                    "type": f.info_type.value,
                    "severity": f.severity.value,
                    "description": f.description,
                    "evidence": f.evidence[:100],
                    "cwe": f.cwe_id,
                }
                for f in result.findings
            ],
            "info_type_stats": result.info_type_stats,
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
        }

    # -----------------------------------------------------------------------
    # Internal: Debug directory analysis
    # -----------------------------------------------------------------------

    def _analyze_debug_directories(self, debug_dirs: List[Dict], result: PEDebugResult) -> None:
        """分析Debug Directory条目。"""
        for debug_dir in debug_dirs:
            debug_type = debug_dir.get("type", 0)
            type_name = self._get_debug_type_name(debug_type)

            if type_name:
                result.debug_types.append(type_name)
                result.info_type_stats[DebugInfoType.DEBUG_DIRECTORY.value] = (
                    result.info_type_stats.get(DebugInfoType.DEBUG_DIRECTORY.value, 0) + 1
                )

            # CodeView debug info usually contains PDB path
            if debug_type == DebugDirectoryType.CODEVIEW.value:
                raw_data = debug_dir.get("raw_data", b"")
                if raw_data:
                    self._extract_pdb_from_codeview(raw_data, result)

    def _get_debug_type_name(self, debug_type: int) -> str:
        """获取Debug type名称。"""
        type_map = {
            0: "UNKNOWN",
            1: "COFF",
            2: "CODEVIEW",
            4: "MISC",
            12: "FPO",
            20: "CODEVIEW",
            32: "REPRO",
            33: "VC_FEATURE",
        }
        return type_map.get(debug_type, "")

    def _extract_pdb_from_codeview(self, raw_data: bytes, result: PEDebugResult) -> None:
        """从CodeView debug info中提取PDB路径。"""
        try:
            # CodeView 7.0/PDB 2.0 format
            # Skip signature (usually "RSDS" or "NB10")
            if len(raw_data) > 4:
                signature = raw_data[:4]
                if signature == b"RSDS":  # PDB 7.0
                    # GUID (16 bytes) + Age (4 bytes) + PDB path (null-terminated string)
                    if len(raw_data) > 24:
                        pdb_path = self._extract_null_terminated_string(raw_data[24:])
                        if pdb_path:
                            result.pdb_paths.append(pdb_path)
                            self._analyze_pdb_path(pdb_path, result)

                elif signature == b"NB10":  # PDB 2.0
                    # Offset (4 bytes) + Timestamp (4 bytes) + Age (4 bytes) + PDB path
                    if len(raw_data) > 16:
                        pdb_path = self._extract_null_terminated_string(raw_data[16:])
                        if pdb_path:
                            result.pdb_paths.append(pdb_path)
                            self._analyze_pdb_path(pdb_path, result)
        except (struct.error, UnicodeDecodeError):
            pass

    def _extract_null_terminated_string(self, data: bytes) -> str:
        """提取以null终止的字符串。"""
        try:
            null_pos = data.find(b"\x00")
            if null_pos > 0:
                return data[:null_pos].decode("utf-8", errors="ignore")
        except (ValueError, UnicodeDecodeError):
            pass
        return ""

    # -----------------------------------------------------------------------
    # Internal: String analysis
    # -----------------------------------------------------------------------

    def _analyze_strings(self, strings: List[str], result: PEDebugResult) -> None:
        """分析字符串中的调试信息。"""
        for s in strings:
            # PDB路径检测
            pdb_matches = PDB_PATH_PATTERN.findall(s)
            for pdb_path in pdb_matches:
                if pdb_path not in result.pdb_paths:
                    result.pdb_paths.append(pdb_path)
                    self._analyze_pdb_path(pdb_path, result)

            # 用户名泄露检测
            for pattern, context in USERNAME_PATTERNS:
                match = re.search(pattern, s)
                if match:
                    username = match.group(1)
                    if username not in result.leaked_usernames:
                        result.leaked_usernames.append(username)
                        self._add_finding(
                            result,
                            DebugInfoType.USERNAME_LEAK,
                            DebugSeverity.HIGH,
                            f"Username leaked in path: {context}",
                            s,
                            "CWE-215",
                            username,
                        )

            # 编译器信息检测
            for compiler, pattern in COMPILER_SIGNATURES.items():
                if re.search(pattern, s, re.IGNORECASE):
                    if compiler not in result.compiler_info:
                        result.compiler_info[compiler] = s[:100]
                        self._add_finding(
                            result,
                            DebugInfoType.COMPILER_INFO,
                            DebugSeverity.LOW,
                            f"Compiler information: {compiler}",
                            s,
                            "CWE-215",
                        )

    def _analyze_pdb_path(self, pdb_path: str, result: PEDebugResult) -> None:
        """分析单个PDB路径。"""
        severity = DebugSeverity.MEDIUM
        issues = []

        # 检查敏感关键词
        path_lower = pdb_path.lower()
        for keyword in SENSITIVE_PATH_KEYWORDS:
            if keyword in path_lower:
                severity = DebugSeverity.CRITICAL
                issues.append(f"Sensitive keyword: {keyword}")

        # 检查项目名泄露
        for keyword in PROJECT_PATH_KEYWORDS:
            if f"\\{keyword}\\" in pdb_path or f"/{keyword}/" in pdb_path:
                if severity != DebugSeverity.CRITICAL:
                    severity = DebugSeverity.HIGH
                if f"Project path: {keyword}" not in issues:
                    issues.append(f"Project path: {keyword}")

        # 添加PDB路径发现
        self._add_finding(
            result,
            DebugInfoType.PDB_PATH,
            severity,
            f"PDB path disclosed: {pdb_path}",
            pdb_path,
            "CWE-215",
            pdb_path,
        )

        # 如果有其他问题，单独添加
        for issue in issues:
            self._add_finding(
                result,
                DebugInfoType.PROJECT_PATH_LEAK,
                severity,
                issue,
                pdb_path,
                "CWE-200",
            )

    # -----------------------------------------------------------------------
    # Internal: Section analysis
    # -----------------------------------------------------------------------

    def _analyze_sections(self, sections: List[str], result: PEDebugResult) -> None:
        """分析节列表。"""
        # 只有当sections列表非空时，才检查strip状态
        if sections:
            sections_set = set(sections)

            # 检查debug sections
            for debug_section in DEBUG_SECTIONS:
                if debug_section in sections_set:
                    result.has_debug_section = True
                    self._add_finding(
                        result,
                        DebugInfoType.SYMBOL_RESIDUE,
                        DebugSeverity.HIGH,
                        f"Debug section present: {debug_section}",
                        debug_section,
                        "CWE-215",
                    )

            # 检查是否被strip (只有提供了sections时才能判断)
            if not result.has_debug_section:
                result.is_stripped = True

    # -----------------------------------------------------------------------
    # Internal: Header analysis
    # -----------------------------------------------------------------------

    def _analyze_headers(self, headers: Dict, result: PEDebugResult) -> None:
        """分析PE头部信息。"""
        # 检查Build timestamp
        timestamp = headers.get("timestamp")
        if timestamp:
            result.build_timestamps.append(timestamp)
            self._add_finding(
                result,
                DebugInfoType.TIMESTAMP_LEAK,
                DebugSeverity.LOW,
                f"Build timestamp exposed: {timestamp}",
                str(timestamp),
                "CWE-200",
            )

        # 检查其他头部信息
        if headers.get("has_debug_dir"):
            result.has_symbols = True

    # -----------------------------------------------------------------------
    # Internal: Risk calculation
    # -----------------------------------------------------------------------

    def _calculate_risk(self, result: PEDebugResult) -> None:
        """计算总体风险分数。"""
        score = 0.0

        # PDB路径泄露 - 高风险
        for finding in result.findings:
            if finding.info_type == DebugInfoType.PDB_PATH:
                if finding.severity == DebugSeverity.CRITICAL:
                    score += 3.0
                elif finding.severity == DebugSeverity.HIGH:
                    score += 2.0
                elif finding.severity == DebugSeverity.MEDIUM:
                    score += 1.5
                elif finding.severity == DebugSeverity.LOW:
                    score += 0.5

            # 用户名泄露
            elif finding.info_type == DebugInfoType.USERNAME_LEAK:
                score += 2.5

            # 敏感信息泄露
            elif finding.info_type == DebugInfoType.PROJECT_PATH_LEAK:
                score += 1.5

            # Debug section
            elif finding.info_type == DebugInfoType.SYMBOL_RESIDUE:
                score += 1.0

            # 其他
            elif finding.severity == DebugSeverity.HIGH:
                score += 1.0
            elif finding.severity == DebugSeverity.MEDIUM:
                score += 0.5

        # Debug section存在
        if result.has_debug_section:
            score += 1.0

        # 未被strip
        if not result.is_stripped:
            score += 0.5

        result.risk_score = min(score, 10.0)

        # 风险级别
        if result.risk_score >= 8.0:
            result.risk_summary = "critical"
        elif result.risk_score >= 5.0:
            result.risk_summary = "high"
        elif result.risk_score >= 3.0:
            result.risk_summary = "medium"
        elif result.risk_score >= 1.0:
            result.risk_summary = "low"
        else:
            result.risk_summary = "clean"

    # -----------------------------------------------------------------------
    # Internal: Helpers
    # -----------------------------------------------------------------------

    def _add_finding(
        self,
        result: PEDebugResult,
        info_type: DebugInfoType,
        severity: DebugSeverity,
        description: str,
        evidence: str,
        cwe_id: str = "",
        leaked_data: str = "",
    ) -> None:
        """添加发现。"""
        finding = DebugFinding(
            info_type=info_type,
            severity=severity,
            description=description,
            evidence=evidence,
            cwe_id=cwe_id,
            leaked_data=leaked_data,
        )
        result.findings.append(finding)

        # 统计
        key = info_type.value
        result.info_type_stats[key] = result.info_type_stats.get(key, 0) + 1
