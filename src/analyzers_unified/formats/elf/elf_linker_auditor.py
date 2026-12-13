#!/usr/bin/env python3
"""
ELF 动态链接器安全审计引擎
==========================

分析 ELF 二进制的动态链接器安全属性，检测 RPATH/RUNPATH、DT_NEEDED、
LD_PRELOAD 和 PLT/GOT 相关的安全问题。

分析能力:
- RPATH/RUNPATH 危险检测（可写目录、不存在路径、相对路径）
- DT_NEEDED 库劫持风险
- LD_PRELOAD 注入检测
- PLT/GOT 安全检查（lazy binding、RELRO）
- 符号版本控制审计
- 链接器脚本风险
- CWE + MITRE ATT&CK 映射
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举定义 ─────────────────────────────────────────────────────


class LinkerIssueType(Enum):
    """链接器问题类型"""

    RPATH_ISSUE = "rpath_issue"
    RUNPATH_ISSUE = "runpath_issue"
    DT_NEEDED_HIJACK = "dt_needed_hijack"
    LD_PRELOAD_INJECTION = "ld_preload_injection"
    PLT_GOT_RISK = "plt_got_risk"
    SYMBOL_VERSION = "symbol_version"
    LINKER_SCRIPT = "linker_script"
    LAZY_BINDING = "lazy_binding"


class LinkerSeverity(Enum):
    """严重程度"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ─── 数据模型 ─────────────────────────────────────────────────────


@dataclass
class LinkerFinding:
    """单个链接器发现"""

    issue_type: LinkerIssueType
    severity: LinkerSeverity
    description: str
    evidence: str
    cwe_id: str = ""
    mitre_id: str = ""
    path_or_lib: str = ""  # RPATH/RUNPATH 路径或库名


@dataclass
class LinkerAuditResult:
    """链接器审计结果"""

    findings: List[LinkerFinding] = field(default_factory=list)
    rpath_entries: List[str] = field(default_factory=list)
    runpath_entries: List[str] = field(default_factory=list)
    needed_libs: List[str] = field(default_factory=list)
    issue_type_stats: Dict[str, int] = field(default_factory=dict)
    severity_stats: Dict[str, int] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_summary: str = ""


# ─── 常量定义 ─────────────────────────────────────────────────────

DANGEROUS_RPATH_PATTERNS = [
    ".",  # 当前目录
    "$ORIGIN/..",  # 相对于二进制的父目录
    "/tmp",  # 临时目录
    "/var/tmp",  # 临时目录
    "/dev/shm",  # 共享内存
    "/var/run/shm",  # 旧式临时目录
]

# 常见被劫持的库
HIJACKABLE_LIBS = {
    "libcrypto.so",
    "libcrypto.so.1",
    "libcrypto.so.1.0.0",
    "libcrypto.so.1.1",
    "libssl.so",
    "libssl.so.1",
    "libssl.so.1.0.0",
    "libssl.so.1.1",
    "libpthread.so",
    "libpthread.so.0",
    "libc.so",
    "libc.so.6",
    "libm.so",
    "libm.so.6",
    "libdl.so",
    "libdl.so.2",
    "libz.so",
    "libz.so.1",
    "libx11.so",
    "libx11.so.6",
    "libxml2.so",
    "libxml2.so.2",
}

LD_PRELOAD_PATTERNS = [
    r"LD_PRELOAD",
    r"ld\.so\.preload",
    r"LD_AUDIT",
    r"/etc/ld\.so\.preload",
]

# CWE 映射
CWE_MAP = {
    "CWE-426": "Untrusted Search Path",
    "CWE-427": "Uncontrolled Search Path Element",
    "CWE-428": "Unquoted Search Path or Element",
    "CWE-426-A": "Unsafe DT_NEEDED Library",
    "CWE-1104": "Use of Unmaintained Third Party Components",
}

# MITRE ATT&CK 映射
MITRE_MAP = {
    "T1574.006": "Hijack Execution Flow: Dynamic Linker Hijacking",
    "T1574.001": "Hijack Execution Flow: DLL Search Order Hijacking",
    "T1574.010": "Hijack Execution Flow: Services File Permissions Weakness",
    "T1547.008": "Boot or Logon Initialization Scripts: rc.common",
    "T1574": "Hijack Execution Flow",
}


# ─── 风险检测函数 ─────────────────────────────────────────────────


def _is_writable_directory(path: str) -> bool:
    """检查目录是否可写"""
    try:
        p = Path(path)
        return p.exists() and p.is_dir() and p.stat().st_mode & 0o200
    except Exception:
        return False


def _is_relative_path(path: str) -> bool:
    """检查路径是否为相对路径"""
    return not path.startswith("/") and not path.startswith("$")


def _path_exists(path: str) -> bool:
    """检查路径是否存在"""
    try:
        return Path(path).exists()
    except Exception:
        return False


# ─── 分析引擎 ─────────────────────────────────────────────────────


class ElfLinkerAuditor:
    """ELF 动态链接器安全审计器"""

    def __init__(self) -> None:
        self._findings: List[LinkerFinding] = []
        self._rpath_entries: List[str] = []
        self._runpath_entries: List[str] = []
        self._needed_libs: List[str] = []

    def audit(
        self,
        rpath: Optional[List[str]] = None,
        runpath: Optional[List[str]] = None,
        needed_libs: Optional[List[str]] = None,
        symbols: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        relro: Optional[str] = None,
        bind_now: bool = False,
    ) -> LinkerAuditResult:
        """
        执行 ELF 链接器审计

        Args:
            rpath: RPATH 条目列表
            runpath: RUNPATH 条目列表
            needed_libs: DT_NEEDED 库列表
            symbols: 符号列表
            strings: 字符串列表
            relro: RELRO 状态 ('full', 'partial', 'none')
            bind_now: 是否启用 BIND_NOW

        Returns:
            审计结果
        """
        self._findings = []
        self._rpath_entries = rpath or []
        self._runpath_entries = runpath or []
        self._needed_libs = needed_libs or []

        # 执行各项检查
        self._check_rpath()
        self._check_runpath()
        self._check_dt_needed()
        self._check_ld_preload(strings or [])
        self._check_plt_got(relro, bind_now)
        self._check_symbol_versions(symbols or [])
        self._check_linker_script(strings or [])

        # 生成结果
        result = self._generate_result()
        return result

    def _check_rpath(self) -> None:
        """检查 RPATH 危险"""
        for path in self._rpath_entries:
            # 检查 . 当前目录
            if path == ".":
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.RPATH_ISSUE,
                        severity=LinkerSeverity.CRITICAL,
                        description="RPATH contains current directory (.) - library hijacking risk",
                        evidence=f'RPATH entry: "{path}"',
                        cwe_id="CWE-426",
                        mitre_id="T1574.006",
                        path_or_lib=path,
                    )
                )

            # 检查危险模式
            for pattern in DANGEROUS_RPATH_PATTERNS:
                if path == pattern or path.endswith(pattern):
                    severity = LinkerSeverity.CRITICAL if pattern == "." else LinkerSeverity.HIGH
                    self._findings.append(
                        LinkerFinding(
                            issue_type=LinkerIssueType.RPATH_ISSUE,
                            severity=severity,
                            description=f"RPATH contains dangerous directory: {pattern}",
                            evidence=f'RPATH entry: "{path}"',
                            cwe_id="CWE-427",
                            mitre_id="T1574.006",
                            path_or_lib=path,
                        )
                    )

            # 检查可写目录
            if _is_writable_directory(path):
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.RPATH_ISSUE,
                        severity=LinkerSeverity.CRITICAL,
                        description="RPATH points to world-writable directory",
                        evidence=f'RPATH entry: "{path}" (writable)',
                        cwe_id="CWE-426",
                        mitre_id="T1574.006",
                        path_or_lib=path,
                    )
                )

            # 检查相对路径（不以 $ORIGIN 开头）
            if _is_relative_path(path) and not path.startswith("$"):
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.RPATH_ISSUE,
                        severity=LinkerSeverity.MEDIUM,
                        description="RPATH contains relative path without $ORIGIN",
                        evidence=f'RPATH entry: "{path}"',
                        cwe_id="CWE-427",
                        mitre_id="T1574.006",
                        path_or_lib=path,
                    )
                )

            # 检查不存在的路径
            if not path.startswith("$") and not _path_exists(path):
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.RPATH_ISSUE,
                        severity=LinkerSeverity.LOW,
                        description="RPATH points to non-existent directory",
                        evidence=f'RPATH entry: "{path}" (does not exist)',
                        cwe_id="CWE-427",
                        mitre_id="T1574.006",
                        path_or_lib=path,
                    )
                )

    def _check_runpath(self) -> None:
        """检查 RUNPATH 危险（与 RPATH 类似但优先级不同）"""
        for path in self._runpath_entries:
            # RUNPATH 本身比 RPATH 更安全（不会覆盖 LD_LIBRARY_PATH），但仍需检查
            if path == ".":
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.RUNPATH_ISSUE,
                        severity=LinkerSeverity.HIGH,
                        description="RUNPATH contains current directory (.) - library hijacking risk",
                        evidence=f'RUNPATH entry: "{path}"',
                        cwe_id="CWE-426",
                        mitre_id="T1574.006",
                        path_or_lib=path,
                    )
                )

            for pattern in DANGEROUS_RPATH_PATTERNS:
                if path == pattern or path.endswith(pattern):
                    self._findings.append(
                        LinkerFinding(
                            issue_type=LinkerIssueType.RUNPATH_ISSUE,
                            severity=LinkerSeverity.HIGH,
                            description=f"RUNPATH contains dangerous directory: {pattern}",
                            evidence=f'RUNPATH entry: "{path}"',
                            cwe_id="CWE-427",
                            mitre_id="T1574.006",
                            path_or_lib=path,
                        )
                    )

            if _is_writable_directory(path):
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.RUNPATH_ISSUE,
                        severity=LinkerSeverity.HIGH,
                        description="RUNPATH points to world-writable directory",
                        evidence=f'RUNPATH entry: "{path}" (writable)',
                        cwe_id="CWE-426",
                        mitre_id="T1574.006",
                        path_or_lib=path,
                    )
                )

    def _check_dt_needed(self) -> None:
        """检查 DT_NEEDED 库劫持风险"""
        for lib in self._needed_libs:
            # 不完整路径（不以 / 开头）- 容易被劫持
            if not lib.startswith("/") and not lib.startswith("$"):
                severity = (
                    LinkerSeverity.CRITICAL if lib in HIJACKABLE_LIBS else LinkerSeverity.HIGH
                )
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.DT_NEEDED_HIJACK,
                        severity=severity,
                        description=f"DT_NEEDED library with incomplete path (hijackable): {lib}",
                        evidence=f'DT_NEEDED entry: "{lib}"',
                        cwe_id="CWE-426-A",
                        mitre_id="T1574.006",
                        path_or_lib=lib,
                    )
                )

            # 检查常见被劫持的库
            lib_basename = lib.split("/")[-1]
            if lib_basename in HIJACKABLE_LIBS:
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.DT_NEEDED_HIJACK,
                        severity=LinkerSeverity.MEDIUM,
                        description=f"DT_NEEDED library commonly hijacked: {lib}",
                        evidence=f'DT_NEEDED entry: "{lib}"',
                        cwe_id="CWE-426",
                        mitre_id="T1574.006",
                        path_or_lib=lib,
                    )
                )

            # 检查版本需求缺失（.so 后缀没有版本号）
            if lib.endswith(".so") and not re.search(r"\.so\.\d", lib):
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.DT_NEEDED_HIJACK,
                        severity=LinkerSeverity.MEDIUM,
                        description=f"DT_NEEDED library missing version requirement: {lib}",
                        evidence=f'DT_NEEDED entry: "{lib}"',
                        cwe_id="CWE-426",
                        mitre_id="T1574.006",
                        path_or_lib=lib,
                    )
                )

    def _check_ld_preload(self, strings: List[str]) -> None:
        """检查 LD_PRELOAD 注入风险"""
        for pattern_str in LD_PRELOAD_PATTERNS:
            pattern = re.compile(pattern_str, re.IGNORECASE)
            for s in strings:
                if pattern.search(s):
                    self._findings.append(
                        LinkerFinding(
                            issue_type=LinkerIssueType.LD_PRELOAD_INJECTION,
                            severity=LinkerSeverity.MEDIUM,
                            description="LD_PRELOAD reference found in binary strings",
                            evidence=f'String: "{s}"',
                            cwe_id="CWE-426",
                            mitre_id="T1574.006",
                            path_or_lib=s,
                        )
                    )

    def _check_plt_got(self, relro: Optional[str], bind_now: bool) -> None:
        """检查 PLT/GOT 安全"""
        # Lazy binding 风险
        if not bind_now:
            self._findings.append(
                LinkerFinding(
                    issue_type=LinkerIssueType.LAZY_BINDING,
                    severity=LinkerSeverity.MEDIUM,
                    description="Binary uses lazy binding (BIND_NOW not set) - potential for GOT hijacking",
                    evidence="BIND_NOW flag not set",
                    cwe_id="CWE-426",
                    mitre_id="T1574.006",
                    path_or_lib="BIND_NOW",
                )
            )

        # RELRO 检查
        if relro == "none" or relro is None:
            self._findings.append(
                LinkerFinding(
                    issue_type=LinkerIssueType.PLT_GOT_RISK,
                    severity=LinkerSeverity.HIGH,
                    description="Binary compiled without RELRO - GOT section is writable",
                    evidence="RELRO: none",
                    cwe_id="CWE-426",
                    mitre_id="T1574.006",
                    path_or_lib="RELRO",
                )
            )
        elif relro == "partial":
            self._findings.append(
                LinkerFinding(
                    issue_type=LinkerIssueType.PLT_GOT_RISK,
                    severity=LinkerSeverity.MEDIUM,
                    description="Binary compiled with partial RELRO - GOT section partially protected",
                    evidence="RELRO: partial",
                    cwe_id="CWE-426",
                    mitre_id="T1574.006",
                    path_or_lib="RELRO",
                )
            )

    def _check_symbol_versions(self, symbols: List[str]) -> None:
        """检查符号版本控制"""
        # 简单的启发式：如果符号列表存在但不包含版本信息，可能存在版本控制缺陷
        if symbols and len(symbols) > 0:
            symbols_without_version = [s for s in symbols if "@@" not in s and "@" not in s]
            if len(symbols_without_version) > len(symbols) * 0.5:  # 超过50%
                self._findings.append(
                    LinkerFinding(
                        issue_type=LinkerIssueType.SYMBOL_VERSION,
                        severity=LinkerSeverity.LOW,
                        description="Many exported symbols missing version information",
                        evidence=f"{len(symbols_without_version)}/{len(symbols)} symbols unversioned",
                        cwe_id="CWE-426",
                        mitre_id="T1574.006",
                        path_or_lib="symbols",
                    )
                )

    def _check_linker_script(self, strings: List[str]) -> None:
        """检查链接器脚本风险"""
        linker_script_indicators = [
            r"SECTIONS\s*\{",
            r"MEMORY\s*\{",
            r"ld-musl",
            r"ld-linux",
        ]
        for pattern_str in linker_script_indicators:
            pattern = re.compile(pattern_str, re.IGNORECASE)
            for s in strings:
                if pattern.search(s):
                    self._findings.append(
                        LinkerFinding(
                            issue_type=LinkerIssueType.LINKER_SCRIPT,
                            severity=LinkerSeverity.LOW,
                            description="Custom linker script indicators found",
                            evidence=f'String: "{s}"',
                            cwe_id="CWE-427",
                            mitre_id="T1574.006",
                            path_or_lib=s,
                        )
                    )
                    break  # 只报告一次

    def _generate_result(self) -> LinkerAuditResult:
        """生成审计结果"""
        result = LinkerAuditResult()
        result.findings = self._findings
        result.rpath_entries = self._rpath_entries
        result.runpath_entries = self._runpath_entries
        result.needed_libs = self._needed_libs

        # 统计
        for finding in self._findings:
            issue_type = finding.issue_type.value
            result.issue_type_stats[issue_type] = result.issue_type_stats.get(issue_type, 0) + 1

            severity = finding.severity.value
            result.severity_stats[severity] = result.severity_stats.get(severity, 0) + 1

        # 计算风险分数 (0-10)
        severity_weights = {
            "critical": 3.0,
            "high": 2.0,
            "medium": 1.0,
            "low": 0.3,
            "info": 0.1,
        }
        total_score = sum(
            severity_weights.get(finding.severity.value, 0) for finding in self._findings
        )
        result.risk_score = min(10.0, total_score)

        # 生成摘要
        if result.risk_score >= 8.0:
            result.risk_summary = "CRITICAL: Multiple critical linker security issues detected"
        elif result.risk_score >= 6.0:
            result.risk_summary = "HIGH: Significant linker security vulnerabilities found"
        elif result.risk_score >= 3.0:
            result.risk_summary = "MEDIUM: Some linker security concerns detected"
        elif result.risk_score > 0:
            result.risk_summary = "LOW: Minor linker security observations"
        else:
            result.risk_summary = "CLEAN: No linker security issues detected"

        return result

    def get_summary(self, result: LinkerAuditResult) -> Dict[str, Any]:
        """生成可读的摘要"""
        return {
            "risk_score": round(result.risk_score, 2),
            "risk_summary": result.risk_summary,
            "total_findings": len(result.findings),
            "critical": result.severity_stats.get("critical", 0),
            "high": result.severity_stats.get("high", 0),
            "medium": result.severity_stats.get("medium", 0),
            "low": result.severity_stats.get("low", 0),
            "rpath_count": len(result.rpath_entries),
            "runpath_count": len(result.runpath_entries),
            "needed_libs_count": len(result.needed_libs),
            "by_type": result.issue_type_stats,
        }
