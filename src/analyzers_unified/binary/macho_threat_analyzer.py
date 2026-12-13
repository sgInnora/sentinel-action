"""
Mach-O Threat Indicator Analyzer
==================================

从 Mach-O 二进制中提取安全威胁指标，包括:
- 危险系统调用检测 (ptrace, sysctl, task_for_pid, mach_vm_write)
- iOS/macOS 特有威胁 (Keychain 窃取, 动态库注入, 越狱检测)
- 反调试/反分析技术识别
- 网络通信行为检测
- 文件系统操作监控
- 代码签名绕过尝试
- MITRE ATT&CK 映射 (移动端 ATT&CK 技术)

设计目标:
- 纯静态分析，不执行二进制
- 输入为字符串/反汇编/符号表，不依赖 Mach-O 解析库
- 每个检测规则映射到 MITRE Mobile ATT&CK 技术 ID
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class MachOType(Enum):
    """Mach-O 二进制类型。"""

    EXECUTABLE = "executable"
    DYLIB = "dylib"  # Dynamic library
    BUNDLE = "bundle"  # Bundle (plugin)
    KEXT = "kext"  # Kernel extension
    UNKNOWN = "unknown"


class ThreatCategory(Enum):
    """威胁类别（iOS/macOS 特有）。"""

    ANTI_DEBUG = "anti_debug"
    ANTI_ANALYSIS = "anti_analysis"
    NETWORK = "network"
    FILE_SYSTEM = "file_system"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CRYPTO = "crypto"
    PROCESS_INJECTION = "process_injection"
    PERSISTENCE = "persistence"
    JAILBREAK_DETECTION = "jailbreak_detection"
    KEYCHAIN_ACCESS = "keychain_access"
    DATA_EXFILTRATION = "data_exfiltration"
    COMMAND_EXECUTION = "command_execution"
    CODE_SIGNATURE_BYPASS = "code_signature_bypass"
    PRIVATE_API_ABUSE = "private_api_abuse"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ThreatIndicator:
    """单个威胁指标。"""

    category: ThreatCategory
    severity: Severity
    description: str
    evidence: List[str]
    mitre_id: str = ""
    mitre_name: str = ""
    confidence: float = 0.8
    cwe_id: str = ""


@dataclass
class SymbolAnalysis:
    """符号表分析结果。"""

    total_symbols: int = 0
    imported_functions: List[str] = field(default_factory=list)
    exported_functions: List[str] = field(default_factory=list)
    dangerous_imports: List[str] = field(default_factory=list)
    stripped: bool = False


@dataclass
class SectionAnalysis:
    """节区分析结果。"""

    total_sections: int = 0
    executable_sections: int = 0
    writable_executable: int = 0
    high_entropy_sections: List[str] = field(default_factory=list)
    suspicious_names: List[str] = field(default_factory=list)


@dataclass
class StringAnalysis:
    """字符串分析结果。"""

    total_strings: int = 0
    urls: List[str] = field(default_factory=list)
    ips: List[str] = field(default_factory=list)
    file_paths: List[str] = field(default_factory=list)
    shell_commands: List[str] = field(default_factory=list)
    keychain_references: List[str] = field(default_factory=list)
    jailbreak_paths: List[str] = field(default_factory=list)
    crypto_references: List[str] = field(default_factory=list)


@dataclass
class EntitlementAnalysis:
    """权限分析结果。"""

    total_entitlements: int = 0
    dangerous_entitlements: List[str] = field(default_factory=list)
    get_task_allow: bool = False
    dynamic_codesigning: bool = False
    private_entitlements: List[str] = field(default_factory=list)


@dataclass
class MachOThreatResult:
    """Mach-O 威胁分析完整结果。"""

    macho_type: MachOType
    arch: str
    indicators: List[ThreatIndicator]
    symbol_analysis: SymbolAnalysis
    section_analysis: SectionAnalysis
    string_analysis: StringAnalysis
    entitlement_analysis: EntitlementAnalysis
    risk_score: float  # 0.0 - 10.0
    mitre_techniques: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "macho_type": self.macho_type.value,
            "arch": self.arch,
            "risk_score": round(self.risk_score, 1),
            "total_indicators": len(self.indicators),
            "indicators": [
                {
                    "category": ind.category.value,
                    "severity": ind.severity.value,
                    "description": ind.description,
                    "evidence": ind.evidence,
                    "mitre_id": ind.mitre_id,
                    "confidence": round(ind.confidence, 2),
                }
                for ind in self.indicators
            ],
            "severity_distribution": self._severity_counts(),
            "mitre_techniques": self.mitre_techniques,
            "symbol_analysis": {
                "total": self.symbol_analysis.total_symbols,
                "dangerous_imports": self.symbol_analysis.dangerous_imports,
                "stripped": self.symbol_analysis.stripped,
            },
            "section_analysis": {
                "total": self.section_analysis.total_sections,
                "writable_executable": self.section_analysis.writable_executable,
                "high_entropy": self.section_analysis.high_entropy_sections,
            },
            "string_analysis": {
                "urls": self.string_analysis.urls,
                "ips": self.string_analysis.ips,
                "jailbreak_paths": self.string_analysis.jailbreak_paths,
                "keychain_refs": self.string_analysis.keychain_references,
            },
            "entitlement_analysis": {
                "total": self.entitlement_analysis.total_entitlements,
                "dangerous": self.entitlement_analysis.dangerous_entitlements,
                "get_task_allow": self.entitlement_analysis.get_task_allow,
            },
        }

    def _severity_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for ind in self.indicators:
            key = ind.severity.value
            counts[key] = counts.get(key, 0) + 1
        return counts


# ---------------------------------------------------------------------------
# Detection Rules
# ---------------------------------------------------------------------------

# Dangerous imports → (category, severity, mitre, description)
DANGEROUS_IMPORTS: Dict[str, tuple] = {
    # Anti-debug & System introspection (ptrace family)
    "ptrace": (ThreatCategory.ANTI_DEBUG, Severity.HIGH, "T1401", "Anti-debugging via ptrace"),
    "sysctl": (
        ThreatCategory.ANTI_DEBUG,
        Severity.HIGH,
        "T1401",
        "System configuration inspection (debug detection)",
    ),
    "task_for_pid": (
        ThreatCategory.ANTI_DEBUG,
        Severity.CRITICAL,
        "T1401",
        "Task port access (anti-debug)",
    ),
    "mach_port_allocate": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.HIGH,
        "T1407",
        "Mach port allocation",
    ),
    "mach_port_insert_right": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.HIGH,
        "T1407",
        "Mach port manipulation",
    ),
    "thread_create_running": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.CRITICAL,
        "T1407",
        "Remote thread creation",
    ),
    "mach_vm_write": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.CRITICAL,
        "T1407",
        "Remote memory writing",
    ),
    "mach_vm_allocate": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.HIGH,
        "T1407",
        "Remote memory allocation",
    ),
    "vm_write": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.CRITICAL,
        "T1407",
        "VM write for code injection",
    ),
    # Dynamic library injection
    "dlopen": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.MEDIUM,
        "T1407",
        "Dynamic library loading",
    ),
    "dlsym": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.MEDIUM,
        "T1407",
        "Dynamic symbol resolution",
    ),
    "dladdr": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.LOW,
        "T1407",
        "Dynamic library address lookup",
    ),
    # Command execution
    "execve": (
        ThreatCategory.COMMAND_EXECUTION,
        Severity.HIGH,
        "T1407",
        "Process execution via execve",
    ),
    "execvp": (
        ThreatCategory.COMMAND_EXECUTION,
        Severity.HIGH,
        "T1407",
        "Process execution via execvp",
    ),
    "system": (
        ThreatCategory.COMMAND_EXECUTION,
        Severity.CRITICAL,
        "T1407",
        "Shell command execution",
    ),
    "popen": (ThreatCategory.COMMAND_EXECUTION, Severity.HIGH, "T1407", "Shell command with pipe"),
    "posix_spawn": (
        ThreatCategory.COMMAND_EXECUTION,
        Severity.HIGH,
        "T1407",
        "POSIX spawn process",
    ),
    "fork": (ThreatCategory.COMMAND_EXECUTION, Severity.MEDIUM, "T1407", "Process forking"),
    # Network communication
    "socket": (ThreatCategory.NETWORK, Severity.MEDIUM, "T1071", "Socket creation"),
    "connect": (ThreatCategory.NETWORK, Severity.MEDIUM, "T1071", "Network connection"),
    "sendto": (ThreatCategory.DATA_EXFILTRATION, Severity.MEDIUM, "T1048", "Send data to network"),
    "recvfrom": (ThreatCategory.NETWORK, Severity.MEDIUM, "T1071", "Receive data from network"),
    "bind": (
        ThreatCategory.PERSISTENCE,
        Severity.HIGH,
        "T1547",
        "Bind to port (potential backdoor)",
    ),
    "listen": (ThreatCategory.PERSISTENCE, Severity.HIGH, "T1547", "Listen for connections"),
    # Network via iOS APIs
    "CFSocketCreate": (
        ThreatCategory.NETWORK,
        Severity.MEDIUM,
        "T1071",
        "CoreFoundation socket creation",
    ),
    "CFStreamCreatePairWithSocketToHost": (
        ThreatCategory.NETWORK,
        Severity.MEDIUM,
        "T1071",
        "Network stream creation",
    ),
    "NSURLSession": (ThreatCategory.NETWORK, Severity.LOW, "T1071", "HTTP/HTTPS connection"),
    # File system operations
    "open": (ThreatCategory.FILE_SYSTEM, Severity.LOW, "T1426", "File opening"),
    "unlink": (
        ThreatCategory.FILE_SYSTEM,
        Severity.MEDIUM,
        "T1070.004",
        "File deletion (anti-forensics)",
    ),
    "symlink": (ThreatCategory.FILE_SYSTEM, Severity.MEDIUM, "T1547", "Symbolic link creation"),
    "chmod": (ThreatCategory.FILE_SYSTEM, Severity.MEDIUM, "T1222", "Change file permissions"),
    "chown": (ThreatCategory.FILE_SYSTEM, Severity.MEDIUM, "T1222", "Change file owner"),
    # Keychain access (iOS/macOS critical)
    "SecItemCopyMatching": (
        ThreatCategory.KEYCHAIN_ACCESS,
        Severity.CRITICAL,
        "T1409",
        "Keychain credential theft",
    ),
    "SecItemAdd": (
        ThreatCategory.KEYCHAIN_ACCESS,
        Severity.HIGH,
        "T1409",
        "Keychain item insertion",
    ),
    "SecItemDelete": (
        ThreatCategory.KEYCHAIN_ACCESS,
        Severity.MEDIUM,
        "T1409",
        "Keychain item deletion",
    ),
    "SecItemUpdate": (
        ThreatCategory.KEYCHAIN_ACCESS,
        Severity.HIGH,
        "T1409",
        "Keychain item modification",
    ),
    # Jailbreak detection/bypass
    "sandbox_check": (
        ThreatCategory.JAILBREAK_DETECTION,
        Severity.HIGH,
        "T1418",
        "Sandbox capability check",
    ),
    "csops": (
        ThreatCategory.CODE_SIGNATURE_BYPASS,
        Severity.CRITICAL,
        "T1406",
        "Code signature query",
    ),
    "proc_info": (
        ThreatCategory.ANTI_ANALYSIS,
        Severity.MEDIUM,
        "T1418",
        "Process information inspection",
    ),
    # Crypto operations
    "EVP_EncryptInit": (ThreatCategory.CRYPTO, Severity.LOW, "T1406", "OpenSSL encryption"),
    "EVP_DecryptInit": (ThreatCategory.CRYPTO, Severity.LOW, "T1406", "OpenSSL decryption"),
    "AES_encrypt": (ThreatCategory.CRYPTO, Severity.LOW, "T1406", "AES encryption"),
    "SHA256_Init": (ThreatCategory.CRYPTO, Severity.INFO, "", "SHA-256 hashing"),
    "MD5_Init": (ThreatCategory.CRYPTO, Severity.MEDIUM, "T1406", "MD5 hashing (weak)"),
}

# Anti-debug patterns in disassembly
ANTI_DEBUG_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": r"ptrace\s*\(\s*PT_DENY_ATTACH",
        "description": "Anti-debug: ptrace PT_DENY_ATTACH",
        "mitre_id": "T1401",
        "severity": Severity.HIGH,
    },
    {
        "pattern": r"sysctl.*CTL_KERN.*KERN_PROC",
        "description": "Anti-debug: sysctl process flags inspection",
        "mitre_id": "T1401",
        "severity": Severity.HIGH,
    },
    {
        "pattern": r"AmIBeingDebugged|_NSIsDebuggerAttached",
        "description": "Anti-debug: Debugger presence check",
        "mitre_id": "T1401",
        "severity": Severity.HIGH,
    },
    {
        "pattern": r"P_TRACED|SIGSTOP",
        "description": "Anti-debug: Process trace flag check",
        "mitre_id": "T1401",
        "severity": Severity.MEDIUM,
    },
]

# Jailbreak detection patterns
JAILBREAK_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": r"/Applications/Cydia\.app|/Applications/Sileo\.app",
        "description": "Jailbreak detection: Package manager detection",
        "mitre_id": "T1418",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"/private/var/lib/apt|/var/lib/cydia",
        "description": "Jailbreak detection: Jailbreak package paths",
        "mitre_id": "T1418",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"stat\s*\(\s*/bin/bash|/bin/zsh",
        "description": "Jailbreak detection: Shell binary check",
        "mitre_id": "T1418",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"canOpenURL.*cydia://|can_open_url.*jailbreak",
        "description": "Jailbreak detection: URL scheme check",
        "mitre_id": "T1418",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"fork\s*\(\s*\).*check",
        "description": "Jailbreak detection: Fork behavior check",
        "mitre_id": "T1418",
        "severity": Severity.HIGH,
    },
]

# Suspicious string patterns
SUSPICIOUS_STRING_PATTERNS: Dict[str, re.Pattern] = {
    "url": re.compile(r"https?://[^\s\"']{5,200}", re.IGNORECASE),
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "shell_cmd": re.compile(
        r"(?:/bin/(?:sh|bash|zsh|dash)|/usr/bin/(?:env|python|perl|wget|curl))\b"
    ),
    "keychain_query": re.compile(r"kSecClass|kSecAttr|SecCopyErrorMessageString", re.IGNORECASE),
    "entitlement_abuse": re.compile(r"com\.apple\.private\.|platform-application", re.IGNORECASE),
    "private_api": re.compile(r"\b_[a-zA-Z0-9]+:\b"),  # Objective-C private methods
    "crypto_ref": re.compile(r"\b(?:AES|RSA|DES|3DES|Blowfish|ChaCha20|RC4|XOR)\b", re.IGNORECASE),
}

# Benign IP patterns
_BENIGN_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}


# ---------------------------------------------------------------------------
# Mach-O Threat Analyzer
# ---------------------------------------------------------------------------


class MachOThreatAnalyzer:
    """Mach-O 二进制威胁指标分析器。

    用法::

        analyzer = MachOThreatAnalyzer()
        result = analyzer.analyze(
            {
                "type": "executable",
                "arch": "arm64",
                "sections": [...],
                "symbols": {...},
                "strings": [...],
                "load_commands": [...],
                "entitlements": {...},
                "disassembly": "...",
            }
        )
    """

    # Severity → risk weight for score calculation
    _SEVERITY_WEIGHTS = {
        Severity.CRITICAL: 3.0,
        Severity.HIGH: 2.0,
        Severity.MEDIUM: 1.0,
        Severity.LOW: 0.3,
        Severity.INFO: 0.0,
    }

    def analyze(self, macho_info: Dict[str, Any]) -> MachOThreatResult:
        """Analyze Mach-O binary for threat indicators.

        Args:
            macho_info: Dictionary with keys:
                - type: "executable" | "dylib" | "bundle" | "kext"
                - arch: "arm64", "x86_64", etc.
                - sections: list of {name, entropy, size, flags, virtual_size}
                - symbols: {imported: [...], exported: [...]}
                - strings: list of extracted strings
                - load_commands: list of load commands
                - entitlements: dict of entitlements
                - disassembly: optional disassembly text
        """
        indicators: List[ThreatIndicator] = []

        macho_type = self._detect_type(macho_info.get("type", "unknown"))
        arch = macho_info.get("arch", "unknown")
        sym_analysis = self._analyze_symbols(macho_info, indicators)
        sec_analysis = self._analyze_sections(macho_info, indicators)
        str_analysis = self._analyze_strings(macho_info, indicators)
        ent_analysis = self._analyze_entitlements(macho_info, indicators)
        self._analyze_disassembly(macho_info, indicators)
        self._analyze_load_commands(macho_info, indicators)
        self._detect_combined_behaviors(macho_info, indicators, sym_analysis)

        # Deduplicate MITRE techniques
        mitre = sorted(set(ind.mitre_id for ind in indicators if ind.mitre_id))
        risk = self._compute_risk_score(indicators)

        return MachOThreatResult(
            macho_type=macho_type,
            arch=arch,
            indicators=indicators,
            symbol_analysis=sym_analysis,
            section_analysis=sec_analysis,
            string_analysis=str_analysis,
            entitlement_analysis=ent_analysis,
            risk_score=risk,
            mitre_techniques=mitre,
        )

    def get_stats(self) -> Dict[str, Any]:
        """Return analyzer configuration stats."""
        return {
            "dangerous_imports_tracked": len(DANGEROUS_IMPORTS),
            "anti_debug_patterns": len(ANTI_DEBUG_PATTERNS),
            "jailbreak_patterns": len(JAILBREAK_PATTERNS),
            "string_pattern_types": list(SUSPICIOUS_STRING_PATTERNS.keys()),
            "threat_categories": [c.value for c in ThreatCategory],
            "severity_levels": [s.value for s in Severity],
        }

    # -------------------------------------------------------------------
    # Symbol Analysis
    # -------------------------------------------------------------------

    def _analyze_symbols(
        self,
        macho_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> SymbolAnalysis:
        symbols = macho_info.get("symbols", {})
        imported = symbols.get("imported", [])
        exported = symbols.get("exported", [])
        stripped = symbols.get("stripped", False) or (
            not imported and not exported and macho_info.get("stripped", False)
        )

        dangerous: List[str] = []
        for func_name in imported:
            # Strip version suffix if present
            base = func_name.split("@")[0]
            if base in DANGEROUS_IMPORTS:
                cat, sev, mitre, desc = DANGEROUS_IMPORTS[base]
                dangerous.append(base)
                indicators.append(
                    ThreatIndicator(
                        category=cat,
                        severity=sev,
                        description=desc,
                        evidence=[f"Import: {func_name}"],
                        mitre_id=mitre,
                        mitre_name=desc,
                        confidence=0.9,
                    )
                )

        if stripped:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.ANTI_ANALYSIS,
                    severity=Severity.MEDIUM,
                    description="Binary is stripped (symbols removed)",
                    evidence=["No debug symbols found"],
                    mitre_id="T1406",
                    confidence=0.95,
                )
            )

        return SymbolAnalysis(
            total_symbols=len(imported) + len(exported),
            imported_functions=list(imported),
            exported_functions=list(exported),
            dangerous_imports=dangerous,
            stripped=stripped,
        )

    # -------------------------------------------------------------------
    # Section Analysis
    # -------------------------------------------------------------------

    def _analyze_sections(
        self,
        macho_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> SectionAnalysis:
        sections = macho_info.get("sections", [])
        exec_count = 0
        rwx_count = 0
        high_entropy: List[str] = []
        suspicious_names: List[str] = []

        # Known benign Mach-O sections
        known_names = {
            "__text",
            "__data",
            "__bss",
            "__const",
            "__cstring",
            "__rodata",
            "__init",
            "__fini",
            "__plt",
            "__got",
            "__dyld",
            "__dynamic",
            "__interp",
            "__note",
            "__debug_info",
            "__debug_abbrev",
            "__debug_line",
            "__debug_str",
            "__debug_ranges",
            "__eh_frame",
            "__gcc_except_tab",
            "__objc_classlist",
            "__objc_protolist",
            "__objc_imageinfo",
            "__objc_const",
            "__objc_classrefs",
            "__objc_selrefs",
            "__objc_methname",
            "__objc_methtype",
            "__objc_classname",
            "__data_const",
            "__linkedit",
            "__pagezero",
            "__PAGEZERO",
        }

        for sec in sections:
            name = sec.get("name", "")
            flags = sec.get("flags", "")
            entropy = sec.get("entropy", 0.0)

            if "x" in flags:
                exec_count += 1
            if "w" in flags and "x" in flags:
                rwx_count += 1
            if entropy > 7.0:
                high_entropy.append(name)
            if name and name not in known_names and not name.startswith("__debug"):
                suspicious_names.append(name)

        if rwx_count > 0:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.PROCESS_INJECTION,
                    severity=Severity.HIGH,
                    description=f"Found {rwx_count} RWX section(s) — code injection risk",
                    evidence=["Section with write+execute permissions"],
                    mitre_id="T1407",
                    confidence=0.85,
                )
            )

        if high_entropy:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.ANTI_ANALYSIS,
                    severity=Severity.MEDIUM,
                    description=f"High entropy section(s): {', '.join(high_entropy)}",
                    evidence=["Entropy > 7.0 suggests packing/encryption"],
                    mitre_id="T1406",
                    confidence=0.75,
                )
            )

        if suspicious_names:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.ANTI_ANALYSIS,
                    severity=Severity.LOW,
                    description=f"Non-standard section names: {', '.join(suspicious_names[:5])}",
                    evidence=["Unusual Mach-O section names"],
                    mitre_id="T1406",
                    confidence=0.5,
                )
            )

        return SectionAnalysis(
            total_sections=len(sections),
            executable_sections=exec_count,
            writable_executable=rwx_count,
            high_entropy_sections=high_entropy,
            suspicious_names=suspicious_names,
        )

    # -------------------------------------------------------------------
    # String Analysis
    # -------------------------------------------------------------------

    def _analyze_strings(
        self,
        macho_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> StringAnalysis:
        strings = macho_info.get("strings", [])
        urls: List[str] = []
        ips: List[str] = []
        paths: List[str] = []
        cmds: List[str] = []
        keychain: List[str] = []
        jailbreak: List[str] = []
        crypto: List[str] = []

        full_text = "\n".join(str(s) for s in strings)

        # URL detection
        for match in SUSPICIOUS_STRING_PATTERNS["url"].finditer(full_text):
            urls.append(match.group())

        # IPv4 detection
        for match in SUSPICIOUS_STRING_PATTERNS["ipv4"].finditer(full_text):
            ip = match.group()
            if ip not in _BENIGN_IPS:
                ips.append(ip)

        # Shell command detection
        for match in SUSPICIOUS_STRING_PATTERNS["shell_cmd"].finditer(full_text):
            cmds.append(match.group())

        # Keychain query references
        for match in SUSPICIOUS_STRING_PATTERNS["keychain_query"].finditer(full_text):
            keychain.append(match.group())

        # Entitlement/private API abuse
        for match in SUSPICIOUS_STRING_PATTERNS["entitlement_abuse"].finditer(full_text):
            jailbreak.append(match.group())

        # Crypto references
        for match in SUSPICIOUS_STRING_PATTERNS["crypto_ref"].finditer(full_text):
            crypto.append(match.group())

        # Jailbreak detection paths
        jailbreak_keywords = [
            "/Applications/Cydia",
            "/Applications/Sileo",
            "/private/var/lib/apt",
            "/var/lib/cydia",
            "/bin/bash",
            "/bin/zsh",
            "/bin/sh",
            "cydia://",
            "sileo://",
        ]
        for jb_keyword in jailbreak_keywords:
            for s in strings:
                if jb_keyword in str(s):
                    jailbreak.append(str(s))
                    break

        if urls:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.NETWORK,
                    severity=Severity.MEDIUM,
                    description=f"Found {len(urls)} URL(s) in strings",
                    evidence=urls[:5],
                    mitre_id="T1071.001",
                    confidence=0.8,
                )
            )

        if ips:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.NETWORK,
                    severity=Severity.MEDIUM,
                    description=f"Found {len(ips)} IP address(es)",
                    evidence=ips[:5],
                    mitre_id="T1071",
                    confidence=0.7,
                )
            )

        if cmds:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.COMMAND_EXECUTION,
                    severity=Severity.HIGH,
                    description=f"Found {len(cmds)} shell/interpreter path(s)",
                    evidence=cmds[:5],
                    mitre_id="T1407",
                    confidence=0.75,
                )
            )

        if keychain:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.KEYCHAIN_ACCESS,
                    severity=Severity.HIGH,
                    description="References to Keychain APIs detected",
                    evidence=keychain[:5],
                    mitre_id="T1409",
                    confidence=0.85,
                )
            )

        if jailbreak:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.JAILBREAK_DETECTION,
                    severity=Severity.MEDIUM,
                    description="Jailbreak detection paths or private APIs",
                    evidence=jailbreak[:5],
                    mitre_id="T1418",
                    confidence=0.8,
                )
            )

        return StringAnalysis(
            total_strings=len(strings),
            urls=urls,
            ips=ips,
            file_paths=paths,
            shell_commands=cmds,
            keychain_references=keychain,
            jailbreak_paths=jailbreak,
            crypto_references=crypto,
        )

    # -------------------------------------------------------------------
    # Entitlement Analysis
    # -------------------------------------------------------------------

    def _analyze_entitlements(
        self,
        macho_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> EntitlementAnalysis:
        entitlements = macho_info.get("entitlements", {})
        dangerous: List[str] = []
        get_task_allow = False
        dynamic_codesigning = False
        private_ents: List[str] = []

        # Dangerous entitlements
        dangerous_keys = {
            "get-task-allow": "Debugging capability (get-task-allow)",
            "dynamic-codesigning": "Dynamic code signing",
            "com.apple.private.security.no-container": "No container sandbox",
            "platform-application": "Platform application (requires special cert)",
        }

        for ent_key, ent_val in entitlements.items():
            if ent_key in dangerous_keys:
                dangerous.append(ent_key)
                if ent_key == "get-task-allow":
                    get_task_allow = True
                elif ent_key == "dynamic-codesigning":
                    dynamic_codesigning = True

            # Private entitlements
            if ent_key.startswith("com.apple.private."):
                private_ents.append(ent_key)
                dangerous.append(ent_key)

        if get_task_allow:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.CODE_SIGNATURE_BYPASS,
                    severity=Severity.CRITICAL,
                    description="get-task-allow entitlement — debugger attachment enabled",
                    evidence=["get-task-allow=true"],
                    mitre_id="T1401",
                    confidence=0.95,
                )
            )

        if dynamic_codesigning:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.CODE_SIGNATURE_BYPASS,
                    severity=Severity.CRITICAL,
                    description="dynamic-codesigning entitlement — code modification allowed",
                    evidence=["dynamic-codesigning=true"],
                    mitre_id="T1406",
                    confidence=0.95,
                )
            )

        if private_ents:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.PRIVATE_API_ABUSE,
                    severity=Severity.HIGH,
                    description=f"Private entitlements detected: {len(private_ents)}",
                    evidence=private_ents[:5],
                    mitre_id="T1406",
                    confidence=0.85,
                )
            )

        return EntitlementAnalysis(
            total_entitlements=len(entitlements),
            dangerous_entitlements=dangerous,
            get_task_allow=get_task_allow,
            dynamic_codesigning=dynamic_codesigning,
            private_entitlements=private_ents,
        )

    # -------------------------------------------------------------------
    # Disassembly Analysis
    # -------------------------------------------------------------------

    def _analyze_disassembly(
        self,
        macho_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> None:
        disasm = macho_info.get("disassembly", "")
        if not disasm:
            return

        # Anti-debug pattern detection
        for rule in ANTI_DEBUG_PATTERNS:
            matches = re.findall(rule["pattern"], disasm, re.IGNORECASE)
            if matches:
                indicators.append(
                    ThreatIndicator(
                        category=ThreatCategory.ANTI_DEBUG,
                        severity=rule["severity"],
                        description=rule["description"],
                        evidence=[m if isinstance(m, str) else str(m) for m in matches[:3]],
                        mitre_id=rule["mitre_id"],
                        confidence=0.85,
                    )
                )

        # Jailbreak detection pattern detection
        for rule in JAILBREAK_PATTERNS:
            matches = re.findall(rule["pattern"], disasm, re.IGNORECASE)
            if matches:
                indicators.append(
                    ThreatIndicator(
                        category=ThreatCategory.JAILBREAK_DETECTION,
                        severity=rule["severity"],
                        description=rule["description"],
                        evidence=[m if isinstance(m, str) else str(m) for m in matches[:3]],
                        mitre_id=rule["mitre_id"],
                        confidence=0.8,
                    )
                )

    # -------------------------------------------------------------------
    # Load Command Analysis
    # -------------------------------------------------------------------

    def _analyze_load_commands(
        self,
        macho_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> None:
        load_commands = macho_info.get("load_commands", [])
        suspicious_dylibs: List[str] = []
        lacks_encryption = False

        for cmd in load_commands:
            cmd_type = cmd.get("type", "")

            # Check for suspicious dylib loads
            if cmd_type in ("LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB"):
                dylib_name = cmd.get("name", "")
                # Suspicious: dylibs in /tmp, /var/tmp, relative paths
                if dylib_name.startswith(("/tmp/", "/var/tmp/", "@")):
                    suspicious_dylibs.append(dylib_name)

            # Check for encryption
            if cmd_type == "LC_ENCRYPTION_INFO" or cmd_type == "LC_ENCRYPTION_INFO_64":
                if cmd.get("cryptid", 1) == 0:  # 0 = not encrypted
                    lacks_encryption = True

        if suspicious_dylibs:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.PROCESS_INJECTION,
                    severity=Severity.HIGH,
                    description=f"Suspicious dylib loads: {len(suspicious_dylibs)}",
                    evidence=suspicious_dylibs,
                    mitre_id="T1407",
                    confidence=0.9,
                )
            )

        if lacks_encryption:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.ANTI_ANALYSIS,
                    severity=Severity.MEDIUM,
                    description="Binary not encrypted (cryptid=0)",
                    evidence=["LC_ENCRYPTION_INFO indicates unencrypted"],
                    mitre_id="T1406",
                    confidence=0.95,
                )
            )

    # -------------------------------------------------------------------
    # Combined Behavior Detection
    # -------------------------------------------------------------------

    def _detect_combined_behaviors(
        self,
        macho_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
        sym: SymbolAnalysis,
    ) -> None:
        """Detect compound behaviors from multiple indicators."""
        imports = set(sym.imported_functions)
        strings = macho_info.get("strings", [])

        # Dylib injection: dlopen + dlsym + mach_vm_write → CRITICAL
        if "dlopen" in imports and "dlsym" in imports:
            if "mach_vm_write" in imports or "vm_write" in imports:
                indicators.append(
                    ThreatIndicator(
                        category=ThreatCategory.PROCESS_INJECTION,
                        severity=Severity.CRITICAL,
                        description="Dylib injection pattern: dlopen→dlsym→mach_vm_write",
                        evidence=["dlopen", "dlsym", "mach_vm_write"],
                        mitre_id="T1407",
                        confidence=0.95,
                    )
                )

        # Jailbreak detection bypass: sandbox_check + sysctl + ptrace → HIGH
        jb_bypass_funcs = {"sandbox_check", "sysctl", "ptrace"}
        if len(jb_bypass_funcs.intersection(imports)) >= 2:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.JAILBREAK_DETECTION,
                    severity=Severity.HIGH,
                    description="Jailbreak detection bypass: sandbox_check+sysctl+ptrace",
                    evidence=sorted(jb_bypass_funcs.intersection(imports)),
                    mitre_id="T1418",
                    confidence=0.85,
                )
            )

        # Keychain theft: SecItemCopyMatching + network export → CRITICAL
        if "SecItemCopyMatching" in imports:
            if "connect" in imports or "sendto" in imports:
                indicators.append(
                    ThreatIndicator(
                        category=ThreatCategory.KEYCHAIN_ACCESS,
                        severity=Severity.CRITICAL,
                        description="Keychain theft pattern: SecItemCopyMatching→network",
                        evidence=["SecItemCopyMatching", "network communication"],
                        mitre_id="T1409",
                        confidence=0.95,
                    )
                )

        # Private API abuse: multiple _-prefixed calls → HIGH
        private_api_count = 0
        for func in sym.imported_functions:
            if func.startswith("_") and not func.startswith("__"):
                private_api_count += 1

        if private_api_count >= 5:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.PRIVATE_API_ABUSE,
                    severity=Severity.HIGH,
                    description=f"Excessive private API usage: {private_api_count} calls",
                    evidence=["Multiple _-prefixed private APIs detected"],
                    mitre_id="T1406",
                    confidence=0.8,
                )
            )

    # -------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------

    @staticmethod
    def _detect_type(type_str: str) -> MachOType:
        mapping = {
            "executable": MachOType.EXECUTABLE,
            "dylib": MachOType.DYLIB,
            "bundle": MachOType.BUNDLE,
            "kext": MachOType.KEXT,
        }
        return mapping.get(type_str.lower(), MachOType.UNKNOWN)

    def _compute_risk_score(self, indicators: List[ThreatIndicator]) -> float:
        """Compute risk score (0-10) from indicators."""
        if not indicators:
            return 0.0
        total = sum(
            self._SEVERITY_WEIGHTS.get(ind.severity, 0) * ind.confidence for ind in indicators
        )
        # Normalize: ~30 weighted points → 10.0
        return min(10.0, total / 3.0)
