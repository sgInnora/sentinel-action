"""
ELF Threat Indicator Analyzer
================================

从 ELF 二进制中提取安全威胁指标，包括:
- 危险系统调用检测 (ptrace, mmap+exec, fork+exec)
- 反调试/反分析技术识别
- 网络通信行为检测
- 文件系统操作监控
- 提权尝试识别
- 加密/编码操作检测
- 环境感知行为 (沙箱逃逸)
- MITRE ATT&CK 映射

设计目标:
- 纯静态分析，不执行二进制
- 输入为字符串/反汇编/符号表，不依赖 ELF 解析库
- 每个检测规则映射到 MITRE ATT&CK 技术 ID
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


class ThreatCategory(Enum):
    """威胁类别。"""

    ANTI_DEBUG = "anti_debug"
    ANTI_ANALYSIS = "anti_analysis"
    NETWORK = "network"
    FILE_SYSTEM = "file_system"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CRYPTO = "crypto"
    PROCESS_INJECTION = "process_injection"
    PERSISTENCE = "persistence"
    SANDBOX_EVASION = "sandbox_evasion"
    DATA_EXFILTRATION = "data_exfiltration"
    COMMAND_EXECUTION = "command_execution"


class ELFType(Enum):
    """ELF 二进制类型。"""

    EXECUTABLE = "executable"
    SHARED_OBJECT = "shared_object"
    RELOCATABLE = "relocatable"
    CORE = "core"
    UNKNOWN = "unknown"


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
    crypto_references: List[str] = field(default_factory=list)
    suspicious_strings: List[str] = field(default_factory=list)


@dataclass
class ELFThreatResult:
    """ELF 威胁分析完整结果。"""

    elf_type: ELFType
    indicators: List[ThreatIndicator]
    symbol_analysis: SymbolAnalysis
    section_analysis: SectionAnalysis
    string_analysis: StringAnalysis
    risk_score: float  # 0.0 - 10.0
    mitre_techniques: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "elf_type": self.elf_type.value,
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
                "shell_commands": self.string_analysis.shell_commands,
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

# Dangerous imports → category, severity, mitre, description
DANGEROUS_IMPORTS: Dict[str, tuple] = {
    # Anti-debug
    "ptrace": (ThreatCategory.ANTI_DEBUG, Severity.HIGH, "T1622", "Anti-debugging via ptrace"),
    "prctl": (
        ThreatCategory.ANTI_DEBUG,
        Severity.MEDIUM,
        "T1622",
        "Process control (potential anti-debug)",
    ),
    # Process injection
    "mmap": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.MEDIUM,
        "T1055",
        "Memory mapping (potential code injection)",
    ),
    "mprotect": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.HIGH,
        "T1055",
        "Memory protection change (RWX)",
    ),
    "dlopen": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.MEDIUM,
        "T1055.001",
        "Dynamic library loading",
    ),
    "dlsym": (
        ThreatCategory.PROCESS_INJECTION,
        Severity.MEDIUM,
        "T1055.001",
        "Dynamic symbol resolution",
    ),
    # Command execution
    "execve": (
        ThreatCategory.COMMAND_EXECUTION,
        Severity.HIGH,
        "T1059",
        "Process execution via execve",
    ),
    "execvp": (
        ThreatCategory.COMMAND_EXECUTION,
        Severity.HIGH,
        "T1059",
        "Process execution via execvp",
    ),
    "system": (
        ThreatCategory.COMMAND_EXECUTION,
        Severity.CRITICAL,
        "T1059",
        "Shell command execution",
    ),
    "popen": (ThreatCategory.COMMAND_EXECUTION, Severity.HIGH, "T1059", "Shell command with pipe"),
    # Network
    "socket": (ThreatCategory.NETWORK, Severity.MEDIUM, "T1071", "Socket creation"),
    "connect": (ThreatCategory.NETWORK, Severity.MEDIUM, "T1071", "Network connection"),
    "bind": (ThreatCategory.NETWORK, Severity.MEDIUM, "T1071", "Bind to port (potential backdoor)"),
    "listen": (ThreatCategory.NETWORK, Severity.HIGH, "T1071", "Listen for connections (backdoor)"),
    "accept": (ThreatCategory.NETWORK, Severity.HIGH, "T1071", "Accept incoming connection"),
    "sendto": (ThreatCategory.DATA_EXFILTRATION, Severity.MEDIUM, "T1048", "Send data to network"),
    "recvfrom": (ThreatCategory.NETWORK, Severity.MEDIUM, "T1071", "Receive data from network"),
    "getaddrinfo": (ThreatCategory.NETWORK, Severity.LOW, "T1071", "DNS resolution"),
    # Privilege escalation
    "setuid": (
        ThreatCategory.PRIVILEGE_ESCALATION,
        Severity.CRITICAL,
        "T1548",
        "Set user ID (privilege escalation)",
    ),
    "setgid": (
        ThreatCategory.PRIVILEGE_ESCALATION,
        Severity.CRITICAL,
        "T1548",
        "Set group ID (privilege escalation)",
    ),
    "seteuid": (
        ThreatCategory.PRIVILEGE_ESCALATION,
        Severity.CRITICAL,
        "T1548",
        "Set effective UID",
    ),
    "setreuid": (
        ThreatCategory.PRIVILEGE_ESCALATION,
        Severity.CRITICAL,
        "T1548",
        "Set real/effective UID",
    ),
    # File system
    "unlink": (
        ThreatCategory.FILE_SYSTEM,
        Severity.MEDIUM,
        "T1070.004",
        "File deletion (anti-forensics)",
    ),
    "chmod": (ThreatCategory.FILE_SYSTEM, Severity.MEDIUM, "T1222", "Change file permissions"),
    "chown": (ThreatCategory.FILE_SYSTEM, Severity.MEDIUM, "T1222", "Change file owner"),
    "rename": (ThreatCategory.FILE_SYSTEM, Severity.LOW, "T1036", "File rename"),
    # Persistence
    "inotify_init": (ThreatCategory.PERSISTENCE, Severity.LOW, "T1547", "File system monitoring"),
    # Crypto
    "EVP_EncryptInit": (ThreatCategory.CRYPTO, Severity.LOW, "T1027", "OpenSSL encryption"),
    "EVP_DecryptInit": (ThreatCategory.CRYPTO, Severity.LOW, "T1140", "OpenSSL decryption"),
    "AES_encrypt": (ThreatCategory.CRYPTO, Severity.LOW, "T1027", "AES encryption"),
    "SHA256_Init": (ThreatCategory.CRYPTO, Severity.INFO, "", "SHA-256 hashing"),
    "MD5_Init": (ThreatCategory.CRYPTO, Severity.MEDIUM, "T1027", "MD5 hashing (weak)"),
}

# Anti-debug patterns in disassembly
ANTI_DEBUG_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": r"ptrace\s*\(\s*PTRACE_TRACEME",
        "description": "Anti-debug: PTRACE_TRACEME self-trace",
        "mitre_id": "T1622",
        "severity": Severity.HIGH,
    },
    {
        "pattern": r"/proc/self/status.*TracerPid",
        "description": "Anti-debug: /proc/self/status TracerPid check",
        "mitre_id": "T1622",
        "severity": Severity.HIGH,
    },
    {
        "pattern": r"/proc/self/maps",
        "description": "Anti-analysis: /proc/self/maps inspection",
        "mitre_id": "T1622",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"getppid|/proc/self/stat",
        "description": "Anti-debug: Parent process check",
        "mitre_id": "T1622",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"SIGTRAP|signal\s*\(\s*5",
        "description": "Anti-debug: SIGTRAP handler installation",
        "mitre_id": "T1622",
        "severity": Severity.HIGH,
    },
]

# Sandbox evasion patterns
SANDBOX_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": r"/proc/cpuinfo",
        "description": "Sandbox detection: CPU info check",
        "mitre_id": "T1497",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"QEMU|VirtualBox|VMware|Xen|KVM",
        "description": "VM detection: Hypervisor string check",
        "mitre_id": "T1497.001",
        "severity": Severity.HIGH,
    },
    {
        "pattern": r"/sys/class/dmi/id/product_name",
        "description": "VM detection: DMI product name check",
        "mitre_id": "T1497.001",
        "severity": Severity.MEDIUM,
    },
    {
        "pattern": r"clock_gettime.*nanosleep|usleep.*rdtsc",
        "description": "Sandbox evasion: Timing-based detection",
        "mitre_id": "T1497.003",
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
        r"(?:/bin/(?:sh|bash|zsh|dash)|/usr/bin/(?:env|python|perl|wget|curl|nc|ncat))\b"
    ),
    "file_path": re.compile(r"(?:/etc/(?:passwd|shadow|crontab|sudoers)|/tmp/\S+|/dev/shm/\S+)"),
    "crypto_ref": re.compile(r"\b(?:AES|RSA|DES|3DES|Blowfish|ChaCha20|RC4|XOR)\b", re.IGNORECASE),
}

# Well-known benign IP patterns
_BENIGN_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}


# ---------------------------------------------------------------------------
# ELF Threat Analyzer
# ---------------------------------------------------------------------------


class ELFThreatAnalyzer:
    """ELF 二进制威胁指标分析器。

    用法::

        analyzer = ELFThreatAnalyzer()
        result = analyzer.analyze(
            {
                "type": "executable",
                "sections": [...],
                "symbols": {...},
                "strings": [...],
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

    def analyze(self, elf_info: Dict[str, Any]) -> ELFThreatResult:
        """Analyze ELF binary for threat indicators.

        Args:
            elf_info: Dictionary with keys:
                - type: "executable" | "shared_object" | ...
                - sections: list of {name, entropy, size, flags, virtual_size}
                - symbols: {imported: [...], exported: [...]}
                - strings: list of extracted strings
                - disassembly: optional disassembly text
        """
        indicators: List[ThreatIndicator] = []

        elf_type = self._detect_type(elf_info.get("type", "unknown"))
        sym_analysis = self._analyze_symbols(elf_info, indicators)
        sec_analysis = self._analyze_sections(elf_info, indicators)
        str_analysis = self._analyze_strings(elf_info, indicators)
        self._analyze_disassembly(elf_info, indicators)
        self._detect_combined_behaviors(elf_info, indicators, sym_analysis)

        mitre = sorted(set(ind.mitre_id for ind in indicators if ind.mitre_id))
        risk = self._compute_risk_score(indicators)

        return ELFThreatResult(
            elf_type=elf_type,
            indicators=indicators,
            symbol_analysis=sym_analysis,
            section_analysis=sec_analysis,
            string_analysis=str_analysis,
            risk_score=risk,
            mitre_techniques=mitre,
        )

    def get_stats(self) -> Dict[str, Any]:
        """Return analyzer configuration stats."""
        return {
            "dangerous_imports_tracked": len(DANGEROUS_IMPORTS),
            "anti_debug_patterns": len(ANTI_DEBUG_PATTERNS),
            "sandbox_patterns": len(SANDBOX_PATTERNS),
            "string_pattern_types": list(SUSPICIOUS_STRING_PATTERNS.keys()),
            "threat_categories": [c.value for c in ThreatCategory],
            "severity_levels": [s.value for s in Severity],
        }

    # -------------------------------------------------------------------
    # Symbol Analysis
    # -------------------------------------------------------------------

    def _analyze_symbols(
        self,
        elf_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> SymbolAnalysis:
        symbols = elf_info.get("symbols", {})
        imported = symbols.get("imported", [])
        exported = symbols.get("exported", [])
        stripped = symbols.get("stripped", False) or (
            not imported and not exported and elf_info.get("stripped", False)
        )

        dangerous: List[str] = []
        for func_name in imported:
            base = func_name.split("@")[0]  # strip version suffix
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
                    mitre_id="T1027.002",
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
        elf_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> SectionAnalysis:
        sections = elf_info.get("sections", [])
        exec_count = 0
        rwx_count = 0
        high_entropy: List[str] = []
        suspicious_names: List[str] = []

        known_names = {
            ".text",
            ".data",
            ".bss",
            ".rodata",
            ".init",
            ".fini",
            ".plt",
            ".got",
            ".got.plt",
            ".dynamic",
            ".interp",
            ".note",
            ".comment",
            ".symtab",
            ".strtab",
            ".shstrtab",
            ".rela.dyn",
            ".rela.plt",
            ".dynsym",
            ".dynstr",
            ".eh_frame",
            ".eh_frame_hdr",
            ".gnu.hash",
            ".init_array",
            ".fini_array",
            ".ctors",
            ".dtors",
            ".tbss",
            ".tdata",
            ".debug_info",
            ".debug_abbrev",
            ".debug_line",
            ".debug_str",
            ".debug_ranges",
            ".debug_loc",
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
            if name and name not in known_names and not name.startswith(".debug"):
                suspicious_names.append(name)

        if rwx_count > 0:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.PROCESS_INJECTION,
                    severity=Severity.HIGH,
                    description=f"Found {rwx_count} RWX section(s) — code injection risk",
                    evidence=["Section with write+execute permissions"],
                    mitre_id="T1055",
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
                    mitre_id="T1027",
                    confidence=0.75,
                )
            )

        if suspicious_names:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.ANTI_ANALYSIS,
                    severity=Severity.LOW,
                    description=f"Non-standard section names: {', '.join(suspicious_names[:5])}",
                    evidence=["Unusual ELF section names"],
                    mitre_id="T1027",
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
        elf_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> StringAnalysis:
        strings = elf_info.get("strings", [])
        urls: List[str] = []
        ips: List[str] = []
        paths: List[str] = []
        cmds: List[str] = []
        crypto: List[str] = []
        suspicious: List[str] = []

        full_text = "\n".join(str(s) for s in strings)

        for match in SUSPICIOUS_STRING_PATTERNS["url"].finditer(full_text):
            urls.append(match.group())
        for match in SUSPICIOUS_STRING_PATTERNS["ipv4"].finditer(full_text):
            ip = match.group()
            if ip not in _BENIGN_IPS:
                ips.append(ip)
        for match in SUSPICIOUS_STRING_PATTERNS["shell_cmd"].finditer(full_text):
            cmds.append(match.group())
        for match in SUSPICIOUS_STRING_PATTERNS["file_path"].finditer(full_text):
            paths.append(match.group())
        for match in SUSPICIOUS_STRING_PATTERNS["crypto_ref"].finditer(full_text):
            crypto.append(match.group())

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
                    mitre_id="T1059",
                    confidence=0.75,
                )
            )
        if paths:
            sensitive_paths = [
                p
                for p in paths
                if any(x in p for x in ("/etc/passwd", "/etc/shadow", "/etc/sudoers"))
            ]
            if sensitive_paths:
                indicators.append(
                    ThreatIndicator(
                        category=ThreatCategory.PRIVILEGE_ESCALATION,
                        severity=Severity.HIGH,
                        description="References to sensitive system files",
                        evidence=sensitive_paths[:5],
                        mitre_id="T1003",
                        confidence=0.85,
                    )
                )

        return StringAnalysis(
            total_strings=len(strings),
            urls=urls,
            ips=ips,
            file_paths=paths,
            shell_commands=cmds,
            crypto_references=crypto,
            suspicious_strings=suspicious,
        )

    # -------------------------------------------------------------------
    # Disassembly Analysis
    # -------------------------------------------------------------------

    def _analyze_disassembly(
        self,
        elf_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
    ) -> None:
        disasm = elf_info.get("disassembly", "")
        if not disasm:
            return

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

        for rule in SANDBOX_PATTERNS:
            matches = re.findall(rule["pattern"], disasm, re.IGNORECASE)
            if matches:
                indicators.append(
                    ThreatIndicator(
                        category=ThreatCategory.SANDBOX_EVASION,
                        severity=rule["severity"],
                        description=rule["description"],
                        evidence=[m if isinstance(m, str) else str(m) for m in matches[:3]],
                        mitre_id=rule["mitre_id"],
                        confidence=0.8,
                    )
                )

    # -------------------------------------------------------------------
    # Combined Behavior Detection
    # -------------------------------------------------------------------

    def _detect_combined_behaviors(
        self,
        elf_info: Dict[str, Any],
        indicators: List[ThreatIndicator],
        sym: SymbolAnalysis,
    ) -> None:
        """Detect compound behaviors from multiple indicators."""
        imports = set(sym.imported_functions)

        # Reverse shell pattern: socket + connect + dup2 + execve
        shell_imports = {"socket", "connect", "dup2", "execve"}
        if shell_imports.issubset(imports):
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.COMMAND_EXECUTION,
                    severity=Severity.CRITICAL,
                    description="Reverse shell pattern: socket→connect→dup2→execve",
                    evidence=sorted(shell_imports),
                    mitre_id="T1059.004",
                    confidence=0.95,
                )
            )

        # Process hollowing: fork + ptrace + mmap + mprotect
        hollow_imports = {"fork", "ptrace", "mmap", "mprotect"}
        if len(hollow_imports.intersection(imports)) >= 3:
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.PROCESS_INJECTION,
                    severity=Severity.CRITICAL,
                    description="Process injection pattern: fork+ptrace+mmap+mprotect",
                    evidence=sorted(hollow_imports.intersection(imports)),
                    mitre_id="T1055.012",
                    confidence=0.85,
                )
            )

        # Backdoor listener: socket + bind + listen + accept
        backdoor_imports = {"socket", "bind", "listen", "accept"}
        if backdoor_imports.issubset(imports):
            indicators.append(
                ThreatIndicator(
                    category=ThreatCategory.PERSISTENCE,
                    severity=Severity.CRITICAL,
                    description="Backdoor listener: socket→bind→listen→accept",
                    evidence=sorted(backdoor_imports),
                    mitre_id="T1543",
                    confidence=0.9,
                )
            )

        # Keylogger: open + read + /dev/input
        strings = elf_info.get("strings", [])
        if "open" in imports and "read" in imports:
            if any("/dev/input" in s for s in strings):
                indicators.append(
                    ThreatIndicator(
                        category=ThreatCategory.DATA_EXFILTRATION,
                        severity=Severity.CRITICAL,
                        description="Keylogger pattern: /dev/input access",
                        evidence=["/dev/input device access"],
                        mitre_id="T1056.001",
                        confidence=0.9,
                    )
                )

    # -------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------

    @staticmethod
    def _detect_type(type_str: str) -> ELFType:
        mapping = {
            "executable": ELFType.EXECUTABLE,
            "shared_object": ELFType.SHARED_OBJECT,
            "shared": ELFType.SHARED_OBJECT,
            "relocatable": ELFType.RELOCATABLE,
            "core": ELFType.CORE,
        }
        return mapping.get(type_str.lower(), ELFType.UNKNOWN)

    def _compute_risk_score(self, indicators: List[ThreatIndicator]) -> float:
        """Compute risk score (0-10) from indicators."""
        if not indicators:
            return 0.0
        total = sum(
            self._SEVERITY_WEIGHTS.get(ind.severity, 0) * ind.confidence for ind in indicators
        )
        # Normalize: ~30 weighted points → 10.0
        return min(10.0, total / 3.0)
