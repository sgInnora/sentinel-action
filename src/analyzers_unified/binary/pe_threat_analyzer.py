"""
PE Threat Indicator Analyzer
================================

从 PE (Windows) 二进制中提取安全威胁指标，包括:
- 危险 Windows API 调用检测
- DLL 注入 / API Hooking 模式
- 注册表操作 / 持久化机制
- 网络通信行为
- 提权尝试 (UAC bypass, Token manipulation)
- 反调试/反分析技术
- 代码注入 (Process hollowing, APC injection)
- MITRE ATT&CK 映射

设计目标:
- 纯静态分析，不执行二进制
- 输入为 import/export/section/string 数据
- 每个检测规则映射到 MITRE ATT&CK 技术 ID
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class PEThreatCategory(Enum):
    """PE 威胁类别。"""

    ANTI_DEBUG = "anti_debug"
    ANTI_ANALYSIS = "anti_analysis"
    NETWORK = "network"
    FILE_SYSTEM = "file_system"
    REGISTRY = "registry"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CRYPTO = "crypto"
    PROCESS_INJECTION = "process_injection"
    PERSISTENCE = "persistence"
    SANDBOX_EVASION = "sandbox_evasion"
    DATA_EXFILTRATION = "data_exfiltration"
    COMMAND_EXECUTION = "command_execution"
    CREDENTIAL_ACCESS = "credential_access"
    DEFENSE_EVASION = "defense_evasion"
    LATERAL_MOVEMENT = "lateral_movement"


class PESeverity(Enum):
    """严重性等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class PEType(Enum):
    """PE 二进制类型。"""

    EXECUTABLE = "executable"
    DLL = "dll"
    DRIVER = "driver"
    SERVICE = "service"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class PEThreatIndicator:
    """单个 PE 威胁指标。"""

    category: PEThreatCategory
    severity: PESeverity
    description: str
    evidence: List[str]
    mitre_id: str = ""
    mitre_name: str = ""
    confidence: float = 0.8
    cwe_id: str = ""


@dataclass
class PESymbolAnalysis:
    """导入/导出表分析结果。"""

    total_imports: int = 0
    total_exports: int = 0
    imported_dlls: List[str] = field(default_factory=list)
    imported_functions: List[str] = field(default_factory=list)
    exported_functions: List[str] = field(default_factory=list)
    dangerous_imports: List[str] = field(default_factory=list)
    suspicious_dlls: List[str] = field(default_factory=list)
    ordinal_imports: int = 0


@dataclass
class PESectionAnalysis:
    """PE 节区分析结果。"""

    total_sections: int = 0
    executable_sections: int = 0
    writable_executable: int = 0
    high_entropy_sections: List[str] = field(default_factory=list)
    suspicious_names: List[str] = field(default_factory=list)
    zero_rawsize_sections: List[str] = field(default_factory=list)


@dataclass
class PEStringAnalysis:
    """字符串分析结果。"""

    total_strings: int = 0
    urls: List[str] = field(default_factory=list)
    ips: List[str] = field(default_factory=list)
    registry_keys: List[str] = field(default_factory=list)
    file_paths: List[str] = field(default_factory=list)
    shell_commands: List[str] = field(default_factory=list)
    crypto_references: List[str] = field(default_factory=list)
    service_references: List[str] = field(default_factory=list)


@dataclass
class PEThreatResult:
    """PE 威胁分析完整结果。"""

    pe_type: PEType
    indicators: List[PEThreatIndicator]
    symbol_analysis: PESymbolAnalysis
    section_analysis: PESectionAnalysis
    string_analysis: PEStringAnalysis
    risk_score: float
    mitre_techniques: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pe_type": self.pe_type.value,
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
                "total_imports": self.symbol_analysis.total_imports,
                "total_exports": self.symbol_analysis.total_exports,
                "dangerous_imports": self.symbol_analysis.dangerous_imports,
                "suspicious_dlls": self.symbol_analysis.suspicious_dlls,
                "ordinal_imports": self.symbol_analysis.ordinal_imports,
            },
            "section_analysis": {
                "total": self.section_analysis.total_sections,
                "writable_executable": self.section_analysis.writable_executable,
                "high_entropy": self.section_analysis.high_entropy_sections,
                "zero_rawsize": self.section_analysis.zero_rawsize_sections,
            },
            "string_analysis": {
                "urls": self.string_analysis.urls,
                "ips": self.string_analysis.ips,
                "registry_keys": self.string_analysis.registry_keys,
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

# Dangerous Windows API imports → category, severity, mitre, description
DANGEROUS_PE_IMPORTS: Dict[str, tuple] = {
    # Anti-debug
    "IsDebuggerPresent": (
        PEThreatCategory.ANTI_DEBUG,
        PESeverity.HIGH,
        "T1622",
        "Debugger detection",
    ),
    "CheckRemoteDebuggerPresent": (
        PEThreatCategory.ANTI_DEBUG,
        PESeverity.HIGH,
        "T1622",
        "Remote debugger detection",
    ),
    "NtQueryInformationProcess": (
        PEThreatCategory.ANTI_DEBUG,
        PESeverity.HIGH,
        "T1622",
        "Process information query (anti-debug)",
    ),
    "OutputDebugStringA": (
        PEThreatCategory.ANTI_DEBUG,
        PESeverity.LOW,
        "T1622",
        "Debug output string",
    ),
    "NtSetInformationThread": (
        PEThreatCategory.ANTI_DEBUG,
        PESeverity.HIGH,
        "T1622",
        "Thread hide from debugger",
    ),
    # Process injection
    "VirtualAllocEx": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.HIGH,
        "T1055",
        "Remote memory allocation",
    ),
    "WriteProcessMemory": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.CRITICAL,
        "T1055",
        "Write to remote process memory",
    ),
    "CreateRemoteThread": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.CRITICAL,
        "T1055.001",
        "Remote thread creation (DLL injection)",
    ),
    "NtCreateThreadEx": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.CRITICAL,
        "T1055",
        "Native remote thread creation",
    ),
    "QueueUserAPC": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.CRITICAL,
        "T1055.004",
        "APC injection",
    ),
    "NtQueueApcThread": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.CRITICAL,
        "T1055.004",
        "Native APC injection",
    ),
    "RtlCreateUserThread": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.CRITICAL,
        "T1055",
        "Undocumented thread creation",
    ),
    "NtMapViewOfSection": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.HIGH,
        "T1055.012",
        "Section mapping (process hollowing)",
    ),
    "NtUnmapViewOfSection": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.HIGH,
        "T1055.012",
        "Section unmapping (process hollowing)",
    ),
    "SetWindowsHookExA": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.HIGH,
        "T1055",
        "Windows hook injection",
    ),
    "SetWindowsHookExW": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.HIGH,
        "T1055",
        "Windows hook injection (wide)",
    ),
    # Command execution
    "CreateProcessA": (
        PEThreatCategory.COMMAND_EXECUTION,
        PESeverity.MEDIUM,
        "T1059",
        "Process creation",
    ),
    "CreateProcessW": (
        PEThreatCategory.COMMAND_EXECUTION,
        PESeverity.MEDIUM,
        "T1059",
        "Process creation (wide)",
    ),
    "WinExec": (
        PEThreatCategory.COMMAND_EXECUTION,
        PESeverity.HIGH,
        "T1059",
        "Legacy command execution",
    ),
    "ShellExecuteA": (
        PEThreatCategory.COMMAND_EXECUTION,
        PESeverity.HIGH,
        "T1059",
        "Shell execution",
    ),
    "ShellExecuteExW": (
        PEThreatCategory.COMMAND_EXECUTION,
        PESeverity.HIGH,
        "T1059",
        "Shell execution extended (wide)",
    ),
    "system": (
        PEThreatCategory.COMMAND_EXECUTION,
        PESeverity.CRITICAL,
        "T1059",
        "C runtime system() call",
    ),
    # Network
    "WSAStartup": (PEThreatCategory.NETWORK, PESeverity.MEDIUM, "T1071", "Winsock initialization"),
    "InternetOpenA": (
        PEThreatCategory.NETWORK,
        PESeverity.MEDIUM,
        "T1071.001",
        "WinInet session open",
    ),
    "InternetOpenUrlA": (PEThreatCategory.NETWORK, PESeverity.HIGH, "T1071.001", "URL download"),
    "HttpOpenRequestA": (
        PEThreatCategory.NETWORK,
        PESeverity.MEDIUM,
        "T1071.001",
        "HTTP request creation",
    ),
    "URLDownloadToFileA": (
        PEThreatCategory.NETWORK,
        PESeverity.CRITICAL,
        "T1105",
        "Download file from URL",
    ),
    "URLDownloadToFileW": (
        PEThreatCategory.NETWORK,
        PESeverity.CRITICAL,
        "T1105",
        "Download file from URL (wide)",
    ),
    "InternetReadFile": (
        PEThreatCategory.NETWORK,
        PESeverity.MEDIUM,
        "T1071.001",
        "Read internet data",
    ),
    "connect": (PEThreatCategory.NETWORK, PESeverity.MEDIUM, "T1071", "Socket connect"),
    "send": (PEThreatCategory.DATA_EXFILTRATION, PESeverity.MEDIUM, "T1048", "Socket send"),
    "recv": (PEThreatCategory.NETWORK, PESeverity.MEDIUM, "T1071", "Socket receive"),
    "bind": (
        PEThreatCategory.NETWORK,
        PESeverity.HIGH,
        "T1071",
        "Socket bind (potential backdoor)",
    ),
    "listen": (PEThreatCategory.NETWORK, PESeverity.HIGH, "T1071", "Socket listen (backdoor)"),
    # Registry
    "RegOpenKeyExA": (PEThreatCategory.REGISTRY, PESeverity.LOW, "T1012", "Registry read"),
    "RegSetValueExA": (PEThreatCategory.REGISTRY, PESeverity.MEDIUM, "T1112", "Registry write"),
    "RegSetValueExW": (
        PEThreatCategory.REGISTRY,
        PESeverity.MEDIUM,
        "T1112",
        "Registry write (wide)",
    ),
    "RegCreateKeyExA": (
        PEThreatCategory.REGISTRY,
        PESeverity.MEDIUM,
        "T1112",
        "Registry key creation",
    ),
    "RegDeleteValueA": (
        PEThreatCategory.REGISTRY,
        PESeverity.MEDIUM,
        "T1112",
        "Registry value deletion",
    ),
    # Privilege escalation
    "AdjustTokenPrivileges": (
        PEThreatCategory.PRIVILEGE_ESCALATION,
        PESeverity.CRITICAL,
        "T1134",
        "Token privilege adjustment",
    ),
    "OpenProcessToken": (
        PEThreatCategory.PRIVILEGE_ESCALATION,
        PESeverity.HIGH,
        "T1134",
        "Open process token",
    ),
    "LookupPrivilegeValueA": (
        PEThreatCategory.PRIVILEGE_ESCALATION,
        PESeverity.MEDIUM,
        "T1134",
        "Privilege lookup",
    ),
    "ImpersonateLoggedOnUser": (
        PEThreatCategory.PRIVILEGE_ESCALATION,
        PESeverity.CRITICAL,
        "T1134.001",
        "User impersonation",
    ),
    "DuplicateToken": (
        PEThreatCategory.PRIVILEGE_ESCALATION,
        PESeverity.HIGH,
        "T1134",
        "Token duplication",
    ),
    # Credential access
    "CredEnumerateA": (
        PEThreatCategory.CREDENTIAL_ACCESS,
        PESeverity.CRITICAL,
        "T1555",
        "Credential enumeration",
    ),
    "LsaRetrievePrivateData": (
        PEThreatCategory.CREDENTIAL_ACCESS,
        PESeverity.CRITICAL,
        "T1003",
        "LSA secret retrieval",
    ),
    "CryptUnprotectData": (
        PEThreatCategory.CREDENTIAL_ACCESS,
        PESeverity.HIGH,
        "T1555",
        "DPAPI data decryption",
    ),
    # Defense evasion
    "VirtualProtect": (
        PEThreatCategory.DEFENSE_EVASION,
        PESeverity.MEDIUM,
        "T1055",
        "Memory protection change",
    ),
    "VirtualProtectEx": (
        PEThreatCategory.DEFENSE_EVASION,
        PESeverity.HIGH,
        "T1055",
        "Remote memory protection change",
    ),
    "NtWriteVirtualMemory": (
        PEThreatCategory.PROCESS_INJECTION,
        PESeverity.CRITICAL,
        "T1055",
        "Native memory write",
    ),
    # Persistence
    "CreateServiceA": (
        PEThreatCategory.PERSISTENCE,
        PESeverity.HIGH,
        "T1543.003",
        "Windows service creation",
    ),
    "CreateServiceW": (
        PEThreatCategory.PERSISTENCE,
        PESeverity.HIGH,
        "T1543.003",
        "Windows service creation (wide)",
    ),
    # File system
    "DeleteFileA": (PEThreatCategory.FILE_SYSTEM, PESeverity.MEDIUM, "T1070.004", "File deletion"),
    "MoveFileExA": (PEThreatCategory.FILE_SYSTEM, PESeverity.LOW, "T1036", "File move/rename"),
    # Crypto
    "CryptEncrypt": (PEThreatCategory.CRYPTO, PESeverity.LOW, "T1027", "CryptoAPI encryption"),
    "CryptDecrypt": (PEThreatCategory.CRYPTO, PESeverity.LOW, "T1140", "CryptoAPI decryption"),
    "BCryptEncrypt": (PEThreatCategory.CRYPTO, PESeverity.LOW, "T1027", "BCrypt encryption"),
    "CryptAcquireContextA": (PEThreatCategory.CRYPTO, PESeverity.INFO, "", "CryptoAPI context"),
}

# Anti-debug patterns in disassembly
PE_ANTI_DEBUG_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": r"IsDebuggerPresent",
        "description": "Anti-debug: IsDebuggerPresent API call",
        "mitre_id": "T1622",
        "severity": PESeverity.HIGH,
    },
    {
        "pattern": r"PEB.*BeingDebugged|fs:\[0x30\].*0x02",
        "description": "Anti-debug: PEB.BeingDebugged manual check",
        "mitre_id": "T1622",
        "severity": PESeverity.HIGH,
    },
    {
        "pattern": r"NtQueryInformationProcess.*ProcessDebugPort",
        "description": "Anti-debug: ProcessDebugPort query",
        "mitre_id": "T1622",
        "severity": PESeverity.HIGH,
    },
    {
        "pattern": r"int\s+2dh|int\s+0x2d",
        "description": "Anti-debug: INT 2Dh breakpoint interrupt",
        "mitre_id": "T1622",
        "severity": PESeverity.HIGH,
    },
    {
        "pattern": r"rdtsc.*rdtsc|QueryPerformanceCounter.*QueryPerformanceCounter",
        "description": "Anti-debug: Timing-based detection (RDTSC/QPC)",
        "mitre_id": "T1622",
        "severity": PESeverity.MEDIUM,
    },
    {
        "pattern": r"NtGlobalFlag|0x70.*heap",
        "description": "Anti-debug: NtGlobalFlag / Heap flags check",
        "mitre_id": "T1622",
        "severity": PESeverity.MEDIUM,
    },
]

# Sandbox / VM evasion patterns
PE_SANDBOX_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": r"VMwareVMware|vmtoolsd|VBOX|VBoxService",
        "description": "VM detection: VMware/VirtualBox strings",
        "mitre_id": "T1497.001",
        "severity": PESeverity.HIGH,
    },
    {
        "pattern": r"SbieDll\.dll|snxhk\.dll",
        "description": "Sandbox detection: Sandboxie/Avast sandbox DLL",
        "mitre_id": "T1497",
        "severity": PESeverity.HIGH,
    },
    {
        "pattern": r"\\\\\.\\SICE|\\\\\.\\NTICE|SoftICE",
        "description": "Anti-debug: SoftICE kernel debugger",
        "mitre_id": "T1622",
        "severity": PESeverity.HIGH,
    },
    {
        "pattern": r"GetTickCount.*Sleep.*GetTickCount",
        "description": "Sandbox evasion: Sleep timing detection",
        "mitre_id": "T1497.003",
        "severity": PESeverity.MEDIUM,
    },
    {
        "pattern": r"cpuid.*hypervisor|__cpuid",
        "description": "VM detection: CPUID hypervisor bit check",
        "mitre_id": "T1497.001",
        "severity": PESeverity.MEDIUM,
    },
]

# Suspicious string patterns for PE
PE_STRING_PATTERNS: Dict[str, re.Pattern] = {
    "url": re.compile(r"https?://[^\s\"']{5,200}", re.IGNORECASE),
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}" r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "registry": re.compile(
        r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)" r"\\[^\s\"']{3,200}",
        re.IGNORECASE,
    ),
    "shell_cmd": re.compile(
        r"(?:cmd\.exe|powershell\.exe|wscript\.exe|cscript\.exe"
        r"|mshta\.exe|regsvr32\.exe|rundll32\.exe|certutil\.exe"
        r"|bitsadmin\.exe|msiexec\.exe)\b",
        re.IGNORECASE,
    ),
    "service": re.compile(
        r"(?:sc\s+(?:create|config|start|stop|delete)|"
        r"schtasks\s+/(?:create|run)|"
        r"net\s+(?:start|stop|user)\s)",
        re.IGNORECASE,
    ),
    "crypto_ref": re.compile(
        r"\b(?:AES|RSA|DES|3DES|Blowfish|ChaCha20|RC4|XOR|CryptEncrypt|BCrypt)\b",
        re.IGNORECASE,
    ),
}

# Well-known benign IPs
_BENIGN_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}

# Suspicious DLLs that may indicate malicious intent
SUSPICIOUS_DLLS: Dict[str, tuple] = {
    "ntdll.dll": (PESeverity.LOW, "T1106", "Native API access"),
    "ws2_32.dll": (PESeverity.MEDIUM, "T1071", "Winsock networking"),
    "wininet.dll": (PESeverity.MEDIUM, "T1071.001", "HTTP/FTP networking"),
    "urlmon.dll": (PESeverity.HIGH, "T1105", "URL download functions"),
    "crypt32.dll": (PESeverity.LOW, "T1027", "Cryptography support"),
    "advapi32.dll": (PESeverity.LOW, "T1112", "Registry and service APIs"),
    "samlib.dll": (PESeverity.HIGH, "T1003", "SAM database access"),
    "vaultcli.dll": (PESeverity.HIGH, "T1555", "Credential vault access"),
    "wtsapi32.dll": (PESeverity.MEDIUM, "T1049", "Terminal services API"),
}

# Persistence registry keys
PERSISTENCE_REGISTRY_KEYS: List[str] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\RunServices",
    r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"System\CurrentControlSet\Services",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
    r"Software\Classes\CLSID",
]


# ---------------------------------------------------------------------------
# PE Threat Analyzer
# ---------------------------------------------------------------------------


class PEThreatAnalyzer:
    """PE (Windows) 二进制威胁指标分析器。

    用法::

        analyzer = PEThreatAnalyzer()
        result = analyzer.analyze({
            "type": "executable",
            "sections": [...],
            "imports": {"kernel32.dll": ["CreateProcessA", ...], ...},
            "exports": [...],
            "strings": [...],
            "disassembly": "...",
        })
    """

    _SEVERITY_WEIGHTS = {
        PESeverity.CRITICAL: 3.0,
        PESeverity.HIGH: 2.0,
        PESeverity.MEDIUM: 1.0,
        PESeverity.LOW: 0.3,
        PESeverity.INFO: 0.0,
    }

    def analyze(self, pe_info: Dict[str, Any]) -> PEThreatResult:
        """Analyze PE binary for threat indicators.

        Args:
            pe_info: Dictionary with keys:
                - type: "executable" | "dll" | "driver" | "service"
                - sections: list of {name, entropy, size, flags, raw_size}
                - imports: dict of {dll_name: [func_names...]}
                - exports: list of exported function names
                - strings: list of extracted strings
                - disassembly: optional disassembly text
        """
        indicators: List[PEThreatIndicator] = []

        pe_type = self._detect_type(pe_info.get("type", "unknown"))
        sym_analysis = self._analyze_imports(pe_info, indicators)
        sec_analysis = self._analyze_sections(pe_info, indicators)
        str_analysis = self._analyze_strings(pe_info, indicators)
        self._analyze_disassembly(pe_info, indicators)
        self._detect_combined_behaviors(pe_info, indicators, sym_analysis)

        mitre = sorted(set(ind.mitre_id for ind in indicators if ind.mitre_id))
        risk = self._compute_risk_score(indicators)

        return PEThreatResult(
            pe_type=pe_type,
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
            "dangerous_imports_tracked": len(DANGEROUS_PE_IMPORTS),
            "anti_debug_patterns": len(PE_ANTI_DEBUG_PATTERNS),
            "sandbox_patterns": len(PE_SANDBOX_PATTERNS),
            "string_pattern_types": list(PE_STRING_PATTERNS.keys()),
            "suspicious_dlls_tracked": len(SUSPICIOUS_DLLS),
            "persistence_keys_tracked": len(PERSISTENCE_REGISTRY_KEYS),
            "threat_categories": [c.value for c in PEThreatCategory],
            "severity_levels": [s.value for s in PESeverity],
        }

    # -------------------------------------------------------------------
    # Import Analysis
    # -------------------------------------------------------------------

    def _analyze_imports(
        self,
        pe_info: Dict[str, Any],
        indicators: List[PEThreatIndicator],
    ) -> PESymbolAnalysis:
        imports_dict = pe_info.get("imports", {})
        exports = pe_info.get("exports", [])

        all_funcs: List[str] = []
        dll_names: List[str] = []
        dangerous: List[str] = []
        susp_dlls: List[str] = []
        ordinal_count = 0

        for dll_name, func_list in imports_dict.items():
            dll_lower = dll_name.lower()
            dll_names.append(dll_name)

            # Check suspicious DLLs
            if dll_lower in SUSPICIOUS_DLLS:
                sev, mitre, desc = SUSPICIOUS_DLLS[dll_lower]
                susp_dlls.append(dll_name)

            for func_name in func_list:
                all_funcs.append(func_name)

                # Count ordinal imports (no name, just number)
                if func_name.startswith("Ordinal_") or func_name.isdigit():
                    ordinal_count += 1
                    continue

                if func_name in DANGEROUS_PE_IMPORTS:
                    cat, sev, mitre, desc = DANGEROUS_PE_IMPORTS[func_name]
                    dangerous.append(func_name)
                    indicators.append(
                        PEThreatIndicator(
                            category=cat,
                            severity=sev,
                            description=desc,
                            evidence=[f"Import: {dll_name}!{func_name}"],
                            mitre_id=mitre,
                            mitre_name=desc,
                            confidence=0.9,
                        )
                    )

        if ordinal_count > 5:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.DEFENSE_EVASION,
                    severity=PESeverity.MEDIUM,
                    description=f"High ordinal import count ({ordinal_count}) — hiding API names",
                    evidence=[f"{ordinal_count} ordinal-only imports"],
                    mitre_id="T1027",
                    confidence=0.7,
                )
            )

        return PESymbolAnalysis(
            total_imports=len(all_funcs),
            total_exports=len(exports),
            imported_dlls=dll_names,
            imported_functions=all_funcs,
            exported_functions=list(exports),
            dangerous_imports=dangerous,
            suspicious_dlls=susp_dlls,
            ordinal_imports=ordinal_count,
        )

    # -------------------------------------------------------------------
    # Section Analysis
    # -------------------------------------------------------------------

    def _analyze_sections(
        self,
        pe_info: Dict[str, Any],
        indicators: List[PEThreatIndicator],
    ) -> PESectionAnalysis:
        sections = pe_info.get("sections", [])
        exec_count = 0
        rwx_count = 0
        high_entropy: List[str] = []
        suspicious_names: List[str] = []
        zero_raw: List[str] = []

        standard_names = {
            ".text",
            ".rdata",
            ".data",
            ".rsrc",
            ".reloc",
            ".idata",
            ".edata",
            ".pdata",
            ".tls",
            ".bss",
            ".debug",
            ".CRT",
            ".gfids",
        }

        for sec in sections:
            name = sec.get("name", "")
            flags = sec.get("flags", "")
            entropy = sec.get("entropy", 0.0)
            raw_size = sec.get("raw_size", sec.get("size", 1))

            if "x" in flags or "execute" in flags.lower():
                exec_count += 1
            if ("w" in flags or "write" in flags.lower()) and (
                "x" in flags or "execute" in flags.lower()
            ):
                rwx_count += 1
            if entropy > 7.0:
                high_entropy.append(name)
            if name and name not in standard_names:
                suspicious_names.append(name)
            if raw_size == 0 and sec.get("virtual_size", 0) > 0:
                zero_raw.append(name)

        if rwx_count > 0:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.PROCESS_INJECTION,
                    severity=PESeverity.HIGH,
                    description=f"Found {rwx_count} RWX section(s) — code injection risk",
                    evidence=["Section with write+execute permissions"],
                    mitre_id="T1055",
                    confidence=0.85,
                )
            )

        if high_entropy:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.DEFENSE_EVASION,
                    severity=PESeverity.MEDIUM,
                    description=f"High entropy section(s): {', '.join(high_entropy)}",
                    evidence=["Entropy > 7.0 suggests packing/encryption"],
                    mitre_id="T1027.002",
                    confidence=0.75,
                )
            )

        if suspicious_names:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.DEFENSE_EVASION,
                    severity=PESeverity.LOW,
                    description=f"Non-standard section names: {', '.join(suspicious_names[:5])}",
                    evidence=["Unusual PE section names may indicate packing"],
                    mitre_id="T1027",
                    confidence=0.5,
                )
            )

        if zero_raw:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.DEFENSE_EVASION,
                    severity=PESeverity.MEDIUM,
                    description=f"Zero raw-size sections: {', '.join(zero_raw)}",
                    evidence=[
                        "Section with no raw data but virtual allocation — runtime unpacking"
                    ],
                    mitre_id="T1027.002",
                    confidence=0.7,
                )
            )

        return PESectionAnalysis(
            total_sections=len(sections),
            executable_sections=exec_count,
            writable_executable=rwx_count,
            high_entropy_sections=high_entropy,
            suspicious_names=suspicious_names,
            zero_rawsize_sections=zero_raw,
        )

    # -------------------------------------------------------------------
    # String Analysis
    # -------------------------------------------------------------------

    def _analyze_strings(
        self,
        pe_info: Dict[str, Any],
        indicators: List[PEThreatIndicator],
    ) -> PEStringAnalysis:
        strings = pe_info.get("strings", [])
        urls: List[str] = []
        ips: List[str] = []
        reg_keys: List[str] = []
        paths: List[str] = []
        cmds: List[str] = []
        crypto: List[str] = []
        services: List[str] = []

        full_text = "\n".join(str(s) for s in strings)

        for match in PE_STRING_PATTERNS["url"].finditer(full_text):
            urls.append(match.group())
        for match in PE_STRING_PATTERNS["ipv4"].finditer(full_text):
            ip = match.group()
            if ip not in _BENIGN_IPS:
                ips.append(ip)
        for match in PE_STRING_PATTERNS["registry"].finditer(full_text):
            reg_keys.append(match.group())
        for match in PE_STRING_PATTERNS["shell_cmd"].finditer(full_text):
            cmds.append(match.group())
        for match in PE_STRING_PATTERNS["service"].finditer(full_text):
            services.append(match.group())
        for match in PE_STRING_PATTERNS["crypto_ref"].finditer(full_text):
            crypto.append(match.group())

        if urls:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.NETWORK,
                    severity=PESeverity.MEDIUM,
                    description=f"Found {len(urls)} URL(s) in strings",
                    evidence=urls[:5],
                    mitre_id="T1071.001",
                    confidence=0.8,
                )
            )
        if ips:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.NETWORK,
                    severity=PESeverity.MEDIUM,
                    description=f"Found {len(ips)} IP address(es)",
                    evidence=ips[:5],
                    mitre_id="T1071",
                    confidence=0.7,
                )
            )
        if cmds:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.COMMAND_EXECUTION,
                    severity=PESeverity.HIGH,
                    description=f"Found {len(cmds)} LOLBin/shell reference(s)",
                    evidence=cmds[:5],
                    mitre_id="T1059.001",
                    confidence=0.85,
                )
            )

        # Check for persistence registry keys
        persistence_keys_found = []
        for key in reg_keys:
            for persist_key in PERSISTENCE_REGISTRY_KEYS:
                if persist_key.lower() in key.lower():
                    persistence_keys_found.append(key)
                    break

        if persistence_keys_found:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.PERSISTENCE,
                    severity=PESeverity.HIGH,
                    description="References to persistence registry keys",
                    evidence=persistence_keys_found[:5],
                    mitre_id="T1547.001",
                    confidence=0.85,
                )
            )

        if services:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.PERSISTENCE,
                    severity=PESeverity.HIGH,
                    description="Service/scheduled task manipulation commands",
                    evidence=services[:5],
                    mitre_id="T1543.003",
                    confidence=0.8,
                )
            )

        # Detect Windows directory paths
        win_paths = [
            s
            for s in strings
            if isinstance(s, str)
            and any(
                x in s.lower()
                for x in (
                    "\\system32\\",
                    "\\syswow64\\",
                    "\\windows\\temp",
                    "\\appdata\\",
                    "\\programdata\\",
                )
            )
        ]
        paths.extend(win_paths[:10])

        return PEStringAnalysis(
            total_strings=len(strings),
            urls=urls,
            ips=ips,
            registry_keys=reg_keys,
            file_paths=paths,
            shell_commands=cmds,
            crypto_references=crypto,
            service_references=services,
        )

    # -------------------------------------------------------------------
    # Disassembly Analysis
    # -------------------------------------------------------------------

    def _analyze_disassembly(
        self,
        pe_info: Dict[str, Any],
        indicators: List[PEThreatIndicator],
    ) -> None:
        disasm = pe_info.get("disassembly", "")
        if not disasm:
            return

        for rule in PE_ANTI_DEBUG_PATTERNS:
            matches = re.findall(rule["pattern"], disasm, re.IGNORECASE)
            if matches:
                indicators.append(
                    PEThreatIndicator(
                        category=PEThreatCategory.ANTI_DEBUG,
                        severity=rule["severity"],
                        description=rule["description"],
                        evidence=[m if isinstance(m, str) else str(m) for m in matches[:3]],
                        mitre_id=rule["mitre_id"],
                        confidence=0.85,
                    )
                )

        for rule in PE_SANDBOX_PATTERNS:
            matches = re.findall(rule["pattern"], disasm, re.IGNORECASE)
            if matches:
                indicators.append(
                    PEThreatIndicator(
                        category=PEThreatCategory.SANDBOX_EVASION,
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
        pe_info: Dict[str, Any],
        indicators: List[PEThreatIndicator],
        sym: PESymbolAnalysis,
    ) -> None:
        """Detect compound behaviors from multiple indicators."""
        all_imports = set(sym.imported_functions)

        # Classic DLL injection: OpenProcess + VirtualAllocEx + WriteProcessMemory + CreateRemoteThread
        dll_inject = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
        if dll_inject.issubset(all_imports):
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.PROCESS_INJECTION,
                    severity=PESeverity.CRITICAL,
                    description="Classic DLL injection: VirtualAllocEx→WriteProcessMemory→CreateRemoteThread",
                    evidence=sorted(dll_inject),
                    mitre_id="T1055.001",
                    confidence=0.95,
                )
            )

        # Process hollowing: CreateProcess(SUSPENDED) + NtUnmapViewOfSection + VirtualAllocEx + WriteProcessMemory
        hollowing = {"NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory"}
        has_create = any(f.startswith("CreateProcess") for f in all_imports)
        if hollowing.issubset(all_imports) and has_create:
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.PROCESS_INJECTION,
                    severity=PESeverity.CRITICAL,
                    description="Process hollowing: CreateProcess(SUSPENDED)→Unmap→Write→Resume",
                    evidence=sorted(hollowing),
                    mitre_id="T1055.012",
                    confidence=0.9,
                )
            )

        # APC injection: QueueUserAPC + VirtualAllocEx + WriteProcessMemory
        apc_inject = {"QueueUserAPC", "VirtualAllocEx", "WriteProcessMemory"}
        if apc_inject.issubset(all_imports):
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.PROCESS_INJECTION,
                    severity=PESeverity.CRITICAL,
                    description="APC injection: QueueUserAPC + memory manipulation",
                    evidence=sorted(apc_inject),
                    mitre_id="T1055.004",
                    confidence=0.9,
                )
            )

        # Token manipulation: OpenProcessToken + AdjustTokenPrivileges
        token_manip = {"OpenProcessToken", "AdjustTokenPrivileges"}
        if token_manip.issubset(all_imports):
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.PRIVILEGE_ESCALATION,
                    severity=PESeverity.CRITICAL,
                    description="Token privilege escalation: OpenProcessToken→AdjustTokenPrivileges",
                    evidence=sorted(token_manip),
                    mitre_id="T1134",
                    confidence=0.9,
                )
            )

        # Credential theft: CryptUnprotectData + network send
        if "CryptUnprotectData" in all_imports:
            has_network = any(
                f in all_imports
                for f in ("send", "InternetOpenA", "HttpOpenRequestA", "URLDownloadToFileA")
            )
            if has_network:
                indicators.append(
                    PEThreatIndicator(
                        category=PEThreatCategory.CREDENTIAL_ACCESS,
                        severity=PESeverity.CRITICAL,
                        description="Credential theft: DPAPI decryption + network exfiltration",
                        evidence=["CryptUnprotectData + network API"],
                        mitre_id="T1555",
                        confidence=0.85,
                    )
                )

        # Dropper/downloader: URLDownloadToFile + CreateProcess/ShellExecute
        download_funcs = {"URLDownloadToFileA", "URLDownloadToFileW"}
        exec_funcs = {
            "CreateProcessA",
            "CreateProcessW",
            "ShellExecuteA",
            "ShellExecuteExW",
            "WinExec",
        }
        if download_funcs.intersection(all_imports) and exec_funcs.intersection(all_imports):
            indicators.append(
                PEThreatIndicator(
                    category=PEThreatCategory.COMMAND_EXECUTION,
                    severity=PESeverity.CRITICAL,
                    description="Dropper pattern: URLDownloadToFile→CreateProcess/ShellExecute",
                    evidence=sorted(
                        download_funcs.intersection(all_imports)
                        | exec_funcs.intersection(all_imports)
                    ),
                    mitre_id="T1105",
                    confidence=0.9,
                )
            )

    # -------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------

    @staticmethod
    def _detect_type(type_str: str) -> PEType:
        mapping = {
            "executable": PEType.EXECUTABLE,
            "exe": PEType.EXECUTABLE,
            "dll": PEType.DLL,
            "driver": PEType.DRIVER,
            "sys": PEType.DRIVER,
            "service": PEType.SERVICE,
        }
        return mapping.get(type_str.lower(), PEType.UNKNOWN)

    def _compute_risk_score(self, indicators: List[PEThreatIndicator]) -> float:
        """Compute risk score (0-10) from indicators."""
        if not indicators:
            return 0.0
        total = sum(
            self._SEVERITY_WEIGHTS.get(ind.severity, 0) * ind.confidence for ind in indicators
        )
        return min(10.0, total / 3.0)
