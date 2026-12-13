#!/usr/bin/env python3
"""
Windows API Behavior Analyzer (N10: Windows API恶意行为分析)

纯Python实现的Windows API调用行为分析和恶意模式检测引擎。
分析PE文件中的API使用模式:
- 按行为分类 Windows API (文件、注册表、进程、网络、加密、反调试)
- 检测恶意API组合 (注入三连、Process Hollowing、DLL Side-Loading)
- 反调试技术检测
- 持久化机制检测 (Run键、服务、计划任务)
- 数据窃取模式 (剪贴板、截屏、键盘记录)
- 权限提升检测
- MITRE ATT&CK映射
- CWE映射
- 风险评估
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ApiBehavior(Enum):
    """API行为分类。"""

    FILE_OPERATION = "file_operation"
    REGISTRY_ACCESS = "registry_access"
    PROCESS_MANIPULATION = "process_manipulation"
    NETWORK_COMMUNICATION = "network_communication"
    CRYPTO_OPERATION = "crypto_operation"
    ANTI_DEBUG = "anti_debug"
    PERSISTENCE = "persistence"
    DATA_THEFT = "data_theft"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CODE_INJECTION = "code_injection"
    EVASION = "evasion"


class ApiSeverity(Enum):
    """API威胁严重性。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ---------------------------------------------------------------------------
# Constants: Windows API Signatures
# ---------------------------------------------------------------------------

PROCESS_INJECTION_APIS = {
    "VirtualAllocEx": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.001",
        "Remote memory allocation",
    ),
    "WriteProcessMemory": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.001",
        "Write to remote process",
    ),
    "CreateRemoteThread": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.001",
        "Remote thread creation",
    ),
    "CreateRemoteThreadEx": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.001",
        "Remote thread creation (Ex)",
    ),
    "NtWriteVirtualMemory": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.001",
        "NT: Write virtual memory",
    ),
    "NtCreateThreadEx": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.001",
        "NT: Create thread",
    ),
    "NtMapViewOfSection": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.008",
        "NT: Memory mapping (process hollowing)",
    ),
    "NtUnmapViewOfSection": (
        ApiSeverity.CRITICAL,
        ApiBehavior.CODE_INJECTION,
        "T1055.008",
        "NT: Unmap memory section",
    ),
    "QueueUserAPC": (
        ApiSeverity.HIGH,
        ApiBehavior.CODE_INJECTION,
        "T1055.004",
        "Queue async procedure call",
    ),
    "SetThreadContext": (
        ApiSeverity.HIGH,
        ApiBehavior.CODE_INJECTION,
        "T1055.005",
        "Modify thread context",
    ),
    "GetThreadContext": (
        ApiSeverity.MEDIUM,
        ApiBehavior.CODE_INJECTION,
        "T1055.005",
        "Read thread context",
    ),
    "SuspendThread": (ApiSeverity.MEDIUM, ApiBehavior.PROCESS_MANIPULATION, "", "Suspend thread"),
    "ResumeThread": (ApiSeverity.MEDIUM, ApiBehavior.PROCESS_MANIPULATION, "", "Resume thread"),
}

ANTI_DEBUG_APIS = {
    "IsDebuggerPresent": (
        ApiSeverity.HIGH,
        ApiBehavior.ANTI_DEBUG,
        "T1622",
        "Check debugger (kernel32)",
    ),
    "CheckRemoteDebuggerPresent": (
        ApiSeverity.HIGH,
        ApiBehavior.ANTI_DEBUG,
        "T1622",
        "Check remote debugger",
    ),
    "NtQueryInformationProcess": (
        ApiSeverity.HIGH,
        ApiBehavior.ANTI_DEBUG,
        "T1622",
        "Query process info (includes debugger check)",
    ),
    "OutputDebugStringW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.ANTI_DEBUG,
        "T1622",
        "Output debug string",
    ),
    "OutputDebugStringA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.ANTI_DEBUG,
        "T1622",
        "Output debug string (ANSI)",
    ),
    "DebugBreak": (ApiSeverity.MEDIUM, ApiBehavior.ANTI_DEBUG, "T1622", "Trigger breakpoint"),
    "RtlAdjustPrivilege": (ApiSeverity.MEDIUM, ApiBehavior.ANTI_DEBUG, "T1622", "Adjust privilege"),
    "GetTickCount": (
        ApiSeverity.LOW,
        ApiBehavior.ANTI_DEBUG,
        "",
        "Timing check (might be anti-debug)",
    ),
    "GetTickCount64": (ApiSeverity.LOW, ApiBehavior.ANTI_DEBUG, "", "Timing check 64-bit"),
}

PERSISTENCE_APIS = {
    "RegCreateKeyExW": (
        ApiSeverity.HIGH,
        ApiBehavior.PERSISTENCE,
        "T1112",
        "Registry key creation (wide char)",
    ),
    "RegCreateKeyExA": (
        ApiSeverity.HIGH,
        ApiBehavior.PERSISTENCE,
        "T1112",
        "Registry key creation (ANSI)",
    ),
    "RegSetValueExW": (
        ApiSeverity.HIGH,
        ApiBehavior.PERSISTENCE,
        "T1112",
        "Registry value write (wide char)",
    ),
    "RegSetValueExA": (
        ApiSeverity.HIGH,
        ApiBehavior.PERSISTENCE,
        "T1112",
        "Registry value write (ANSI)",
    ),
    "RegOpenKeyExW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.REGISTRY_ACCESS,
        "",
        "Registry key open (wide char)",
    ),
    "RegOpenKeyExA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.REGISTRY_ACCESS,
        "",
        "Registry key open (ANSI)",
    ),
    "CreateServiceW": (
        ApiSeverity.CRITICAL,
        ApiBehavior.PERSISTENCE,
        "T1543.003",
        "Service creation (wide char)",
    ),
    "CreateServiceA": (
        ApiSeverity.CRITICAL,
        ApiBehavior.PERSISTENCE,
        "T1543.003",
        "Service creation (ANSI)",
    ),
    "CreateProcessW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.PROCESS_MANIPULATION,
        "T1106",
        "Process creation (wide char)",
    ),
    "CreateProcessA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.PROCESS_MANIPULATION,
        "T1106",
        "Process creation (ANSI)",
    ),
    "ShellExecuteW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.PROCESS_MANIPULATION,
        "T1106",
        "Shell execute (wide char)",
    ),
    "ShellExecuteA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.PROCESS_MANIPULATION,
        "T1106",
        "Shell execute (ANSI)",
    ),
    "CreateProcessAsUserW": (
        ApiSeverity.HIGH,
        ApiBehavior.PERSISTENCE,
        "T1548",
        "Process creation as user",
    ),
}

NETWORK_APIS = {
    "WSASocketW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071",
        "WSA socket (wide char)",
    ),
    "WSASocketA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071",
        "WSA socket (ANSI)",
    ),
    "socket": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071",
        "Raw socket creation",
    ),
    "connect": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071",
        "Socket connection",
    ),
    "send": (ApiSeverity.LOW, ApiBehavior.NETWORK_COMMUNICATION, "T1071", "Send data over socket"),
    "recv": (
        ApiSeverity.LOW,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071",
        "Receive data from socket",
    ),
    "WinHttpOpen": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071.001",
        "WinHTTP open",
    ),
    "WinHttpConnect": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071.001",
        "WinHTTP connect",
    ),
    "InternetOpenW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071.001",
        "Internet open (wide char)",
    ),
    "InternetOpenA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071.001",
        "Internet open (ANSI)",
    ),
    "InternetConnectW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071.001",
        "Internet connect (wide char)",
    ),
    "InternetConnectA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.NETWORK_COMMUNICATION,
        "T1071.001",
        "Internet connect (ANSI)",
    ),
}

DATA_THEFT_APIS = {
    "GetClipboardData": (ApiSeverity.HIGH, ApiBehavior.DATA_THEFT, "T1115", "Clipboard access"),
    "SetClipboardData": (ApiSeverity.MEDIUM, ApiBehavior.DATA_THEFT, "T1115", "Clipboard write"),
    "OpenClipboard": (ApiSeverity.HIGH, ApiBehavior.DATA_THEFT, "T1115", "Clipboard open"),
    "GetForegroundWindow": (
        ApiSeverity.MEDIUM,
        ApiBehavior.DATA_THEFT,
        "T1010",
        "Get foreground window (potential keylog)",
    ),
    "GetKeyboardState": (
        ApiSeverity.HIGH,
        ApiBehavior.DATA_THEFT,
        "T1056.001",
        "Keyboard state access",
    ),
    "SetWindowsHookExA": (
        ApiSeverity.CRITICAL,
        ApiBehavior.DATA_THEFT,
        "T1056.001",
        "Keyboard hook (ANSI)",
    ),
    "SetWindowsHookExW": (
        ApiSeverity.CRITICAL,
        ApiBehavior.DATA_THEFT,
        "T1056.001",
        "Keyboard hook (wide char)",
    ),
    "GetKeyState": (ApiSeverity.MEDIUM, ApiBehavior.DATA_THEFT, "T1056.001", "Key state query"),
    "CreateDCW": (
        ApiSeverity.HIGH,
        ApiBehavior.DATA_THEFT,
        "T1113",
        "Display context (screenshot)",
    ),
    "CreateDCA": (ApiSeverity.HIGH, ApiBehavior.DATA_THEFT, "T1113", "Display context (ANSI)"),
    "BitBlt": (ApiSeverity.HIGH, ApiBehavior.DATA_THEFT, "T1113", "Bitmap copy (screenshot)"),
    "StretchBlt": (ApiSeverity.HIGH, ApiBehavior.DATA_THEFT, "T1113", "Stretched bitmap copy"),
}

PRIVILEGE_ESCALATION_APIS = {
    "AdjustTokenPrivileges": (
        ApiSeverity.CRITICAL,
        ApiBehavior.PRIVILEGE_ESCALATION,
        "T1134",
        "Token privilege adjustment",
    ),
    "ImpersonateLoggedOnUser": (
        ApiSeverity.HIGH,
        ApiBehavior.PRIVILEGE_ESCALATION,
        "T1134.003",
        "Impersonate user",
    ),
    "SetTokenInformation": (
        ApiSeverity.HIGH,
        ApiBehavior.PRIVILEGE_ESCALATION,
        "T1134",
        "Modify token",
    ),
    "DuplicateTokenEx": (
        ApiSeverity.HIGH,
        ApiBehavior.PRIVILEGE_ESCALATION,
        "T1134",
        "Token duplication",
    ),
}

CRYPTO_APIS = {
    "CryptEncrypt": (ApiSeverity.LOW, ApiBehavior.CRYPTO_OPERATION, "", "Encryption"),
    "CryptDecrypt": (ApiSeverity.LOW, ApiBehavior.CRYPTO_OPERATION, "", "Decryption"),
    "CryptCreateHash": (ApiSeverity.LOW, ApiBehavior.CRYPTO_OPERATION, "", "Hash creation"),
    "CryptHashData": (ApiSeverity.LOW, ApiBehavior.CRYPTO_OPERATION, "", "Hash data"),
    "CryptAcquireContextW": (
        ApiSeverity.LOW,
        ApiBehavior.CRYPTO_OPERATION,
        "",
        "Crypto context (wide char)",
    ),
    "CryptAcquireContextA": (
        ApiSeverity.LOW,
        ApiBehavior.CRYPTO_OPERATION,
        "",
        "Crypto context (ANSI)",
    ),
}

EVASION_APIS = {
    "EnumSystemLocalesW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.EVASION,
        "T1518",
        "Enum locales (VM detection)",
    ),
    "GetSystemMetrics": (
        ApiSeverity.MEDIUM,
        ApiBehavior.EVASION,
        "T1518",
        "System metrics (VM detection)",
    ),
    "GetDiskFreeSpaceExW": (ApiSeverity.LOW, ApiBehavior.EVASION, "T1120", "Disk space check"),
    "GetProcessorCountFromMask": (
        ApiSeverity.MEDIUM,
        ApiBehavior.EVASION,
        "T1518.001",
        "CPU count check",
    ),
}

FILE_OPERATION_APIS = {
    "CreateFileW": (
        ApiSeverity.LOW,
        ApiBehavior.FILE_OPERATION,
        "T1083",
        "File creation (wide char)",
    ),
    "CreateFileA": (ApiSeverity.LOW, ApiBehavior.FILE_OPERATION, "T1083", "File creation (ANSI)"),
    "ReadFile": (ApiSeverity.LOW, ApiBehavior.FILE_OPERATION, "T1083", "File read"),
    "WriteFile": (ApiSeverity.LOW, ApiBehavior.FILE_OPERATION, "T1083", "File write"),
    "DeleteFileW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.FILE_OPERATION,
        "T1070.004",
        "File deletion (wide char)",
    ),
    "DeleteFileA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.FILE_OPERATION,
        "T1070.004",
        "File deletion (ANSI)",
    ),
    "LoadLibraryW": (
        ApiSeverity.MEDIUM,
        ApiBehavior.PROCESS_MANIPULATION,
        "T1104",
        "Load DLL (wide char)",
    ),
    "LoadLibraryA": (
        ApiSeverity.MEDIUM,
        ApiBehavior.PROCESS_MANIPULATION,
        "T1104",
        "Load DLL (ANSI)",
    ),
    "GetProcAddress": (
        ApiSeverity.LOW,
        ApiBehavior.PROCESS_MANIPULATION,
        "",
        "Get function address",
    ),
}

# Combine all APIs
ALL_APIS = {
    **PROCESS_INJECTION_APIS,
    **ANTI_DEBUG_APIS,
    **PERSISTENCE_APIS,
    **NETWORK_APIS,
    **DATA_THEFT_APIS,
    **PRIVILEGE_ESCALATION_APIS,
    **CRYPTO_APIS,
    **EVASION_APIS,
    **FILE_OPERATION_APIS,
}

# Malicious API Combinations
INJECTION_COMBOS: List[Tuple[List[str], str]] = [
    (
        ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        "Classic DLL injection pattern",
    ),
    (
        ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThreadEx"],
        "Classic DLL injection pattern (Ex)",
    ),
    (
        ["NtMapViewOfSection", "NtUnmapViewOfSection"],
        "Process hollowing pattern",
    ),
    (
        ["NtCreateThreadEx", "NtMapViewOfSection"],
        "Process injection with NT functions",
    ),
    (
        ["LoadLibraryW", "GetProcAddress", "CreateRemoteThread"],
        "Reflective DLL injection",
    ),
    (
        ["SetWindowsHookExW", "SetWindowsHookExA"],
        "Global keyboard hook",
    ),
    (
        ["CreateServiceW", "CreateProcessW"],
        "Persistence via service + process creation",
    ),
]

# MITRE ATT&CK mapping
MITRE_MAP = {
    "T1055": "Process Injection",
    "T1055.001": "Dynamic DLL Injection",
    "T1055.008": "Process Hollowing",
    "T1055.004": "Asynchronous Procedure Call",
    "T1055.005": "Thread Execution Hijacking",
    "T1622": "Debugger Evasion",
    "T1112": "Modify Registry",
    "T1543.003": "Create or Modify System Process",
    "T1106": "Native API",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Web Protocols",
    "T1115": "Clipboard Data",
    "T1056.001": "Keylogging",
    "T1113": "Screen Capture",
    "T1134": "Access Token Manipulation",
    "T1134.003": "Make and Impersonate Token",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1518": "Gather System Network Configuration Knowledge",
    "T1518.001": "System Information Discovery",
    "T1120": "Peripheral Device Discovery",
    "T1083": "File and Directory Discovery",
    "T1070.004": "File Deletion",
    "T1104": "Create or Modify System Process",
    "T1010": "Application Window Discovery",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ApiFinding:
    """单个API发现。"""

    behavior: ApiBehavior
    severity: ApiSeverity
    description: str
    evidence: str
    api_name: str = ""
    mitre_id: str = ""
    cwe_id: str = ""


@dataclass
class WinApiResult:
    """Windows API分析结果。"""

    findings: List[ApiFinding] = field(default_factory=list)
    api_categories: Dict[str, int] = field(default_factory=dict)
    injection_patterns: List[str] = field(default_factory=list)
    anti_debug_apis: List[str] = field(default_factory=list)
    persistence_mechanisms: List[str] = field(default_factory=list)
    data_theft_apis: List[str] = field(default_factory=list)
    behavior_stats: Dict[str, int] = field(default_factory=dict)
    severity_stats: Dict[str, int] = field(default_factory=dict)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_summary: str = "clean"


# ---------------------------------------------------------------------------
# Windows API Analyzer
# ---------------------------------------------------------------------------


class WinApiAnalyzer:
    """Windows API行为分析和恶意模式检测引擎。"""

    def analyze(
        self,
        imports: Optional[List[str]] = None,
        symbols: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
    ) -> WinApiResult:
        """分析API调用行为。

        Args:
            imports: 导入的API函数名列表
            symbols: 符号列表
            strings: 字符串列表 (用于检测API调用或字符串引用)
        """
        result = WinApiResult()

        # 1. 分析导入的API
        if imports:
            self._analyze_imports(imports, result)

        # 2. 分析符号
        if symbols:
            self._analyze_symbols(symbols, result)

        # 3. 检测恶意API组合
        self._detect_injection_patterns(result)

        # 4. 计算风险评分
        self._calculate_risk(result)

        return result

    def get_summary(self, result: WinApiResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "total_findings": len(result.findings),
            "findings": [
                {
                    "behavior": f.behavior.value,
                    "severity": f.severity.value,
                    "description": f.description,
                    "api": f.api_name,
                    "mitre": f.mitre_id,
                }
                for f in result.findings[:20]  # 前20个
            ],
            "injection_patterns": result.injection_patterns,
            "anti_debug_apis": result.anti_debug_apis,
            "persistence_mechanisms": result.persistence_mechanisms,
            "data_theft_apis": result.data_theft_apis,
            "api_categories": result.api_categories,
            "behavior_stats": result.behavior_stats,
            "severity_stats": result.severity_stats,
            "mitre_techniques": result.mitre_techniques,
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
        }

    # -----------------------------------------------------------------------
    # Internal: Import analysis
    # -----------------------------------------------------------------------

    def _analyze_imports(self, imports: List[str], result: WinApiResult) -> None:
        """分析导入的API。"""
        seen_apis: Set[str] = set()

        for api_name in imports:
            if api_name in seen_apis:
                continue
            seen_apis.add(api_name)

            # Try exact match
            api_info = ALL_APIS.get(api_name)

            # Try base name (strip W/A suffix)
            if not api_info and len(api_name) > 1 and api_name[-1] in ("W", "A"):
                base_name = api_name[:-1]
                api_info = ALL_APIS.get(base_name)

            if api_info:
                severity, behavior, mitre_id, description = api_info

                # Add finding
                finding = ApiFinding(
                    behavior=behavior,
                    severity=severity,
                    description=description,
                    evidence=api_name,
                    api_name=api_name,
                    mitre_id=mitre_id,
                )
                result.findings.append(finding)

                # Track behavior
                behavior_key = behavior.value
                result.behavior_stats[behavior_key] = result.behavior_stats.get(behavior_key, 0) + 1

                # Track severity
                severity_key = severity.value
                result.severity_stats[severity_key] = result.severity_stats.get(severity_key, 0) + 1

                # Track category
                category = self._categorize_api(behavior)
                result.api_categories[category] = result.api_categories.get(category, 0) + 1

                # Track MITRE
                if mitre_id:
                    result.mitre_techniques[mitre_id] = MITRE_MAP.get(mitre_id, "")

                # Track specific patterns
                if behavior == ApiBehavior.CODE_INJECTION:
                    # Don't add here, will be detected in combo detection
                    pass
                elif behavior == ApiBehavior.ANTI_DEBUG:
                    result.anti_debug_apis.append(api_name)
                elif behavior == ApiBehavior.PERSISTENCE:
                    result.persistence_mechanisms.append(api_name)
                elif behavior == ApiBehavior.DATA_THEFT:
                    result.data_theft_apis.append(api_name)

    def _analyze_symbols(self, symbols: List[str], result: WinApiResult) -> None:
        """分析符号中的API调用。"""
        # 符号可能包含API名称作为被调用函数
        # 用相同的逻辑分析
        self._analyze_imports(symbols, result)

    # -----------------------------------------------------------------------
    # Internal: Pattern detection
    # -----------------------------------------------------------------------

    def _detect_injection_patterns(self, result: WinApiResult) -> None:
        """检测恶意API组合。"""
        api_names = set(f.api_name for f in result.findings)
        base_api_names = set()

        # 计算base names (去掉W/A后缀)
        for api in api_names:
            base_api_names.add(api)
            if len(api) > 1 and api[-1] in ("W", "A"):
                base_api_names.add(api[:-1])

        # 检查每个组合
        for combo_apis, combo_desc in INJECTION_COMBOS:
            matched = []
            for required_api in combo_apis:
                if required_api in api_names or required_api in base_api_names:
                    matched.append(required_api)

            # 如果找到足够多的API (至少80%)
            if len(matched) >= len(combo_apis) * 0.8:
                pattern_str = " + ".join(matched)
                if pattern_str not in result.injection_patterns:
                    result.injection_patterns.append(pattern_str)

                    # Add critical finding for combo
                    finding = ApiFinding(
                        behavior=ApiBehavior.CODE_INJECTION,
                        severity=ApiSeverity.CRITICAL,
                        description=combo_desc,
                        evidence=pattern_str,
                    )
                    result.findings.append(finding)
                    result.behavior_stats[ApiBehavior.CODE_INJECTION.value] = (
                        result.behavior_stats.get(ApiBehavior.CODE_INJECTION.value, 0) + 1
                    )
                    result.severity_stats[ApiSeverity.CRITICAL.value] = (
                        result.severity_stats.get(ApiSeverity.CRITICAL.value, 0) + 1
                    )

    # -----------------------------------------------------------------------
    # Internal: Risk calculation
    # -----------------------------------------------------------------------

    def _calculate_risk(self, result: WinApiResult) -> None:
        """计算总体风险分数。"""
        score = 0.0

        # 按严重性计分
        for finding in result.findings:
            if finding.severity == ApiSeverity.CRITICAL:
                score += 2.0
            elif finding.severity == ApiSeverity.HIGH:
                score += 1.5
            elif finding.severity == ApiSeverity.MEDIUM:
                score += 0.5
            elif finding.severity == ApiSeverity.LOW:
                score += 0.2

        # 奖励恶意模式组合
        score += len(result.injection_patterns) * 1.0

        # 反调试
        if len(result.anti_debug_apis) >= 2:
            score += 1.5

        # 持久化 + 网络通信 = 高风险
        if (
            len(result.persistence_mechanisms) > 0
            and result.behavior_stats.get(ApiBehavior.NETWORK_COMMUNICATION.value, 0) > 0
        ):
            score += 2.0

        # 数据窃取 + 权限提升 = 高风险
        if (
            len(result.data_theft_apis) > 0
            and result.behavior_stats.get(ApiBehavior.PRIVILEGE_ESCALATION.value, 0) > 0
        ):
            score += 2.0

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

    def _categorize_api(self, behavior: ApiBehavior) -> str:
        """将行为分类为高层类别。"""
        behavior_to_category = {
            ApiBehavior.FILE_OPERATION: "File Operations",
            ApiBehavior.REGISTRY_ACCESS: "Registry Access",
            ApiBehavior.PROCESS_MANIPULATION: "Process Manipulation",
            ApiBehavior.NETWORK_COMMUNICATION: "Network Communication",
            ApiBehavior.CRYPTO_OPERATION: "Crypto Operations",
            ApiBehavior.ANTI_DEBUG: "Anti-Debug",
            ApiBehavior.PERSISTENCE: "Persistence",
            ApiBehavior.DATA_THEFT: "Data Theft",
            ApiBehavior.PRIVILEGE_ESCALATION: "Privilege Escalation",
            ApiBehavior.CODE_INJECTION: "Code Injection",
            ApiBehavior.EVASION: "Evasion",
        }
        return behavior_to_category.get(behavior, "Unknown")
