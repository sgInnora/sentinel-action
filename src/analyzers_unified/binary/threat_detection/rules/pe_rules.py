#!/usr/bin/env python3

"""
PE (Windows) 特定威胁规则

从 pe_threat_analyzer.py 迁移到统一规则引擎。
规则格式与 RuleEngine 兼容。

作者: Claude
日期: 2026-02-13
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from ..threat_types import ThreatSeverity, ThreatType


@dataclass
class PERule:
    """PE威胁规则数据类"""

    name: str
    description: str
    threat_type: ThreatType
    severity: ThreatSeverity
    mitre_id: str = ""
    patterns: List[str] = field(default_factory=list)
    evidence_template: str = ""


# ============================================================================
# 危险API导入规则
# ============================================================================

DANGEROUS_PE_IMPORTS: Dict[str, Tuple[str, ThreatSeverity, str, str]] = {
    # 进程注入
    "CreateRemoteThread": (
        "process_injection",
        ThreatSeverity.CRITICAL,
        "T1055.001",
        "Remote thread creation (DLL injection)",
    ),
    "WriteProcessMemory": (
        "process_injection",
        ThreatSeverity.CRITICAL,
        "T1055",
        "Write to remote process memory",
    ),
    "VirtualAllocEx": (
        "process_injection",
        ThreatSeverity.HIGH,
        "T1055",
        "Allocate memory in remote process",
    ),
    "QueueUserAPC": ("process_injection", ThreatSeverity.HIGH, "T1055.004", "APC injection"),
    "NtQueueApcThread": (
        "process_injection",
        ThreatSeverity.HIGH,
        "T1055.004",
        "Native APC injection",
    ),
    "RtlCreateUserThread": (
        "process_injection",
        ThreatSeverity.CRITICAL,
        "T1055",
        "Create thread in remote process",
    ),
    # 凭据窃取
    "LsaLogonUser": ("credential_theft", ThreatSeverity.CRITICAL, "T1003", "LSA logon"),
    "SamIConnect": ("credential_theft", ThreatSeverity.HIGH, "T1003", "SAM database access"),
    "SamrQueryInformationUser": (
        "credential_theft",
        ThreatSeverity.HIGH,
        "T1003",
        "SAM user query",
    ),
    "CryptUnprotectMemory": (
        "credential_theft",
        ThreatSeverity.MEDIUM,
        "T1003",
        "DPAPI memory decrypt",
    ),
    "CryptUnprotectData": (
        "credential_theft",
        ThreatSeverity.MEDIUM,
        "T1003",
        "DPAPI data decrypt",
    ),
    # 持久化
    "RegSetValueEx": (
        "registry_persistence",
        ThreatSeverity.MEDIUM,
        "T1547",
        "Registry modification",
    ),
    "RegCreateKeyEx": (
        "registry_persistence",
        ThreatSeverity.MEDIUM,
        "T1547",
        "Registry key creation",
    ),
    "CreateService": ("persistence", ThreatSeverity.HIGH, "T1543.003", "Service creation"),
    "StartService": ("persistence", ThreatSeverity.MEDIUM, "T1543.003", "Service start"),
    # 反分析
    "IsDebuggerPresent": ("anti_analysis", ThreatSeverity.MEDIUM, "T1622", "Debugger detection"),
    "CheckRemoteDebuggerPresent": (
        "anti_analysis",
        ThreatSeverity.MEDIUM,
        "T1622",
        "Remote debugger check",
    ),
    "NtQueryInformationProcess": (
        "anti_analysis",
        ThreatSeverity.MEDIUM,
        "T1622",
        "Process information query",
    ),
    "OutputDebugString": ("anti_analysis", ThreatSeverity.LOW, "T1622", "Debug output"),
    "GetTickCount": ("anti_analysis", ThreatSeverity.LOW, "T1622", "Timing check"),
    "QueryPerformanceCounter": ("anti_analysis", ThreatSeverity.LOW, "T1622", "Timing check"),
    # 网络通信
    "InternetOpen": ("network_communication", ThreatSeverity.LOW, "T1071", "WinHTTP init"),
    "InternetConnect": ("network_communication", ThreatSeverity.MEDIUM, "T1071", "WinHTTP connect"),
    "HttpOpenRequest": ("network_communication", ThreatSeverity.MEDIUM, "T1071", "HTTP request"),
    "URLDownloadToFile": ("network_communication", ThreatSeverity.HIGH, "T1105", "File download"),
    "WinHttpConnect": ("network_communication", ThreatSeverity.MEDIUM, "T1071", "WinHTTP connect"),
}

# ============================================================================
# 可疑DLL规则
# ============================================================================

SUSPICIOUS_DLLS: Dict[str, Tuple[ThreatSeverity, str, str]] = {
    # 注入相关
    "injector.dll": (ThreatSeverity.CRITICAL, "T1055.001", "Injection DLL"),
    "hook.dll": (ThreatSeverity.HIGH, "T1055", "Hooking DLL"),
    "detours.dll": (ThreatSeverity.MEDIUM, "T1055", "Microsoft Detours"),
    # 凭据窃取
    "mimilib.dll": (ThreatSeverity.CRITICAL, "T1003", "Mimikatz library"),
    "lsasrv.dll": (ThreatSeverity.HIGH, "T1003", "LSA manipulation"),
    "wdigest.dll": (ThreatSeverity.HIGH, "T1003", "WDigest credential cache"),
    # 反分析
    "scyllahide.dll": (ThreatSeverity.MEDIUM, "T1622", "Anti-debug library"),
    "sharpod.dll": (ThreatSeverity.MEDIUM, "T1622", "Anti-debug library"),
    "tinject.dll": (ThreatSeverity.HIGH, "T1055", "Thread injection"),
}

# ============================================================================
# 反调试模式规则
# ============================================================================

PE_ANTI_DEBUG_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "peb_being_debugged",
        "description": "PEB BeingDebugged flag check",
        "pattern": r"fs:\[30h\].*0x2",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "nt_global_flag",
        "description": "NtGlobalFlag check",
        "pattern": r"fs:\[30h\].*68h",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "heap_flags",
        "description": "Heap flags check",
        "pattern": r"HeapFlags|ForceFlags",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "hardware_breakpoints",
        "description": "Hardware breakpoint detection",
        "pattern": r"GetThreadContext|SetThreadContext|CONTEXT_DEBUG_REGISTERS",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "timing_check",
        "description": "Timing-based detection",
        "pattern": r"rdtsc|QueryPerformanceCounter|GetTickCount",
        "severity": ThreatSeverity.LOW,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "parent_process_check",
        "description": "Parent process name check",
        "pattern": r"CreateToolhelp32Snapshot|Process32First|Process32Next",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
]

# ============================================================================
# 沙箱检测模式规则
# ============================================================================

PE_SANDBOX_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "vmware_artifacts",
        "description": "VMware artifact detection",
        "pattern": r"VMware|VMMEM|vmtoolsd",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1497",
    },
    {
        "name": "virtualbox_artifacts",
        "description": "VirtualBox artifact detection",
        "pattern": r"VBoxService|VBoxTray|VirtualBox",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1497",
    },
    {
        "name": "sandbox_dll",
        "description": "Sandbox DLL detection",
        "pattern": r"SbieDll|dbghelp|sbiedrv",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1497",
    },
    {
        "name": "analysis_tool_window",
        "description": "Analysis tool window detection",
        "pattern": r"OllyDbg|x64dbg|IDA|Immunity|WinDbg",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "username_check",
        "description": "Username-based detection",
        "pattern": r"GetUserName|UserName.*malware.*sample.*virus",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1497",
    },
]

# ============================================================================
# 字符串模式规则
# ============================================================================

PE_STRING_PATTERNS: Dict[str, re.Pattern] = {
    "url": re.compile(rb'https?://[^\s\x00]+"?', re.IGNORECASE),
    "ipv4": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "registry": re.compile(rb"[HK][A-Z]{1,2}LM\\[^\s\x00]+", re.IGNORECASE),
    "shell_cmd": re.compile(rb'(cmd|powershell|wscript|cscript)\s+["/]?', re.IGNORECASE),
    "service": re.compile(rb"(CreateService|OpenSCManager|StartService)", re.IGNORECASE),
    "crypto_ref": re.compile(
        rb"(AES_|RSA_|MD5|SHA1|SHA256|CryptGenRandom|BCryptGenRandom)", re.IGNORECASE
    ),
    "credential": re.compile(
        rb"(password|passwd|pwd|secret|token|apikey|credential)", re.IGNORECASE
    ),
    "mutex": re.compile(rb"(CreateMutex|OpenMutex|ReleaseMutex)", re.IGNORECASE),
}

# ============================================================================
# 组合行为规则 (MITRE ATT&CK 映射)
# ============================================================================

PE_COMBINED_BEHAVIORS: List[Dict[str, Any]] = [
    {
        "name": "dll_injection_pattern",
        "description": "Classic DLL injection: VirtualAllocEx→WriteProcessMemory→CreateRemoteThread",
        "apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        "threat_type": ThreatType.DLL_INJECTION,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1055.001",
        "confidence": 0.95,
    },
    {
        "name": "process_hollowing_pattern",
        "description": "Process hollowing: CreateProcess→NtUnmapViewOfSection→WriteProcessMemory",
        "apis": ["CreateProcess", "NtUnmapViewOfSection", "WriteProcessMemory", "SetThreadContext"],
        "threat_type": ThreatType.PROCESS_HOLLOWING,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1055.012",
        "confidence": 0.95,
    },
    {
        "name": "token_manipulation_pattern",
        "description": "Token privilege manipulation",
        "apis": ["OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValue"],
        "threat_type": ThreatType.TOKEN_MANIPULATION,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1134",
        "confidence": 0.90,
    },
    {
        "name": "credential_theft_pattern",
        "description": "Credential theft operations",
        "apis": ["LsaLogonUser", "CryptUnprotectData", "SamIConnect"],
        "threat_type": ThreatType.CREDENTIAL_THEFT,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1003",
        "confidence": 0.90,
    },
    {
        "name": "dropper_pattern",
        "description": "Dropper behavior: URLDownloadToFile→CreateProcess",
        "apis": ["URLDownloadToFile", "CreateProcess", "WinExec"],
        "threat_type": ThreatType.DROPPER,
        "severity": ThreatSeverity.HIGH,
        "mitre_id": "T1105",
        "confidence": 0.85,
    },
    {
        "name": "registry_persistence_pattern",
        "description": "Registry-based persistence",
        "apis": ["RegCreateKeyEx", "RegSetValueEx"],
        "threat_type": ThreatType.REGISTRY_PERSISTENCE,
        "severity": ThreatSeverity.HIGH,
        "mitre_id": "T1547",
        "confidence": 0.80,
    },
    {
        "name": "apc_injection_pattern",
        "description": "APC injection: VirtualAllocEx→WriteProcessMemory→QueueUserAPC",
        "apis": ["VirtualAllocEx", "WriteProcessMemory", "QueueUserAPC"],
        "threat_type": ThreatType.PROCESS_INJECTION,
        "severity": ThreatSeverity.HIGH,
        "mitre_id": "T1055.004",
        "confidence": 0.90,
    },
]


def get_pe_rules() -> List[PERule]:
    """获取所有PE规则的Rule格式列表"""
    rules = []

    # 转换DANGEROUS_PE_IMPORTS
    for api, (category, severity, mitre_id, description) in DANGEROUS_PE_IMPORTS.items():
        threat_type = _category_to_threat_type(category)
        rules.append(
            PERule(
                name=f"dangerous_api_{api.lower()}",
                description=description,
                threat_type=threat_type,
                severity=severity,
                mitre_id=mitre_id,
                patterns=[api],
                evidence_template=f"Import: {api}",
            )
        )

    # 转换SUSPICIOUS_DLLS
    for dll, (severity, mitre_id, description) in SUSPICIOUS_DLLS.items():
        rules.append(
            PERule(
                name=f"suspicious_dll_{dll.lower().replace('.', '_')}",
                description=description,
                threat_type=ThreatType.SUSPICIOUS_BEHAVIOR,
                severity=severity,
                mitre_id=mitre_id,
                patterns=[dll],
                evidence_template=f"DLL: {dll}",
            )
        )

    # 转换PE_ANTI_DEBUG_PATTERNS
    for pattern in PE_ANTI_DEBUG_PATTERNS:
        rules.append(
            PERule(
                name=pattern["name"],
                description=pattern["description"],
                threat_type=pattern["threat_type"],
                severity=pattern["severity"],
                mitre_id=pattern["mitre_id"],
                patterns=[pattern["pattern"]],
                evidence_template=f"Anti-debug: {pattern['name']}",
            )
        )

    # 转换PE_SANDBOX_PATTERNS
    for pattern in PE_SANDBOX_PATTERNS:
        rules.append(
            PERule(
                name=pattern["name"],
                description=pattern["description"],
                threat_type=pattern["threat_type"],
                severity=pattern["severity"],
                mitre_id=pattern["mitre_id"],
                patterns=[pattern["pattern"]],
                evidence_template=f"Anti-sandbox: {pattern['name']}",
            )
        )

    return rules


def _category_to_threat_type(category: str) -> ThreatType:
    """将类别字符串转换为ThreatType"""
    mapping = {
        "process_injection": ThreatType.PROCESS_INJECTION,
        "credential_theft": ThreatType.CREDENTIAL_THEFT,
        "registry_persistence": ThreatType.REGISTRY_PERSISTENCE,
        "persistence": ThreatType.BACKDOOR,
        "anti_analysis": ThreatType.ANTI_ANALYSIS,
        "network_communication": ThreatType.NETWORK_ATTACK,
    }
    return mapping.get(category, ThreatType.SUSPICIOUS_BEHAVIOR)
