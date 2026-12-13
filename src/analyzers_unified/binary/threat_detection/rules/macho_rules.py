#!/usr/bin/env python3

"""
Mach-O (macOS/iOS) 特定威胁规则

从 macho_threat_analyzer.py 迁移到统一规则引擎。
规则格式与 RuleEngine 兼容。

作者: Claude
日期: 2026-02-13
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from ..threat_types import ThreatSeverity, ThreatType


@dataclass
class MachORule:
    """Mach-O威胁规则数据类"""

    name: str
    description: str
    threat_type: ThreatType
    severity: ThreatSeverity
    mitre_id: str = ""
    patterns: List[str] = field(default_factory=list)
    evidence_template: str = ""


# ============================================================================
# 危险导入符号规则
# ============================================================================

DANGEROUS_IMPORTS: Dict[str, Tuple[str, ThreatSeverity, str, str]] = {
    # 进程注入
    "task_for_pid": (
        "process_injection",
        ThreatSeverity.CRITICAL,
        "T1055",
        "Task port acquisition",
    ),
    "mach_vm_write": ("process_injection", ThreatSeverity.CRITICAL, "T1055", "Write to remote VM"),
    "mach_vm_read": ("process_injection", ThreatSeverity.HIGH, "T1055", "Read from remote VM"),
    "thread_create_running": (
        "process_injection",
        ThreatSeverity.CRITICAL,
        "T1055",
        "Thread creation in remote process",
    ),
    # Dylib注入
    "dlopen": ("dynamic_loading", ThreatSeverity.MEDIUM, "T1574", "Dynamic library loading"),
    "dlsym": ("dynamic_loading", ThreatSeverity.MEDIUM, "T1574", "Symbol resolution"),
    "dyld_insert_libraries": (
        "dynamic_loading",
        ThreatSeverity.CRITICAL,
        "T1574",
        "DYLD_INSERT_LIBRARIES injection",
    ),
    # 凭据窃取
    "SecKeychainItemCopyContent": (
        "credential_theft",
        ThreatSeverity.CRITICAL,
        "T1555.001",
        "Keychain item access",
    ),
    "SecKeychainItemDelete": (
        "credential_theft",
        ThreatSeverity.HIGH,
        "T1555.001",
        "Keychain item deletion",
    ),
    "SecKeychainItemModify": (
        "credential_theft",
        ThreatSeverity.HIGH,
        "T1555.001",
        "Keychain item modification",
    ),
    "SecItemCopyMatching": (
        "credential_theft",
        ThreatSeverity.HIGH,
        "T1555.001",
        "Keychain search",
    ),
    # 权限滥用
    "AuthorizationExecuteWithPrivileges": (
        "privilege_escalation",
        ThreatSeverity.CRITICAL,
        "T1548",
        "Privileged execution",
    ),
    "AuthorizationCopyRights": (
        "privilege_escalation",
        ThreatSeverity.MEDIUM,
        "T1548",
        "Rights acquisition",
    ),
    "setuid": ("privilege_escalation", ThreatSeverity.HIGH, "T1548", "Set user ID"),
    # 反分析
    "sysctl": ("anti_analysis", ThreatSeverity.MEDIUM, "T1622", "System information query"),
    "ptrace": ("anti_analysis", ThreatSeverity.HIGH, "T1622", "Process tracing"),
    "task_info": ("anti_analysis", ThreatSeverity.MEDIUM, "T1622", "Task information query"),
}

# ============================================================================
# 反调试模式规则
# ============================================================================

ANTI_DEBUG_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "ptrace_deny_attach",
        "description": "ptrace(PT_DENY_ATTACH) anti-debugging",
        "pattern": r"ptrace.*PT_DENY_ATTACH|ptrace\(31",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "sysctl_debug_check",
        "description": "sysctl P_TRACED flag check",
        "pattern": r"sysctl.*P_TRACED|kinfo_proc",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "task_for_pid_check",
        "description": "task_for_pid self-check",
        "pattern": r"task_for_pid.*getpid|task_for_pid.*0",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "amfi_check",
        "description": "AMFI (Apple Mobile File Integrity) check",
        "pattern": r"amfi|csops|CS_|CODESIGN",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
]

# ============================================================================
# 越狱检测模式规则
# ============================================================================

JAILBREAK_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "cydia_substrate",
        "description": "Cydia Substrate detection",
        "pattern": r"Cydia|Substrate|MobileSubstrate",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.SUSPICIOUS_BEHAVIOR,
        "mitre_id": "",
    },
    {
        "name": "jailbreak_paths",
        "description": "Jailbreak file paths",
        "pattern": r"/Applications/Cydia|/Library/MobileSubstrate|/var/lib/cydia",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.SUSPICIOUS_BEHAVIOR,
        "mitre_id": "",
    },
    {
        "name": "ssh_detection",
        "description": "SSH presence detection",
        "pattern": r"/usr/sbin/sshd|/usr/bin/ssh|dropbear",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.BACKDOOR,
        "mitre_id": "T1021.004",
    },
    {
        "name": "apt_get_detection",
        "description": "APT package manager detection",
        "pattern": r"apt-get|dpkg|cydia",
        "severity": ThreatSeverity.LOW,
        "threat_type": ThreatType.SUSPICIOUS_BEHAVIOR,
        "mitre_id": "",
    },
]

# ============================================================================
# Mach-O 特定组合行为规则
# ============================================================================

MACHO_COMBINED_BEHAVIORS: List[Dict[str, Any]] = [
    {
        "name": "dylib_injection_pattern",
        "description": "Dylib injection: dlopen + DYLD_INSERT_LIBRARIES",
        "symbols": ["dlopen", "_dyld_insert_libraries", "dlsym"],
        "threat_type": ThreatType.DYLIB_INJECTION,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1055.001",
        "confidence": 0.90,
    },
    {
        "name": "keychain_access_pattern",
        "description": "Keychain credential theft",
        "symbols": ["SecKeychainItemCopyContent", "SecItemCopyMatching"],
        "threat_type": ThreatType.KEYCHAIN_ACCESS,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1555.001",
        "confidence": 0.90,
    },
    {
        "name": "entitlement_abuse_pattern",
        "description": "Entitlement abuse: task_for_pid",
        "symbols": ["task_for_pid", "mach_vm_write", "thread_create_running"],
        "threat_type": ThreatType.ENTITLEMENT_ABUSE,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1055",
        "confidence": 0.85,
    },
    {
        "name": "gatekeeper_bypass_pattern",
        "description": "Gatekeeper bypass: unsigned code execution",
        "symbols": ["AuthorizationExecuteWithPrivileges", "setuid", "chmod"],
        "threat_type": ThreatType.GATEKEEPER_BYPASS,
        "severity": ThreatSeverity.HIGH,
        "mitre_id": "T1548",
        "confidence": 0.80,
    },
]

# ============================================================================
# 字符串模式规则
# ============================================================================

SUSPICIOUS_STRING_PATTERNS: Dict[str, re.Pattern] = {
    "url": re.compile(rb'https?://[^\s\x00]+"?', re.IGNORECASE),
    "ipv4": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "shell_cmd": re.compile(rb"(sh\s+-c|bash\s+-c|/bin/sh|/bin/bash|zsh)", re.IGNORECASE),
    "keychain_query": re.compile(rb"(SecKeychain|SecItem|kSecClass)", re.IGNORECASE),
    "entitlement_abuse": re.compile(
        rb"(task_for_pid|get-task-allow|dynamic-codesigning)", re.IGNORECASE
    ),
    "crypto_ref": re.compile(rb"(CCCrypt|SecKeyEncrypt|SecKeyDecrypt|AES_|RSA_)", re.IGNORECASE),
}


def get_macho_rules() -> List[MachORule]:
    """获取所有Mach-O规则的Rule格式列表"""
    rules = []

    # 转换DANGEROUS_IMPORTS
    for symbol, (category, severity, mitre_id, description) in DANGEROUS_IMPORTS.items():
        threat_type = _category_to_threat_type(category)
        rules.append(
            MachORule(
                name=f"dangerous_import_{symbol}",
                description=description,
                threat_type=threat_type,
                severity=severity,
                mitre_id=mitre_id,
                patterns=[symbol],
                evidence_template=f"Import: {symbol}",
            )
        )

    # 转换ANTI_DEBUG_PATTERNS
    for pattern in ANTI_DEBUG_PATTERNS:
        rules.append(
            MachORule(
                name=pattern["name"],
                description=pattern["description"],
                threat_type=pattern["threat_type"],
                severity=pattern["severity"],
                mitre_id=pattern["mitre_id"],
                patterns=[pattern["pattern"]],
                evidence_template=f"Anti-debug: {pattern['name']}",
            )
        )

    # 转换JAILBREAK_PATTERNS
    for pattern in JAILBREAK_PATTERNS:
        rules.append(
            MachORule(
                name=pattern["name"],
                description=pattern["description"],
                threat_type=pattern["threat_type"],
                severity=pattern["severity"],
                mitre_id=pattern.get("mitre_id", ""),
                patterns=[pattern["pattern"]],
                evidence_template=f"Jailbreak: {pattern['name']}",
            )
        )

    return rules


def _category_to_threat_type(category: str) -> ThreatType:
    """将类别字符串转换为ThreatType"""
    mapping = {
        "process_injection": ThreatType.PROCESS_INJECTION,
        "dynamic_loading": ThreatType.DYLIB_INJECTION,
        "credential_theft": ThreatType.KEYCHAIN_ACCESS,
        "privilege_escalation": ThreatType.PRIVILEGE_ESCALATION,
        "anti_analysis": ThreatType.ANTI_ANALYSIS,
    }
    return mapping.get(category, ThreatType.SUSPICIOUS_BEHAVIOR)
