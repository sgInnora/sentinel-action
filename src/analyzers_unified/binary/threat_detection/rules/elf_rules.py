#!/usr/bin/env python3

"""
ELF (Linux/Android) 特定威胁规则

从 elf_threat_analyzer.py 迁移到统一规则引擎。
规则格式与 RuleEngine 兼容。

作者: Claude
日期: 2026-02-13
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from ..threat_types import ThreatSeverity, ThreatType


@dataclass
class ELFRule:
    """ELF威胁规则数据类"""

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
    "ptrace": ("process_injection", ThreatSeverity.CRITICAL, "T1055", "Process tracing/debugging"),
    "process_vm_writev": (
        "process_injection",
        ThreatSeverity.CRITICAL,
        "T1055",
        "Write to remote process memory",
    ),
    "process_vm_readv": (
        "process_injection",
        ThreatSeverity.HIGH,
        "T1055",
        "Read from remote process memory",
    ),
    "mprotect": ("memory_manipulation", ThreatSeverity.HIGH, "T1055", "Memory protection change"),
    # 动态链接器劫持
    "dlopen": ("dynamic_loading", ThreatSeverity.MEDIUM, "T1574", "Dynamic library loading"),
    "dlsym": ("dynamic_loading", ThreatSeverity.MEDIUM, "T1574", "Symbol resolution"),
    "dladdr": ("dynamic_loading", ThreatSeverity.LOW, "T1574", "Symbol address lookup"),
    # 凭据窃取
    "getspnam": ("credential_theft", ThreatSeverity.HIGH, "T1003", "Shadow password access"),
    "getpwnam": ("credential_theft", ThreatSeverity.MEDIUM, "T1003", "Password entry access"),
    "pam_start": ("credential_theft", ThreatSeverity.HIGH, "T1003", "PAM authentication"),
    "crypt": ("credential_theft", ThreatSeverity.MEDIUM, "T1003", "Password hashing"),
    # 网络通信
    "socket": ("network_communication", ThreatSeverity.LOW, "T1071", "Socket creation"),
    "connect": ("network_communication", ThreatSeverity.MEDIUM, "T1071", "Network connection"),
    "bind": ("network_communication", ThreatSeverity.MEDIUM, "T1071", "Port binding"),
    "listen": ("network_communication", ThreatSeverity.MEDIUM, "T1071", "Connection listening"),
    # 权限操作
    "setuid": ("privilege_escalation", ThreatSeverity.HIGH, "T1548", "Set user ID"),
    "setgid": ("privilege_escalation", ThreatSeverity.HIGH, "T1548", "Set group ID"),
    "seteuid": ("privilege_escalation", ThreatSeverity.HIGH, "T1548", "Set effective user ID"),
    "chroot": ("privilege_escalation", ThreatSeverity.MEDIUM, "T1548", "Change root directory"),
    # 反分析
    "ptrace_scope_check": ("anti_analysis", ThreatSeverity.MEDIUM, "T1622", "Ptrace scope check"),
    "anti_debug_check": ("anti_analysis", ThreatSeverity.MEDIUM, "T1622", "Anti-debug check"),
}

# ============================================================================
# 反调试模式规则
# ============================================================================

ANTI_DEBUG_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "ptrace_traceme",
        "description": "ptrace(PTRACE_TRACEME) self-debugging detection",
        "pattern": r"ptrace.*PTRACE_TRACEME|ptrace\(0",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "proc_status_check",
        "description": "/proc/self/status TracerPid check",
        "pattern": r"/proc/self/status|TracerPid",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "breakpoint_detection",
        "description": "Software breakpoint detection (INT3)",
        "pattern": r"0xCC|INT3|int\s+3",
        "severity": ThreatSeverity.MEDIUM,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
    {
        "name": "timing_detection",
        "description": "Timing-based anti-debug detection",
        "pattern": r"rdtsc|clock_gettime|gettimeofday",
        "severity": ThreatSeverity.LOW,
        "threat_type": ThreatType.ANTI_ANALYSIS,
        "mitre_id": "T1622",
    },
]

# ============================================================================
# GOT/PLT Hooking 检测规则
# ============================================================================

GOT_PLT_HOOK_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "got_write",
        "description": "GOT entry write detection",
        "pattern": r"\.got.*write|mprotect.*PROT_WRITE.*\.got",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.GOT_HIJACKING,
        "mitre_id": "T1055",
    },
    {
        "name": "plt_hook",
        "description": "PLT hooking detection",
        "pattern": r"\.plt.*hook|PLT.*redirect",
        "severity": ThreatSeverity.HIGH,
        "threat_type": ThreatType.PLT_HOOKING,
        "mitre_id": "T1055",
    },
    {
        "name": "ld_preload",
        "description": "LD_PRELOAD abuse detection",
        "pattern": r"LD_PRELOAD|LD_LIBRARY_PATH",
        "severity": ThreatSeverity.CRITICAL,
        "threat_type": ThreatType.LD_PRELOAD_ABUSE,
        "mitre_id": "T1574.006",
    },
]

# ============================================================================
# ELF 特定组合行为规则
# ============================================================================

ELF_COMBINED_BEHAVIORS: List[Dict[str, Any]] = [
    {
        "name": "elf_injection_pattern",
        "description": "ELF injection: ptrace → process_vm_writev → dlopen",
        "symbols": ["ptrace", "process_vm_writev", "dlopen"],
        "threat_type": ThreatType.ELF_INJECTION,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1055",
        "confidence": 0.90,
    },
    {
        "name": "got_hijack_pattern",
        "description": "GOT hijacking: mprotect → GOT write",
        "symbols": ["mprotect", "dlsym", "glibc"],
        "threat_type": ThreatType.GOT_HIJACKING,
        "severity": ThreatSeverity.HIGH,
        "mitre_id": "T1055",
        "confidence": 0.85,
    },
    {
        "name": "privilege_escalation_pattern",
        "description": "Privilege escalation: setuid/setgid chain",
        "symbols": ["setuid", "setgid", "seteuid", "execve"],
        "threat_type": ThreatType.PRIVILEGE_ESCALATION,
        "severity": ThreatSeverity.CRITICAL,
        "mitre_id": "T1548",
        "confidence": 0.90,
    },
]

# ============================================================================
# 字符串模式规则
# ============================================================================

SUSPICIOUS_STRING_PATTERNS: Dict[str, re.Pattern] = {
    "url": re.compile(rb'https?://[^\s\x00]+"?', re.IGNORECASE),
    "ipv4": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "shell_cmd": re.compile(rb"(sh\s+-c|bash\s+-c|/bin/sh|/bin/bash)", re.IGNORECASE),
    "file_path": re.compile(rb"/(?:etc|var|tmp|home|root)/[^\s\x00]+"),
    "crypto_ref": re.compile(rb"(AES_|RSA_|MD5|SHA1|SHA256|EVP_|OpenSSL)", re.IGNORECASE),
    "credential": re.compile(
        rb"(password|passwd|pwd|secret|token|apikey|credential)", re.IGNORECASE
    ),
    "backdoor": re.compile(rb"(backdoor|shell|reverse|bind|connect)", re.IGNORECASE),
    "rootkit": re.compile(rb"(rootkit|hide|stealth|inject|hook)", re.IGNORECASE),
}


def get_elf_rules() -> List[ELFRule]:
    """获取所有ELF规则的Rule格式列表"""
    rules = []

    # 转换DANGEROUS_IMPORTS
    for symbol, (category, severity, mitre_id, description) in DANGEROUS_IMPORTS.items():
        threat_type = _category_to_threat_type(category)
        rules.append(
            ELFRule(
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
            ELFRule(
                name=pattern["name"],
                description=pattern["description"],
                threat_type=pattern["threat_type"],
                severity=pattern["severity"],
                mitre_id=pattern["mitre_id"],
                patterns=[pattern["pattern"]],
                evidence_template=f"Anti-debug: {pattern['name']}",
            )
        )

    # 转换GOT_PLT_HOOK_PATTERNS
    for pattern in GOT_PLT_HOOK_PATTERNS:
        rules.append(
            ELFRule(
                name=pattern["name"],
                description=pattern["description"],
                threat_type=pattern["threat_type"],
                severity=pattern["severity"],
                mitre_id=pattern["mitre_id"],
                patterns=[pattern["pattern"]],
                evidence_template=f"Hook: {pattern['name']}",
            )
        )

    return rules


def _category_to_threat_type(category: str) -> ThreatType:
    """将类别字符串转换为ThreatType"""
    mapping = {
        "process_injection": ThreatType.PROCESS_INJECTION,
        "memory_manipulation": ThreatType.CODE_INJECTION,
        "dynamic_loading": ThreatType.BACKDOOR,
        "credential_theft": ThreatType.CREDENTIAL_THEFT,
        "network_communication": ThreatType.NETWORK_ATTACK,
        "privilege_escalation": ThreatType.PRIVILEGE_ESCALATION,
        "anti_analysis": ThreatType.ANTI_ANALYSIS,
    }
    return mapping.get(category, ThreatType.SUSPICIOUS_BEHAVIOR)
