#!/usr/bin/env python3
"""
iOS Sandbox Escape Detector (S15: D18 iOS沙箱逃逸检测)

纯Python实现的iOS/macOS沙箱逃逸尝试检测引擎。
从Mach-O二进制的符号、字符串、导入中检测潜在的沙箱突破手法。

支持:
- 危险系统调用检测 (fork, execve, posix_spawn, ptrace)
- 私有API使用检测 (sandbox_check, csops, task_for_pid)
- 越狱路径探测 (Cydia, /usr/sbin/sshd, /.installed_zydia)
- 内核级沙箱绕过 (mach_msg, IOKit, XPC滥用)
- 沙箱profile逃逸 (sandbox_extension_issue/consume)
- Dylib注入检测 (DYLD_INSERT_LIBRARIES, dlopen可疑路径)
- MITRE ATT&CK Mobile映射
- 综合风险评估
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Sandbox Escape Technique Categories
# ---------------------------------------------------------------------------


class EscapeTechnique(Enum):
    DANGEROUS_SYSCALL = "dangerous_syscall"
    PRIVATE_API = "private_api"
    JAILBREAK_PROBE = "jailbreak_probe"
    KERNEL_EXPLOIT = "kernel_exploit"
    SANDBOX_EXTENSION = "sandbox_extension"
    DYLIB_INJECTION = "dylib_injection"
    IPC_ABUSE = "ipc_abuse"
    ENTITLEMENT_ABUSE = "entitlement_abuse"
    FILE_SYSTEM_ESCAPE = "file_system_escape"


class RiskLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ---------------------------------------------------------------------------
# Detection Signatures
# ---------------------------------------------------------------------------

DANGEROUS_SYSCALLS: Dict[str, tuple] = {
    "fork": (RiskLevel.CRITICAL, "Process forking (sandbox violation)", "T1059"),
    "execve": (RiskLevel.CRITICAL, "Code execution via execve", "T1059"),
    "posix_spawn": (RiskLevel.HIGH, "Process spawning", "T1059"),
    "posix_spawnp": (RiskLevel.HIGH, "Process spawning (path search)", "T1059"),
    "system": (RiskLevel.CRITICAL, "Shell command execution", "T1059"),
    "popen": (RiskLevel.HIGH, "Pipe to shell command", "T1059"),
    "ptrace": (RiskLevel.HIGH, "Process tracing / anti-debug", "T1622"),
    "mount": (RiskLevel.HIGH, "Filesystem mount attempt", "T1005"),
    "unmount": (RiskLevel.MEDIUM, "Filesystem unmount", "T1005"),
    "reboot": (RiskLevel.CRITICAL, "System reboot attempt", "T1529"),
    "kill": (RiskLevel.MEDIUM, "Signal sending to other processes", "T1489"),
    "chroot": (RiskLevel.CRITICAL, "Change root directory", "T1211"),
    "setuid": (RiskLevel.HIGH, "Set user ID", "T1548"),
    "setgid": (RiskLevel.HIGH, "Set group ID", "T1548"),
    "chmod": (RiskLevel.MEDIUM, "Permission change", "T1222"),
    "chown": (RiskLevel.MEDIUM, "Ownership change", "T1222"),
}

PRIVATE_APIS: Dict[str, tuple] = {
    "sandbox_check": (RiskLevel.HIGH, "Sandbox status check"),
    "sandbox_extension_issue": (RiskLevel.CRITICAL, "Sandbox extension issuing"),
    "sandbox_extension_consume": (RiskLevel.HIGH, "Sandbox extension consuming"),
    "sandbox_apply": (RiskLevel.HIGH, "Sandbox profile application"),
    "sandbox_free_error": (RiskLevel.LOW, "Sandbox error freeing"),
    "csops": (RiskLevel.HIGH, "Code signing operation query"),
    "csops_audittoken": (RiskLevel.HIGH, "Code signing audit token query"),
    "task_for_pid": (RiskLevel.CRITICAL, "Task port for other process"),
    "processor_set_tasks": (RiskLevel.CRITICAL, "Enumerate all tasks"),
    "host_get_special_port": (RiskLevel.HIGH, "Get host special port"),
    "_dyld_register_func_for_add_image": (RiskLevel.MEDIUM, "Dyld image callback"),
    "NSGetExecutablePath": (RiskLevel.LOW, "Get executable path"),
    "IOServiceGetMatchingServices": (RiskLevel.HIGH, "IOKit service enumeration"),
    "IOServiceOpen": (RiskLevel.HIGH, "IOKit service access"),
    "IOConnectCallMethod": (RiskLevel.HIGH, "IOKit method invocation"),
}

JAILBREAK_PATHS: List[str] = [
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
    "/etc/apt",
    "/private/var/lib/apt",
    "/private/var/stash",
    "/private/var/mobile/Library/SBSettings",
    "/Library/MobileSubstrate",
    "/usr/libexec/cydia",
    "/.installed_zydia",
    "/usr/bin/cycript",
    "/usr/local/bin/cycript",
    "/usr/lib/libcycript.dylib",
    "/var/cache/apt",
    "/var/lib/cydia",
    "/var/log/syslog",
    "/bin/bash",
    "/bin/sh",
    "/usr/sbin/frida-server",
    "/usr/bin/ldid",
    "/etc/apt/sources.list.d/electra.list",
    "/etc/apt/sources.list.d/sileo.sources",
    "/.bootstrapped_electra",
    "/usr/lib/libjailbreak.dylib",
    "/jb/lzma",
    "/usr/bin/dpkg",
    "/usr/bin/apt",
]

JAILBREAK_URL_SCHEMES: List[str] = [
    "cydia://",
    "sileo://",
    "zbra://",
    "filza://",
    "activator://",
]

SUSPICIOUS_DYLIBS: List[str] = [
    "MobileSubstrate",
    "CydiaSubstrate",
    "SubstrateLoader",
    "SubstrateInserter",
    "libhooker",
    "substitute",
    "TweakInject",
    "SSLKillSwitch",
    "FridaGadget",
    "frida-agent",
    "cycript",
    "libReveal",
    "RevealServer",
]

IPC_ABUSE_PATTERNS: List[tuple] = [
    (r"mach_msg\b", RiskLevel.MEDIUM, "Mach IPC message sending"),
    (r"xpc_connection_create\b", RiskLevel.LOW, "XPC connection creation"),
    (r"xpc_connection_send_message\b", RiskLevel.LOW, "XPC message sending"),
    (r"bootstrap_look_up\b", RiskLevel.MEDIUM, "Bootstrap port lookup"),
    (r"mach_port_allocate\b", RiskLevel.MEDIUM, "Mach port allocation"),
    (r"mach_vm_allocate\b", RiskLevel.HIGH, "VM memory allocation"),
    (r"mach_vm_protect\b", RiskLevel.HIGH, "VM memory protection change"),
    (r"mach_vm_write\b", RiskLevel.CRITICAL, "VM memory writing"),
    (r"mach_vm_remap\b", RiskLevel.HIGH, "VM memory remapping"),
]

MITRE_MOBILE_MAPPING: Dict[str, str] = {
    "T1059": "Command and Scripting Interpreter",
    "T1622": "Debugger Evasion",
    "T1005": "Data from Local System",
    "T1529": "System Shutdown/Reboot",
    "T1489": "Service Stop",
    "T1211": "Exploitation for Defense Evasion",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1222": "File and Directory Permissions Modification",
    "T1406": "Obfuscated Files or Information",
    "T1407": "Download New Code at Runtime",
    "T1398": "Boot or Logon Initialization Scripts",
    "T1404": "Exploitation for Privilege Escalation",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class EscapeIndicator:
    """沙箱逃逸指示器。"""

    technique: EscapeTechnique
    risk_level: RiskLevel
    description: str
    evidence: str
    mitre_id: str = ""


@dataclass
class SandboxEscapeResult:
    """沙箱逃逸检测结果。"""

    indicators: List[EscapeIndicator] = field(default_factory=list)
    jailbreak_paths_found: List[str] = field(default_factory=list)
    dangerous_imports: List[str] = field(default_factory=list)
    suspicious_dylibs: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_summary: str = ""
    technique_stats: Dict[str, int] = field(default_factory=dict)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Sandbox Escape Detector
# ---------------------------------------------------------------------------


class SandboxEscapeDetector:
    """iOS/macOS 沙箱逃逸尝试检测引擎。"""

    def detect(
        self,
        imports: Optional[List[str]] = None,
        symbols: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        dylibs: Optional[List[str]] = None,
        entitlements: Optional[Dict[str, Any]] = None,
    ) -> SandboxEscapeResult:
        """检测沙箱逃逸尝试。

        Args:
            imports: 导入函数名列表
            symbols: 符号名列表
            strings: 字符串列表
            dylibs: 加载的动态库列表
            entitlements: 权限字典
        """
        result = SandboxEscapeResult()

        all_names = set(imports or []) | set(symbols or [])
        all_strings = strings or []

        # 1. Dangerous syscalls
        self._check_syscalls(all_names, result)

        # 2. Private API usage
        self._check_private_apis(all_names, result)

        # 3. Jailbreak probing
        self._check_jailbreak_probes(all_strings, result)

        # 4. IPC abuse patterns
        self._check_ipc_abuse(all_names, all_strings, result)

        # 5. Suspicious dylib loading
        self._check_dylib_injection(dylibs or [], all_strings, result)

        # 6. File system escape
        self._check_filesystem_escape(all_strings, result)

        # 7. Entitlement abuse
        if entitlements:
            self._check_entitlement_abuse(entitlements, result)

        # 8. Calculate stats and risk
        self._calculate_stats(result)
        self._assess_risk(result)

        return result

    def get_summary(self, result: SandboxEscapeResult) -> Dict[str, Any]:
        """获取检测摘要。"""
        return {
            "indicator_count": len(result.indicators),
            "jailbreak_paths_found": len(result.jailbreak_paths_found),
            "dangerous_imports": result.dangerous_imports,
            "suspicious_dylibs": result.suspicious_dylibs,
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
            "technique_stats": dict(result.technique_stats),
            "mitre_techniques": dict(result.mitre_techniques),
            "top_indicators": [
                {
                    "technique": i.technique.value,
                    "risk": i.risk_level.value,
                    "description": i.description,
                    "evidence": i.evidence,
                }
                for i in sorted(
                    result.indicators,
                    key=lambda x: list(RiskLevel).index(x.risk_level),
                )[:10]
            ],
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: Dangerous syscall detection
    # -----------------------------------------------------------------------

    def _check_syscalls(self, names: Set[str], result: SandboxEscapeResult) -> None:
        for name in names:
            clean = name.lstrip("_")
            if clean in DANGEROUS_SYSCALLS:
                risk, desc, mitre = DANGEROUS_SYSCALLS[clean]
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.DANGEROUS_SYSCALL,
                        risk_level=risk,
                        description=desc,
                        evidence=f"Import/symbol: {name}",
                        mitre_id=mitre,
                    )
                )
                result.dangerous_imports.append(name)
                if mitre:
                    result.mitre_techniques[mitre] = MITRE_MOBILE_MAPPING.get(mitre, "")

    # -----------------------------------------------------------------------
    # Internal: Private API detection
    # -----------------------------------------------------------------------

    def _check_private_apis(self, names: Set[str], result: SandboxEscapeResult) -> None:
        for name in names:
            clean = name.lstrip("_")
            if clean in PRIVATE_APIS:
                risk, desc = PRIVATE_APIS[clean]
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.PRIVATE_API,
                        risk_level=risk,
                        description=desc,
                        evidence=f"Private API: {name}",
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Jailbreak probe detection
    # -----------------------------------------------------------------------

    def _check_jailbreak_probes(self, strings: List[str], result: SandboxEscapeResult) -> None:
        all_text = "\n".join(strings)

        # Check for jailbreak paths
        for path in JAILBREAK_PATHS:
            if path in all_text:
                result.jailbreak_paths_found.append(path)
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.JAILBREAK_PROBE,
                        risk_level=RiskLevel.HIGH,
                        description=f"Jailbreak path reference: {path}",
                        evidence=f"String: {path}",
                    )
                )

        # Check for URL schemes
        for scheme in JAILBREAK_URL_SCHEMES:
            if scheme in all_text:
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.JAILBREAK_PROBE,
                        risk_level=RiskLevel.MEDIUM,
                        description=f"Jailbreak URL scheme: {scheme}",
                        evidence=f"String: {scheme}",
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: IPC abuse detection
    # -----------------------------------------------------------------------

    def _check_ipc_abuse(
        self, names: Set[str], strings: List[str], result: SandboxEscapeResult
    ) -> None:
        combined = " ".join(names) + " " + " ".join(strings)
        for pattern, risk, desc in IPC_ABUSE_PATTERNS:
            if re.search(pattern, combined):
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.IPC_ABUSE,
                        risk_level=risk,
                        description=desc,
                        evidence=f"Pattern match: {pattern}",
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Dylib injection detection
    # -----------------------------------------------------------------------

    def _check_dylib_injection(
        self, dylibs: List[str], strings: List[str], result: SandboxEscapeResult
    ) -> None:
        all_text = "\n".join(dylibs + strings)

        for sus_dylib in SUSPICIOUS_DYLIBS:
            if sus_dylib in all_text:
                result.suspicious_dylibs.append(sus_dylib)
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.DYLIB_INJECTION,
                        risk_level=RiskLevel.HIGH,
                        description=f"Suspicious dylib reference: {sus_dylib}",
                        evidence=f"Dylib/string: {sus_dylib}",
                        mitre_id="T1407",
                    )
                )
                result.mitre_techniques["T1407"] = MITRE_MOBILE_MAPPING.get("T1407", "")

        # DYLD_INSERT_LIBRARIES check
        if "DYLD_INSERT_LIBRARIES" in all_text:
            result.indicators.append(
                EscapeIndicator(
                    technique=EscapeTechnique.DYLIB_INJECTION,
                    risk_level=RiskLevel.CRITICAL,
                    description="DYLD_INSERT_LIBRARIES environment variable reference",
                    evidence="String: DYLD_INSERT_LIBRARIES",
                    mitre_id="T1574",
                )
            )

    # -----------------------------------------------------------------------
    # Internal: File system escape detection
    # -----------------------------------------------------------------------

    def _check_filesystem_escape(self, strings: List[str], result: SandboxEscapeResult) -> None:
        all_text = "\n".join(strings)

        # Suspicious file access outside sandbox
        escape_patterns = [
            (r"/private/var/(?!mobile/Containers)", RiskLevel.HIGH, "Access outside app container"),
            (r"/var/root\b", RiskLevel.CRITICAL, "Access to root home directory"),
            (r"/System/Library/Frameworks/IOKit", RiskLevel.MEDIUM, "IOKit framework reference"),
            (r"/dev/kmem\b", RiskLevel.CRITICAL, "Kernel memory device access"),
            (r"/dev/mem\b", RiskLevel.CRITICAL, "Physical memory device access"),
            (r"/usr/lib/system/", RiskLevel.LOW, "System library reference"),
        ]

        for pattern, risk, desc in escape_patterns:
            if re.search(pattern, all_text):
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.FILE_SYSTEM_ESCAPE,
                        risk_level=risk,
                        description=desc,
                        evidence=f"Pattern: {pattern}",
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Entitlement abuse detection
    # -----------------------------------------------------------------------

    def _check_entitlement_abuse(
        self, entitlements: Dict[str, Any], result: SandboxEscapeResult
    ) -> None:
        dangerous = {
            "com.apple.private.security.no-sandbox": (RiskLevel.CRITICAL, "Sandbox disabled"),
            "com.apple.private.skip-library-validation": (
                RiskLevel.HIGH,
                "Library validation skipped",
            ),
            "com.apple.system-task-ports": (RiskLevel.CRITICAL, "System task port access"),
            "platform-application": (RiskLevel.HIGH, "Platform application entitlement"),
            "com.apple.security.cs.allow-unsigned-executable-memory": (
                RiskLevel.HIGH,
                "Unsigned executable memory allowed",
            ),
            "com.apple.security.cs.disable-executable-page-protection": (
                RiskLevel.CRITICAL,
                "Executable page protection disabled",
            ),
            "com.apple.security.get-task-allow": (RiskLevel.MEDIUM, "Debugging allowed"),
        }

        for key, value in entitlements.items():
            if key in dangerous and value:
                risk, desc = dangerous[key]
                result.indicators.append(
                    EscapeIndicator(
                        technique=EscapeTechnique.ENTITLEMENT_ABUSE,
                        risk_level=risk,
                        description=desc,
                        evidence=f"Entitlement: {key}",
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Statistics
    # -----------------------------------------------------------------------

    def _calculate_stats(self, result: SandboxEscapeResult) -> None:
        stats: Dict[str, int] = {}
        for indicator in result.indicators:
            key = indicator.technique.value
            stats[key] = stats.get(key, 0) + 1
        result.technique_stats = stats

    # -----------------------------------------------------------------------
    # Internal: Risk assessment
    # -----------------------------------------------------------------------

    def _assess_risk(self, result: SandboxEscapeResult) -> None:
        score = 0.0
        risk_weights = {
            RiskLevel.CRITICAL: 3.0,
            RiskLevel.HIGH: 2.0,
            RiskLevel.MEDIUM: 1.0,
            RiskLevel.LOW: 0.3,
            RiskLevel.INFO: 0.1,
        }

        for indicator in result.indicators:
            score += risk_weights.get(indicator.risk_level, 0.5)

        result.risk_score = min(score, 10.0)

        if score >= 8.0:
            result.risk_summary = "CRITICAL: Multiple sandbox escape indicators detected"
        elif score >= 5.0:
            result.risk_summary = "HIGH: Significant sandbox escape risk"
        elif score >= 3.0:
            result.risk_summary = "MEDIUM: Some suspicious sandbox-related activity"
        elif score >= 1.0:
            result.risk_summary = "LOW: Minor sandbox-related observations"
        else:
            result.risk_summary = "CLEAN: No sandbox escape indicators detected"
