#!/usr/bin/env python3
"""
macOS Activity Monitor Analyzer (S16: D28 Activity Monitor)

纯Python实现的macOS活动监控行为分析引擎。
从Mach-O二进制的符号和字符串中检测进程监控、系统探测和反安全工具行为。

支持:
- 进程枚举检测 (proc_listallpids, sysctl KERN_PROC)
- 系统信息收集 (host_info, sysctl hw, IOKit查询)
- 安全工具探测 (Activity Monitor, Console, tcpdump, dtrace)
- 进程注入/操控 (task_for_pid, mach_vm_write)
- 网络监控行为 (pcap, BPF, nettop)
- 日志/审计访问 (OSLog, ASL, BSM audit)
- MITRE ATT&CK映射
- 综合风险评估
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import Severity


# ---------------------------------------------------------------------------
# Monitoring Behavior Categories
# ---------------------------------------------------------------------------


class MonitorBehavior(Enum):
    PROCESS_ENUMERATION = "process_enumeration"
    SYSTEM_INFO_COLLECTION = "system_info_collection"
    SECURITY_TOOL_DETECTION = "security_tool_detection"
    PROCESS_MANIPULATION = "process_manipulation"
    NETWORK_MONITORING = "network_monitoring"
    LOG_ACCESS = "log_access"
    KEYLOGGING = "keylogging"
    SCREEN_CAPTURE = "screen_capture"
    PERSISTENCE = "persistence"


# ---------------------------------------------------------------------------
# Detection Signatures
# ---------------------------------------------------------------------------

PROCESS_ENUM_APIS: Dict[str, tuple] = {
    "proc_listallpids": (Severity.HIGH, "List all process IDs", "T1057"),
    "proc_pidinfo": (Severity.MEDIUM, "Query process info by PID", "T1057"),
    "proc_pidpath": (Severity.MEDIUM, "Get process executable path", "T1057"),
    "proc_name": (Severity.LOW, "Get process name", "T1057"),
    "proc_listpids": (Severity.MEDIUM, "List processes by type", "T1057"),
    "sysctl": (Severity.LOW, "System control query", "T1082"),
    "sysctlbyname": (Severity.LOW, "System control query by name", "T1082"),
}

SYSTEM_INFO_APIS: Dict[str, tuple] = {
    "host_info": (Severity.LOW, "Host info query", "T1082"),
    "host_statistics": (Severity.LOW, "Host statistics", "T1082"),
    "host_processor_info": (Severity.MEDIUM, "CPU info enumeration", "T1082"),
    "gestalt": (Severity.LOW, "Gestalt system info", "T1082"),
    "uname": (Severity.LOW, "System name info", "T1082"),
    "getifaddrs": (Severity.MEDIUM, "Network interface enumeration", "T1016"),
    "SCDynamicStoreCopyValue": (Severity.MEDIUM, "System configuration query", "T1082"),
    "IORegistryEntryCreateCFProperties": (Severity.MEDIUM, "IOKit registry query", "T1082"),
    "CGDisplayBounds": (Severity.LOW, "Display info query", "T1082"),
}

# Security tools that malware may try to detect and evade
SECURITY_TOOLS: Dict[str, str] = {
    "Activity Monitor": "macOS system monitor",
    "Console": "macOS log viewer",
    "tcpdump": "Packet capture tool",
    "dtrace": "Dynamic tracing",
    "fs_usage": "File system usage monitor",
    "lsof": "List open files",
    "netstat": "Network statistics",
    "nettop": "Network traffic monitor",
    "Wireshark": "Network protocol analyzer",
    "Little Snitch": "Outbound firewall",
    "LuLu": "Open-source firewall",
    "BlockBlock": "Persistence monitor",
    "KnockKnock": "Persistence scanner",
    "OverSight": "Mic/camera monitor",
    "ProcessMonitor": "Process activity monitor",
    "FileMonitor": "File activity monitor",
    "ClamXAV": "Antivirus scanner",
    "MalwareBytes": "Malware scanner",
    "SentinelOne": "EDR agent",
    "CrowdStrike": "EDR agent",
    "Carbon Black": "EDR agent",
}

PROCESS_MANIPULATION_APIS: Dict[str, tuple] = {
    "task_for_pid": (Severity.CRITICAL, "Get task port of another process", "T1055"),
    "mach_vm_write": (Severity.CRITICAL, "Write to another process memory", "T1055"),
    "mach_vm_read": (Severity.HIGH, "Read another process memory", "T1055"),
    "mach_vm_protect": (Severity.HIGH, "Change memory protection", "T1055"),
    "processor_set_tasks": (Severity.CRITICAL, "Enumerate all task ports", "T1057"),
    "thread_create_running": (Severity.CRITICAL, "Create thread in task", "T1055"),
}

NETWORK_MONITOR_APIS: Dict[str, tuple] = {
    "pcap_open_live": (Severity.HIGH, "Packet capture", "T1040"),
    "pcap_create": (Severity.HIGH, "Create packet capture handle", "T1040"),
    "bpf": (Severity.HIGH, "Berkeley Packet Filter", "T1040"),
    "nw_connection_create": (Severity.LOW, "Network connection creation", "T1071"),
    "CFSocketCreate": (Severity.LOW, "Raw socket creation", "T1071"),
    "getaddrinfo": (Severity.INFO, "DNS resolution", "T1071"),
}

LOG_ACCESS_PATTERNS: List[tuple] = [
    (r"\bOSLog\b", Severity.LOW, "Unified logging access"),
    (r"\bos_log\b", Severity.LOW, "OS log API usage"),
    (r"\basl_\w+", Severity.MEDIUM, "Apple System Logger access"),
    (r"/var/log/", Severity.MEDIUM, "System log directory access"),
    (r"/var/audit/", Severity.HIGH, "BSM audit log access"),
    (r"audit_token", Severity.MEDIUM, "Audit token usage"),
]

KEYLOG_PATTERNS: List[tuple] = [
    (r"CGEventTapCreate", Severity.CRITICAL, "Event tap creation (potential keylogger)"),
    (r"CGEventTapEnable", Severity.HIGH, "Event tap enabling"),
    (r"kCGEventKeyDown", Severity.CRITICAL, "Key down event capture"),
    (r"kCGEventKeyUp", Severity.HIGH, "Key up event capture"),
    (r"IOHIDManagerCreate", Severity.HIGH, "HID manager (input device access)"),
    (r"IOHIDDeviceRegisterInputValueCallback", Severity.CRITICAL, "HID input callback"),
    (r"NSEvent\.addGlobalMonitorForEvents", Severity.HIGH, "Global event monitoring"),
]

SCREEN_CAPTURE_PATTERNS: List[tuple] = [
    (r"CGWindowListCreateImage", Severity.HIGH, "Window screenshot capture"),
    (r"CGDisplayCreateImage", Severity.HIGH, "Display screenshot capture"),
    (r"CGWindowListCopyWindowInfo", Severity.MEDIUM, "Window list enumeration"),
    (r"AVCaptureScreenInput", Severity.HIGH, "Screen recording input"),
    (r"CGDisplayStream", Severity.HIGH, "Display stream capture"),
]

PERSISTENCE_PATTERNS: List[tuple] = [
    (r"SMJobBless", Severity.HIGH, "Privileged helper tool installation"),
    (r"SMLoginItemSetEnabled", Severity.MEDIUM, "Login item registration"),
    (r"LSSharedFileListInsertItemURL", Severity.MEDIUM, "Login item insertion"),
    (r"LaunchAgent", Severity.MEDIUM, "LaunchAgent reference"),
    (r"LaunchDaemon", Severity.HIGH, "LaunchDaemon reference"),
    (r"com\.apple\.loginwindow", Severity.MEDIUM, "Login window hook reference"),
    (r"/Library/StartupItems", Severity.HIGH, "Startup item reference"),
]

MITRE_MAPPING: Dict[str, str] = {
    "T1057": "Process Discovery",
    "T1082": "System Information Discovery",
    "T1016": "System Network Configuration Discovery",
    "T1055": "Process Injection",
    "T1040": "Network Sniffing",
    "T1071": "Application Layer Protocol",
    "T1056": "Input Capture",
    "T1113": "Screen Capture",
    "T1543": "Create or Modify System Process",
    "T1547": "Boot or Logon Autostart Execution",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class MonitorIndicator:
    """监控行为指示器。"""

    behavior: MonitorBehavior
    severity: Severity
    description: str
    evidence: str
    mitre_id: str = ""


@dataclass
class ActivityMonitorResult:
    """活动监控分析结果。"""

    indicators: List[MonitorIndicator] = field(default_factory=list)
    security_tools_probed: List[str] = field(default_factory=list)
    process_apis_used: List[str] = field(default_factory=list)
    behavior_stats: Dict[str, int] = field(default_factory=dict)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_summary: str = ""
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Activity Monitor Analyzer
# ---------------------------------------------------------------------------


class ActivityMonitorAnalyzer:
    """macOS 活动监控行为分析引擎。"""

    def analyze(
        self,
        imports: Optional[List[str]] = None,
        symbols: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
    ) -> ActivityMonitorResult:
        """分析活动监控行为。

        Args:
            imports: 导入函数名列表
            symbols: 符号名列表
            strings: 字符串列表
        """
        result = ActivityMonitorResult()

        all_names = set(imports or []) | set(symbols or [])
        all_strings = strings or []
        combined_text = " ".join(all_names) + " " + " ".join(all_strings)

        # 1. Process enumeration APIs
        self._check_process_enum(all_names, result)

        # 2. System info collection
        self._check_system_info(all_names, result)

        # 3. Security tool detection
        self._check_security_tool_detection(all_strings, result)

        # 4. Process manipulation
        self._check_process_manipulation(all_names, result)

        # 5. Network monitoring
        self._check_network_monitoring(all_names, result)

        # 6. Log/audit access
        self._check_log_access(combined_text, result)

        # 7. Keylogging
        self._check_keylogging(combined_text, result)

        # 8. Screen capture
        self._check_screen_capture(combined_text, result)

        # 9. Persistence
        self._check_persistence(combined_text, result)

        # 10. Calculate stats and risk
        self._calculate_stats(result)
        self._assess_risk(result)

        return result

    def get_summary(self, result: ActivityMonitorResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "indicator_count": len(result.indicators),
            "security_tools_probed": result.security_tools_probed,
            "process_apis_used": result.process_apis_used,
            "behavior_stats": dict(result.behavior_stats),
            "mitre_techniques": dict(result.mitre_techniques),
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
            "top_indicators": [
                {
                    "behavior": i.behavior.value,
                    "severity": i.severity.value,
                    "description": i.description,
                }
                for i in sorted(
                    result.indicators,
                    key=lambda x: list(Severity).index(x.severity),
                )[:10]
            ],
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal checks
    # -----------------------------------------------------------------------

    def _check_api_dict(
        self,
        names: Set[str],
        api_dict: Dict[str, tuple],
        behavior: MonitorBehavior,
        result: ActivityMonitorResult,
    ) -> None:
        """Generic API dictionary check."""
        for name in names:
            clean = name.lstrip("_")
            if clean in api_dict:
                entry = api_dict[clean]
                sev, desc = entry[0], entry[1]
                mitre = entry[2] if len(entry) > 2 else ""
                result.indicators.append(
                    MonitorIndicator(
                        behavior=behavior,
                        severity=sev,
                        description=desc,
                        evidence=f"API: {name}",
                        mitre_id=mitre,
                    )
                )
                result.process_apis_used.append(name)
                if mitre:
                    result.mitre_techniques[mitre] = MITRE_MAPPING.get(mitre, "")

    def _check_process_enum(self, names: Set[str], result: ActivityMonitorResult) -> None:
        self._check_api_dict(names, PROCESS_ENUM_APIS, MonitorBehavior.PROCESS_ENUMERATION, result)

    def _check_system_info(self, names: Set[str], result: ActivityMonitorResult) -> None:
        self._check_api_dict(
            names, SYSTEM_INFO_APIS, MonitorBehavior.SYSTEM_INFO_COLLECTION, result
        )

    def _check_process_manipulation(self, names: Set[str], result: ActivityMonitorResult) -> None:
        self._check_api_dict(
            names, PROCESS_MANIPULATION_APIS, MonitorBehavior.PROCESS_MANIPULATION, result
        )

    def _check_network_monitoring(self, names: Set[str], result: ActivityMonitorResult) -> None:
        self._check_api_dict(
            names, NETWORK_MONITOR_APIS, MonitorBehavior.NETWORK_MONITORING, result
        )

    def _check_security_tool_detection(
        self, strings: List[str], result: ActivityMonitorResult
    ) -> None:
        all_text = " ".join(strings)
        for tool_name, desc in SECURITY_TOOLS.items():
            if tool_name in all_text:
                result.security_tools_probed.append(tool_name)
                result.indicators.append(
                    MonitorIndicator(
                        behavior=MonitorBehavior.SECURITY_TOOL_DETECTION,
                        severity=Severity.HIGH,
                        description=f"Security tool detection: {tool_name} ({desc})",
                        evidence=f"String: {tool_name}",
                    )
                )

    def _check_pattern_list(
        self,
        text: str,
        patterns: List[tuple],
        behavior: MonitorBehavior,
        result: ActivityMonitorResult,
    ) -> None:
        """Generic pattern list check."""
        for pattern, sev, desc in patterns:
            if re.search(pattern, text):
                result.indicators.append(
                    MonitorIndicator(
                        behavior=behavior,
                        severity=sev,
                        description=desc,
                        evidence=f"Pattern: {pattern}",
                    )
                )

    def _check_log_access(self, text: str, result: ActivityMonitorResult) -> None:
        self._check_pattern_list(text, LOG_ACCESS_PATTERNS, MonitorBehavior.LOG_ACCESS, result)

    def _check_keylogging(self, text: str, result: ActivityMonitorResult) -> None:
        self._check_pattern_list(text, KEYLOG_PATTERNS, MonitorBehavior.KEYLOGGING, result)

    def _check_screen_capture(self, text: str, result: ActivityMonitorResult) -> None:
        self._check_pattern_list(
            text, SCREEN_CAPTURE_PATTERNS, MonitorBehavior.SCREEN_CAPTURE, result
        )

    def _check_persistence(self, text: str, result: ActivityMonitorResult) -> None:
        self._check_pattern_list(text, PERSISTENCE_PATTERNS, MonitorBehavior.PERSISTENCE, result)

    # -----------------------------------------------------------------------
    # Internal: Statistics and risk
    # -----------------------------------------------------------------------

    def _calculate_stats(self, result: ActivityMonitorResult) -> None:
        stats: Dict[str, int] = {}
        for ind in result.indicators:
            key = ind.behavior.value
            stats[key] = stats.get(key, 0) + 1
        result.behavior_stats = stats

    def _assess_risk(self, result: ActivityMonitorResult) -> None:
        score = 0.0
        weights = {
            Severity.CRITICAL: 3.0,
            Severity.HIGH: 2.0,
            Severity.MEDIUM: 1.0,
            Severity.LOW: 0.3,
            Severity.INFO: 0.1,
        }

        for ind in result.indicators:
            score += weights.get(ind.severity, 0.5)

        result.risk_score = min(score, 10.0)

        if score >= 8.0:
            result.risk_summary = (
                "CRITICAL: Extensive monitoring/surveillance capabilities detected"
            )
        elif score >= 5.0:
            result.risk_summary = "HIGH: Significant monitoring activity detected"
        elif score >= 3.0:
            result.risk_summary = "MEDIUM: Some monitoring-related APIs used"
        elif score >= 1.0:
            result.risk_summary = "LOW: Minor monitoring observations"
        else:
            result.risk_summary = "CLEAN: No significant monitoring activity"
