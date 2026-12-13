"""
CAPE Escape Detector
==================

CAPE Sandbox 逃逸检测增强模块。基于 CAPE 报告的深度分析，检测恶意软件
使用的各种逃逸技术和检测规避手段。

功能特性：
1. 虚拟机检测 (VM Awareness)
2. 调试器检测 (Debugger Detection)
3. 沙箱检测 (Sandbox Detection)
4. 时间检测规避 (Timing Evasion)
5. 反取证技术 (Anti-Forensics)
6. 完整逃逸报告生成
"""

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================================
# 枚举定义
# ============================================================================


class EvasionCategory(Enum):
    """逃逸类别"""

    VM_DETECTION = "vm_detection"
    DEBUGGER_DETECTION = "debugger_detection"
    SANDBOX_DETECTION = "sandbox_detection"
    TIMING_EVASION = "timing_evasion"
    ANTI_FORENSICS = "anti_forensics"
    ENVIRONMENT_AWARENESS = "environment_awareness"


class EvasionSeverity(Enum):
    """逃逸严重等级"""

    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


@dataclass
class EvasionResult:
    """逃逸检测结果"""

    category: EvasionCategory
    technique: str
    description: str
    severity: EvasionSeverity
    confidence: float  # 0-1
    mitre_technique: str = ""
    indicators: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


# ============================================================================
# 逃逸检测器
# ============================================================================


class CapeEscapeDetector:
    """CAPE 逃逸检测器"""

    # MITRE ATT&CK 逃逸技术映射
    MITRE_EVASION_TECHNIQUES = {
        "T1497.001": "Virtualization/Sandbox Evasion: User Activity Based",
        "T1497.002": "Virtualization/Sandbox Evasion: System Checks",
        "T1497.003": "Virtualization/Sandbox Evasion: Time Based",
        "T1622": "Debugger Evasion",
        "T1490": "Inhibit System Recovery",
        "T1070": "Indicator Removal",
        "T1036": "Masquerading",
        "T1027": "Obfuscated Files or Information",
        "T1562": "Impair Defenses",
    }

    # 虚拟机特征检测
    VM_INDICATORS = {
        # 注册表键
        "registry_keys": [
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VBoxGuest",
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VBoxTray",
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VMware",
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\.*vmmouse",
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\VMware",
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Oracle\\VirtualBox",
            r"HKEY_LOCAL_MACHINE\\HARDWARE\\DEVICEMAP\\Scsi\\.*VIRTUAL",
            r"HKEY_LOCAL_MACHINE\\HARDWARE\\ACPI\\.*VMWARE",
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Services\\Disk\\Enum\\.*VIRTUAL",
        ],
        # 文件路径
        "file_paths": [
            r"C:\\Windows\\System32\\drivers\\vboxguest",
            r"C:\\Windows\\System32\\drivers\\vboxmouse",
            r"C:\\Windows\\System32\\drivers\\vmhgfs",
            r"C:\\Program Files\\VMware",
            r"C:\\Program Files\\Oracle\\VirtualBox",
            r"C:\\Program Files (x86)\\VMware",
            r"/usr/bin/vboxmanage",
            "/usr/sbin/vmware-checkvm",
        ],
        # 进程名称
        "process_names": [
            "vboxservice",
            "vboxtray",
            "vboxcontrol",
            "vmtoolsd",
            "vmwaretray",
            "vmwareuser",
            "qemu-ga",
            "virt-who",
            "sandboxie",
            "windanr",
            "prl",
        ],
        # WMI 查询
        "wmi_queries": [
            "Win32_ComputerSystem Name",
            "Win32_Process",
            "Win32_BIOS",
            "Select * from Win32_BaseBoard",
        ],
        # 命令
        "commands": [
            "systeminfo",
            "dmidecode",
            "lsdev",
            "lspci",
            "wmic baseboard",
            "wmic bios",
            "wmic computersystem",
        ],
    }

    # 调试器检测
    DEBUGGER_INDICATORS = {
        "api_calls": [
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "OutputDebugString",
            "GetTickCount",
            "QueryPerformanceCounter",
        ],
        "registry_keys": [
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
        ],
        "process_names": [
            "ollydbg",
            "windbg",
            "ida",
            "ida64",
            "x64dbg",
            "x32dbg",
            "dnspy",
            "de4dot",
            "gdb",
            "lldb",
            "radare2",
        ],
    }

    # 沙箱检测
    SANDBOX_INDICATORS = {
        "sandbox_names": [
            "cuckoo",
            "sandboxie",
            "bufferzone",
            "fortinet",
            "threattrack",
            "zoner",
        ],
        "artifacts": [
            "cuckoo",
            "sandbox",
            "malware",
            "sample",
            "infected",
        ],
        "timing_checks": [
            "sleep",
            "wait",
            "delay",
        ],
    }

    # 反取证技术
    ANTI_FORENSICS_INDICATORS = {
        "file_deletion": [
            "DeleteFile",
            "DeleteUrlCache",
            "RemoveDirectory",
            "cmd /c del",
            "rm -rf",
            "shred",
        ],
        "registry_deletion": [
            "RegDelete",
            "DeleteValue",
            "reg delete",
        ],
        "timestamp": [
            "SetFileTime",
            "NtSetInformationFile",
        ],
    }

    def __init__(self) -> None:
        self.results: List[EvasionResult] = []

    def detect(self, report: Any) -> List[EvasionResult]:
        """
        综合逃逸检测

        Args:
            report: CapeReport 对象或原始报告字典

        Returns:
            逃逸检测结果列表
        """
        self.results = []

        # 如果是字典，转换为可用于检测的格式
        if isinstance(report, dict):
            self._detect_from_dict(report)
        else:
            # 假设是 CapeReport 对象
            self._detect_from_object(report)

        return self.results

    def _detect_from_dict(self, report: Dict[str, Any]) -> None:
        """从字典检测"""
        behavior = report.get("behavior", {})
        summary = behavior.get("summary", {})
        network = report.get("network", {})
        info = report.get("info", {})

        # 1. 虚拟机检测
        self._detect_vm_detection(summary, network)

        # 2. 调试器检测
        self._detect_debugger_detection(summary)

        # 3. 沙箱检测
        self._detect_sandbox_detection(summary, network)

        # 4. 时间检测规避
        self._detect_timing_evasion(info, summary)

        # 5. 反取证技术
        self._detect_anti_forensics(summary)

        # 6. CAPE 特有逃逸
        self._detect_cape_evasions(report)

    def _detect_from_object(self, report: Any) -> None:
        """从对象检测"""
        # 提取字典
        if hasattr(report, "raw_report"):
            self._detect_from_dict(report.raw_report)
        elif hasattr(report, "__dict__"):
            self._detect_from_dict(report.__dict__)

    def _detect_vm_detection(self, summary: Dict[str, Any], network: Dict[str, Any]) -> None:
        """检测虚拟机检测技术"""
        # 检查注册表键
        reg_set = summary.get("registry_set", [])
        for reg_key in reg_set:
            reg_key_str = str(reg_key).lower()
            for vm_key in self.VM_INDICATORS["registry_keys"]:
                if vm_key.lower() in reg_key_str:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.VM_DETECTION,
                            technique="T1497.001",
                            description=f"VM detection via registry: {reg_key}",
                            severity=EvasionSeverity.MEDIUM,
                            confidence=0.8,
                            mitre_technique="T1497.001",
                            indicators=[reg_key],
                            recommendations=["Use bare-metal analysis environment"],
                        )
                    )

        # 检查进程
        processes = summary.get("processes", [])
        for proc in processes:
            proc_name = str(proc).lower()
            for vm_proc in self.VM_INDICATORS["process_names"]:
                if vm_proc in proc_name:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.VM_DETECTION,
                            technique="T1497.001",
                            description=f"VM detection via process: {proc}",
                            severity=EvasionSeverity.MEDIUM,
                            confidence=0.7,
                            mitre_technique="T1497.001",
                            indicators=[proc],
                            recommendations=["Hide VM processes from analysis"],
                        )
                    )

        # 检查文件系统
        file_ops = summary.get("file_written", []) + summary.get("file_read", [])
        for file_path in file_ops:
            file_str = str(file_path).lower()
            for vm_path in self.VM_INDICATORS["file_paths"]:
                if vm_path.lower() in file_str:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.VM_DETECTION,
                            technique="T1497.001",
                            description=f"VM detection via file path: {file_path}",
                            severity=EvasionSeverity.MEDIUM,
                            confidence=0.8,
                            mitre_technique="T1497.001",
                            indicators=[file_path],
                        )
                    )

        # 检查 WMI/命令
        commands = summary.get("command_line", [])
        for cmd in commands:
            cmd_str = str(cmd).lower()
            for wmi in self.VM_INDICATORS["wmi_queries"]:
                if wmi.lower() in cmd_str:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.VM_DETECTION,
                            technique="T1497.002",
                            description=f"VM detection via WMI: {cmd}",
                            severity=EvasionSeverity.HIGH,
                            confidence=0.9,
                            mitre_technique="T1497.002",
                            indicators=[cmd],
                            recommendations=["Disable WMI queries logging"],
                        )
                    )

    def _detect_debugger_detection(self, summary: Dict[str, Any]) -> None:
        """检测调试器检测技术"""
        # 检查 API 调用
        apistats = summary.get("apistats", {})
        all_apis = []
        for process_apis in apistats.values():
            all_apis.extend(process_apis.keys() if isinstance(process_apis, dict) else [])

        for api in all_apis:
            api_str = str(api)
            for dbg_api in self.DEBUGGER_INDICATORS["api_calls"]:
                if dbg_api.lower() in api_str.lower():
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.DEBUGGER_DETECTION,
                            technique="T1622",
                            description=f"Debugger detection API: {api}",
                            severity=EvasionSeverity.MEDIUM,
                            confidence=0.8,
                            mitre_technique="T1622",
                            indicators=[api],
                            recommendations=["Use anti-debug techniques in payloads"],
                        )
                    )

        # 检查调试器相关进程
        processes = summary.get("processes", [])
        for proc in processes:
            proc_str = str(proc).lower()
            for dbg_proc in self.DEBUGGER_INDICATORS["process_names"]:
                if dbg_proc in proc_str:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.DEBUGGER_DETECTION,
                            technique="T1622",
                            description=f"Debugger process detected: {proc}",
                            severity=EvasionSeverity.HIGH,
                            confidence=0.9,
                            mitre_technique="T1622",
                            indicators=[proc],
                        )
                    )

    def _detect_sandbox_detection(self, summary: Dict[str, Any], network: Dict[str, Any]) -> None:
        """检测沙箱检测技术"""
        # 检查网络域名
        dns = network.get("dns", [])
        for entry in dns:
            request = str(entry.get("request", "")).lower()
            for sandbox in self.SANDBOX_INDICATORS["sandbox_names"]:
                if sandbox in request:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.SANDBOX_DETECTION,
                            technique="T1497.001",
                            description=f"Sandbox detection via DNS: {request}",
                            severity=EvasionSeverity.HIGH,
                            confidence=0.9,
                            mitre_technique="T1497.001",
                            indicators=[request],
                            recommendations=["Use realistic network environment"],
                        )
                    )

        # 检查文件路径
        file_ops = summary.get("file_written", []) + summary.get("file_read", [])
        for file_path in file_ops:
            file_str = str(file_path).lower()
            for artifact in self.SANDBOX_INDICATORS["artifacts"]:
                if artifact in file_str:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.SANDBOX_DETECTION,
                            technique="T1497.001",
                            description=f"Sandbox artifact detected: {file_path}",
                            severity=EvasionSeverity.MEDIUM,
                            confidence=0.7,
                            mitre_technique="T1497.001",
                            indicators=[file_path],
                        )
                    )

    def _detect_timing_evasion(self, info: Dict[str, Any], summary: Dict[str, Any]) -> None:
        """检测时间规避技术"""
        # 检查分析时长
        duration = info.get("duration", 0)
        if duration < 30:
            self.results.append(
                EvasionResult(
                    category=EvasionCategory.TIMING_EVASION,
                    technique="T1497.003",
                    description=f"Analysis duration too short: {duration}s (sample may have detected sandbox)",
                    severity=EvasionSeverity.HIGH,
                    confidence=0.8,
                    mitre_technique="T1497.003",
                    recommendations=["Increase minimum analysis timeout"],
                )
            )

        # 检查 sleep 调用
        processes = summary.get("processes", [])
        for proc in processes:
            proc_str = str(proc).lower()
            for timing in self.SANDBOX_INDICATORS["timing_checks"]:
                if timing in proc_str:
                    self.results.append(
                        EvasionResult(
                            category=EvasionCategory.TIMING_EVASION,
                            technique="T1497.003",
                            description=f"Sleep/wait detected (potential timing evasion): {proc}",
                            severity=EvasionSeverity.MEDIUM,
                            confidence=0.6,
                            mitre_technique="T1497.003",
                            indicators=[proc],
                        )
                    )

    def _detect_anti_forensics(self, summary: Dict[str, Any]) -> None:
        """检测反取证技术"""
        # 文件删除
        file_deleted = summary.get("file_deleted", [])
        if file_deleted:
            self.results.append(
                EvasionResult(
                    category=EvasionCategory.ANTI_FORENSICS,
                    technique="T1070.004",
                    description=f"File deletion detected: {len(file_deleted)} files deleted",
                    severity=EvasionSeverity.MEDIUM,
                    confidence=0.9,
                    mitre_technique="T1070.004",
                    indicators=file_deleted[:5],
                    recommendations=["Enable file system monitoring"],
                )
            )

        # 注册表删除
        registry_deleted = summary.get("registry_deleted", [])
        if registry_deleted:
            self.results.append(
                EvasionResult(
                    category=EvasionCategory.ANTI_FORENSICS,
                    technique="T1070",
                    description=f"Registry deletion detected: {len(registry_deleted)} keys deleted",
                    severity=EvasionSeverity.MEDIUM,
                    confidence=0.9,
                    mitre_technique="T1070",
                    indicators=registry_deleted[:5],
                )
            )

        # 时间戳修改
        file_ops = summary.get("file_written", [])
        for file_path in file_ops:
            if "SetFileTime" in str(file_ops):
                self.results.append(
                    EvasionResult(
                        category=EvasionCategory.ANTI_FORENSICS,
                        technique="T1070.006",
                        description="Timestamp modification detected",
                        severity=EvasionSeverity.LOW,
                        confidence=0.6,
                        mitre_technique="T1070.006",
                    )
                )

    def _detect_cape_evasions(self, report: Dict[str, Any]) -> None:
        """检测 CAPE 特定的逃逸"""
        # CAPE 逃逸签名
        cape_signatures = report.get("signatures", [])
        for sig in cape_signatures:
            sig_name = str(sig.get("name", "")).lower()
            if "cape" in sig_name or "evasion" in sig_name or "detect" in sig_name:
                self.results.append(
                    EvasionResult(
                        category=EvasionCategory.SANDBOX_DETECTION,
                        technique="T1497",
                        description=f"CAPE-specific evasion detected: {sig.get('name')}",
                        severity=EvasionSeverity.HIGH,
                        confidence=0.9,
                        mitre_technique="T1497",
                        indicators=[sig.get("name")],
                    )
                )

    def generate_report(self, results: Optional[List[EvasionResult]] = None) -> Dict[str, Any]:
        """生成逃逸检测报告"""
        if results is None:
            results = self.results

        # 按严重等级分组
        by_severity = defaultdict(list)
        for result in results:
            by_severity[result.severity.name].append(result)

        # 按类别分组
        by_category = defaultdict(list)
        for result in results:
            by_category[result.category.value].append(result)

        # MITRE 覆盖率
        mitre_techniques = set()
        for result in results:
            if result.mitre_technique:
                mitre_techniques.add(result.mitre_technique)

        return {
            "summary": {
                "total_detections": len(results),
                "critical_count": len(by_severity.get("CRITICAL", [])),
                "high_count": len(by_severity.get("HIGH", [])),
                "medium_count": len(by_severity.get("MEDIUM", [])),
                "low_count": len(by_severity.get("LOW", [])),
            },
            "by_severity": {
                severity: [
                    {
                        "category": r.category.value,
                        "technique": r.technique,
                        "description": r.description,
                        "confidence": r.confidence,
                        "mitre": r.mitre_technique,
                        "indicators": r.indicators,
                    }
                    for r in results_list
                ]
                for severity, results_list in by_severity.items()
            },
            "by_category": {
                category: len(results_list) for category, results_list in by_category.items()
            },
            "mitre_coverage": {
                "techniques": list(mitre_techniques),
                "coverage_score": len(mitre_techniques) / len(self.MITRE_EVASION_TECHNIQUES),
            },
            "recommendations": self._generate_recommendations(results),
        }

    def _generate_recommendations(self, results: List[EvasionResult]) -> List[str]:
        """生成建议"""
        recommendations = set()

        # 基于检测到的技术生成建议
        for result in results:
            recommendations.update(result.recommendations)

        # 基于类别生成通用建议
        categories = set(r.category for r in results)

        if EvasionCategory.VM_DETECTION in categories:
            recommendations.add("Use bare-metal analysis environment for critical samples")
            recommendations.add("Implement VM fingerprint randomization")

        if EvasionCategory.DEBUGGER_DETECTION in categories:
            recommendations.add("Use hardware breakpoints instead of software")
            recommendations.add("Implement anti-anti-debug techniques")

        if EvasionCategory.SANDBOX_DETECTION in categories:
            recommendations.add("Use realistic user environment and artifacts")
            recommendations.add("Randomize network and file system artifacts")

        if EvasionCategory.TIMING_EVASION in categories:
            recommendations.add("Increase analysis timeout for suspicious samples")
            recommendations.add("Implement sleep skipping for critical analysis")

        return list(recommendations)


# ============================================================================
# 便捷函数
# ============================================================================


def detect_escapes(report: Any) -> List[EvasionResult]:
    """检测逃逸的便捷函数"""
    detector = CapeEscapeDetector()
    return detector.detect(report)


def generate_escape_report(report: Any) -> Dict[str, Any]:
    """生成逃逸报告的便捷函数"""
    detector = CapeEscapeDetector()
    results = detector.detect(report)
    return detector.generate_report(results)
