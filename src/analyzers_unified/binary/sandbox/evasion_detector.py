"""
Advanced Evasion Detector - 高级逃逸检测器
=======================================

此模块提供超越基础CAPEvade的高级逃逸检测能力：
1. 时间检测规避
2. 虚拟机检测
3. 调试器检测
4. 沙箱指纹识别
5. 对抗性分析
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类
# ============================================================================


class EvasionCategory(Enum):
    """逃逸类别"""

    VM_DETECTION = "vm_detection"
    DEBUGGER_DETECTION = "debugger_detection"
    TIMING_DETECTION = "timing_detection"
    SANDBOX_FINGERPRINT = "sandbox_fingerprint"
    ANTI_ANALYSIS = "anti_analysis"


@dataclass
class EvasionFinding:
    """逃逸发现"""

    category: EvasionCategory
    technique: str
    description: str
    severity: str  # low, medium, high, critical
    confidence: float
    indicators: List[str] = field(default_factory=list)
    mitre_id: str = ""


# ============================================================================
# 检测器
# ============================================================================


class AdvancedEvasionDetector:
    """高级逃逸检测器"""

    # VM 检测技术
    VM_INDICATORS = {
        # 注册表键
        "registry": [
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VBoxGuest",
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VBoxMouse",
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VBoxService",
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vmci",
            r"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vmhgfs",
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\VMware.*",
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Oracle\\VirtualBox",
            r"HKEY_LOCAL_MACHINE\\HARDWARE\\DEVICEMAP\\Scsi\\.*\\Type",
            r"HKEY_LOCAL_MACHINE\\HARDWARE\\Description\\System\\SystemManufacturer",
        ],
        # 文件路径
        "file": [
            r".*\\vbox.*\.sys",
            r".*\\vbox.*\.dll",
            r".*\\vmhgfs\.sys",
            r".*\\vmci\.sys",
            r".*\\VMware.*\.dll",
            r".*\\system32\\drivers\\vmmouse\.sys",
            r"C:\\Program Files\\VMware",
            r"C:\\Program Files\\Oracle\\VirtualBox",
        ],
        # 进程名
        "process": [
            r"vboxservice\.exe",
            r"vboxtray\.exe",
            r"vboxhook\.dll",
            r"vmtoolsd\.exe",
            r"vmwaretray\.exe",
            r"vmwareuser\.exe",
            r"VGAuthService\.exe",
            r"prl_cc\.exe",
            r"prl_tools\.exe",
        ],
        # WMI 查询
        "wmi": [
            r"Win32_ComputerSystem.*Manufacturer.*VMware",
            r"Win32_ComputerSystem.*Model.*VMware",
            r"Win32_ComputerSystem.*Model.*VirtualBox",
            r"Win32_BIOS.*SerialNumber.*VMware",
            r"Win32_BIOS.*SerialNumber.*VBOX",
        ],
        # MAC 地址
        "mac": [
            r"00:05:69",  # VMware
            r"00:0C:29",  # VMware
            r"00:1C:14",  # VMware
            r"00:50:56",  # VMware
            r"08:00:27",  # VirtualBox
        ],
    }

    # 调试器检测技术
    DEBUGGER_INDICATORS = {
        "registry": [
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
            r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Debugger",
        ],
        "process": [
            r"ollydbg\.exe",
            r"x64dbg\.exe",
            r"x32dbg\.exe",
            r"windbg\.exe",
            r"idaq\.exe",
            r"idaq64\.exe",
            r"idag\.exe",
            r"idag64\.exe",
            r"ida\.exe",
            r"ida64\.exe",
            r"ImmunityDebugger\.exe",
            r"ProcessHacker\.exe",
        ],
        "api": [
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "GetTickCount",
            "QueryPerformanceCounter",
        ],
    }

    # 沙箱指纹
    SANDBOX_FINGERPRINTS = {
        "cape": [
            "cape",
            "cuckoo",
            "hybrid-analysis",
            "malware",
            "analysis",
        ],
        "cuckoo": [
            "cuckoo",
            "sandbox",
            "joe-sandbox",
            "any.run",
        ],
    }

    def __init__(self) -> None:
        self.findings: List[EvasionFinding] = []

    def analyze(
        self,
        processes: List[Dict],
        registry_keys: List[str],
        files: List[str],
        network_domains: List[str],
        api_calls: List[str],
    ) -> List[EvasionFinding]:
        """分析逃逸指标"""
        self.findings = []

        # VM 检测
        self._detect_vm(processes, registry_keys, files, network_domains)

        # 调试器检测
        self._detect_debugger(processes, registry_keys, api_calls)

        # 沙箱指纹
        self._detect_sandbox_fingerprint(processes, registry_keys, network_domains)

        # 时间检测
        self._detect_timing_anomalies(api_calls)

        return self.findings

    def _detect_vm(
        self,
        processes: List[Dict],
        registry_keys: List[str],
        files: List[str],
        domains: List[str],
    ):
        """检测虚拟机"""
        # 检查注册表
        for key in registry_keys:
            for pattern in self.VM_INDICATORS["registry"]:
                if re.search(pattern, key, re.IGNORECASE):
                    self.findings.append(
                        EvasionFinding(
                            category=EvasionCategory.VM_DETECTION,
                            technique="T1497.001",
                            description=f"VM registry key detected: {key}",
                            severity="high",
                            confidence=0.9,
                            indicators=[key],
                            mitre_id="T1497.001",
                        )
                    )
                    break

        # 检查文件
        for path in files:
            for pattern in self.VM_INDICATORS["file"]:
                if re.match(pattern, path, re.IGNORECASE):
                    self.findings.append(
                        EvasionFinding(
                            category=EvasionCategory.VM_DETECTION,
                            technique="T1497.001",
                            description=f"VM file detected: {path}",
                            severity="high",
                            confidence=0.85,
                            indicators=[path],
                            mitre_id="T1497.001",
                        )
                    )
                    break

        # 检查进程
        for proc in processes:
            name = proc.get("name", "").lower()
            for pattern in self.VM_INDICATORS["process"]:
                if re.match(pattern, name, re.IGNORECASE):
                    self.findings.append(
                        EvasionFinding(
                            category=EvasionCategory.VM_DETECTION,
                            technique="T1497.001",
                            description=f"VM process detected: {name}",
                            severity="high",
                            confidence=0.9,
                            indicators=[name],
                            mitre_id="T1497.001",
                        )
                    )
                    break

    def _detect_debugger(
        self,
        processes: List[Dict],
        registry_keys: List[str],
        api_calls: List[str],
    ):
        """检测调试器"""
        # 检查进程
        for proc in processes:
            name = proc.get("name", "").lower()
            for pattern in self.DEBUGGER_INDICATORS["process"]:
                if re.match(pattern, name, re.IGNORECASE):
                    self.findings.append(
                        EvasionFinding(
                            category=EvasionCategory.DEBUGGER_DETECTION,
                            technique="T1143",
                            description=f"Debugger process detected: {name}",
                            severity="medium",
                            confidence=0.9,
                            indicators=[name],
                            mitre_id="T1143",
                        )
                    )
                    break

        # 检查 API
        for api in api_calls:
            if api in self.DEBUGGER_INDICATORS["api"]:
                self.findings.append(
                    EvasionFinding(
                        category=EvasionCategory.DEBUGGER_DETECTION,
                        technique="T1143",
                        description=f"Debugger detection API called: {api}",
                        severity="medium",
                        confidence=0.7,
                        indicators=[api],
                        mitre_id="T1143",
                    )
                )

    def _detect_sandbox_fingerprint(
        self,
        processes: List[Dict],
        registry_keys: List[str],
        domains: List[str],
    ):
        """检测沙箱指纹"""
        # 检查域名
        for domain in domains:
            domain_lower = domain.lower()
            for sandbox, fingerprints in self.SANDBOX_FINGERPRINTS.items():
                for fp in fingerprints:
                    if fp in domain_lower:
                        self.findings.append(
                            EvasionFinding(
                                category=EvasionCategory.SANDBOX_FINGERPRINT,
                                technique="T1592",
                                description=f"Sandbox fingerprint detected in domain: {domain}",
                                severity="critical",
                                confidence=0.95,
                                indicators=[domain],
                                mitre_id="T1592",
                            )
                        )
                        break

    def _detect_timing_anomalies(self, api_calls: List[str]) -> None:
        """检测时间异常"""
        timing_apis = [
            "GetTickCount",
            "GetTickCount64",
            "QueryPerformanceCounter",
            "KeQueryPerformanceCounter",
            "timeGetTime",
        ]

        for api in api_calls:
            if api in timing_apis:
                self.findings.append(
                    EvasionFinding(
                        category=EvasionCategory.TIMING_DETECTION,
                        technique="T1497.002",
                        description=f"Timing detection API called: {api}",
                        severity="low",
                        confidence=0.6,
                        indicators=[api],
                        mitre_id="T1497.002",
                    )
                )

    def generate_report(self) -> Dict[str, Any]:
        """生成逃逸检测报告"""
        by_category = {}
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for finding in self.findings:
            cat = finding.category.value
            if cat not in by_category:
                by_category[cat] = []
            by_category[cat].append(
                {
                    "technique": finding.technique,
                    "description": finding.description,
                    "confidence": finding.confidence,
                }
            )
            by_severity[finding.severity] += 1

        return {
            "total_findings": len(self.findings),
            "by_category": by_category,
            "by_severity": by_severity,
            "risk_score": sum(
                {"critical": 10, "high": 7, "medium": 4, "low": 1}.get(f.severity, 0)
                for f in self.findings
            ),
        }


def create_evasion_detector() -> AdvancedEvasionDetector:
    """创建逃逸检测器"""
    return AdvancedEvasionDetector()
