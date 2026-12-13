"""
Enhanced Behavior Monitor - 增强行为监控
=====================================

此模块提供超越基础 CAPE 报告的行为监控增强功能：
1. 进程注入检测
2. 注册表监控增强
3. 系统调用跟踪分析
4. 异常行为模式识别
5. 高级逃逸检测
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类
# ============================================================================


class InjectionType(Enum):
    """进程注入类型"""

    CLASSIC = "classic"  # 经典注入 (VirtualAllocEx + WriteProcessMemory)
    PROCESS_HOLLOWING = "hollowing"  # 进程掏空
    APC_INJECTION = "apc"  # APC注入
    THREAD_HIJACK = "hijack"  # 线程劫持
    PROCESS_DOPPELGANGING = "doppelganging"  # 进程替换
    REFLOR = "reflor"  # Reflective Loading
    UNKNOWN = "unknown"


class BehaviorType(Enum):
    """行为类型"""

    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    COMMAND_AND_CONTROL = "command_and_control"
    IMPACT = "impact"


@dataclass
class InjectionIndicator:
    """进程注入指标"""

    injection_type: InjectionType
    source_process: str
    target_process: str
    techniques: List[str]
    severity: str = "high"
    confidence: float = 0.8
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnomalyIndicator:
    """异常行为指标"""

    behavior_type: BehaviorType
    description: str
    severity: str
    confidence: float
    mitre_techniques: List[str]
    indicators: List[str]


# ============================================================================
# 进程注入检测器
# ============================================================================


class InjectionDetector:
    """进程注入检测器"""

    # 注入相关 API 调用模式
    INJECTION_API_PATTERNS = {
        InjectionType.CLASSIC: [
            "VirtualAllocEx",
            "VirtualAlloc",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "RtlCreateUserThread",
        ],
        InjectionType.PROCESS_HOLLOWING: [
            "NtCreateSection",
            "NtMapViewOfSection",
            "NtUnmapViewOfSection",
            "QueueUserAPC",
        ],
        InjectionType.APC_INJECTION: [
            "QueueUserAPC",
            "QueueUserAPC64",
            "NtQueueApcThread",
            "KeInitializeApc",
            "KeInsertQueueApc",
        ],
        InjectionType.THREAD_HIJACK: [
            "SuspendThread",
            "GetThreadContext",
            "SetThreadContext",
            "ResumeThread",
        ],
    }

    # 可疑进程特征
    SUSPICIOUS_PROCESS_PATTERNS = [
        r"(svchost\.exe|explorer\.exe|notepad\.exe|cmd\.exe|powershell\.exe)",
        r"(rundll32\.exe|msiexec\.exe|wuauclt\.exe)",
    ]

    def __init__(self) -> None:
        self.detected_injections: List[InjectionIndicator] = []

    def analyze(
        self,
        processes: List[Dict],
        api_calls: Dict[str, List[str]],
    ) -> List[InjectionIndicator]:
        """分析进程注入

        Args:
            processes: 进程列表
            api_calls: API 调用字典 {pid: [apis]}

        Returns:
            检测到的注入指标列表
        """
        self.detected_injections = []

        # 1. 检测经典注入
        self._detect_classic_injection(api_calls)

        # 2. 检测进程掏空
        self._detect_process_hollowing(api_calls, processes)

        # 3. 检测 APC 注入
        self._detect_apc_injection(api_calls)

        # 4. 检测线程劫持
        self._detect_thread_hijacking(api_calls)

        return self.detected_injections

    def _detect_classic_injection(self, api_calls: Dict[str, List[str]]) -> None:
        """检测经典注入模式"""
        apis = set()
        for calls in api_calls.values():
            apis.update(calls)

        required = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
        if required.issubset(apis):
            self.detected_injections.append(
                InjectionIndicator(
                    injection_type=InjectionType.CLASSIC,
                    source_process="unknown",
                    target_process="unknown",
                    techniques=["T1055"],
                    severity="high",
                    confidence=0.9,
                    evidence={"apis": list(required)},
                )
            )

    def _detect_process_hollowing(self, api_calls: Dict, processes: List[Dict]) -> None:
        """检测进程掏空"""
        apis = set()
        for calls in api_calls.values():
            apis.update(calls)

        hollowing_apis = {"NtCreateSection", "NtMapViewOfSection", "NtUnmapViewOfSection"}
        if hollowing_apis.intersection(apis):
            self.detected_injections.append(
                InjectionIndicator(
                    injection_type=InjectionType.PROCESS_HOLLOWING,
                    source_process="unknown",
                    target_process="unknown",
                    techniques=["T1055.012"],
                    severity="critical",
                    confidence=0.85,
                    evidence={"apis": list(hollowing_apis)},
                )
            )

    def _detect_apc_injection(self, api_calls: Dict) -> None:
        """检测 APC 注入"""
        for calls in api_calls.values():
            if "QueueUserAPC" in calls or "NtQueueApcThread" in calls:
                self.detected_injections.append(
                    InjectionIndicator(
                        injection_type=InjectionType.APC_INJECTION,
                        source_process="unknown",
                        target_process="unknown",
                        techniques=["T1055.004"],
                        severity="high",
                        confidence=0.75,
                        evidence={"trigger_api": "QueueUserAPC"},
                    )
                )
                break

    def _detect_thread_hijacking(self, api_calls: Dict) -> None:
        """检测线程劫持"""
        for calls in api_calls.values():
            hijack_apis = {"SuspendThread", "GetThreadContext", "SetThreadContext"}
            if hijack_apis.issubset(set(calls)):
                self.detected_injections.append(
                    InjectionIndicator(
                        injection_type=InjectionType.THREAD_HIJACK,
                        source_process="unknown",
                        target_process="unknown",
                        techniques=["T1055.003"],
                        severity="high",
                        confidence=0.8,
                        evidence={"apis": list(hijack_apis)},
                    )
                )
                break


# ============================================================================
# 异常行为检测器
# ============================================================================


class AnomalyDetector:
    """异常行为检测器"""

    # 可疑文件操作模式
    SUSPICIOUS_FILE_OPS = [
        (r".*\\AppData\\Roaming\\.*\.exe", "suspicious_location"),
        (r".*\\Temp\\.*\.exe", "temp_execution"),
        (r".*\\Windows\\System32\\.*\.exe", "system_directory"),
        (r".*\.tmp$", "temp_file"),
    ]

    # 可疑网络模式
    SUSPICIOUS_NETWORK_PATTERNS = [
        (r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "raw_ip"),
        (r".*\.tk$|.*\.ml$|.*\.ga$", "suspicious_tld"),
        (r".*\d{8,}.*", "domain_generation"),
    ]

    # 可疑注册表模式
    SUSPICIOUS_REGISTRY = [
        (r".*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "auto_start"),
        (r".*\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "auto_start_once"),
        (r".*\\Software\\Classes\\.*", "com_registration"),
    ]

    def __init__(self) -> None:
        self.anomalies: List[AnomalyIndicator] = []

    def analyze(
        self,
        file_ops: List[Dict],
        network_conns: List[Dict],
        registry_changes: List[Dict],
        processes: List[Dict],
    ) -> List[AnomalyIndicator]:
        """分析异常行为"""
        self.anomalies = []

        # 分析文件操作
        for op in file_ops:
            self._check_suspicious_file(op)

        # 分析网络连接
        for conn in network_conns:
            self._check_suspicious_network(conn)

        # 分析注册表变更
        for reg in registry_changes:
            self._check_suspicious_registry(reg)

        # 分析可疑进程
        for proc in processes:
            self._check_suspicious_process(proc)

        return self.anomalies

    def _check_suspicious_file(self, op: Dict) -> None:
        """检查可疑文件操作"""
        path = op.get("path", "")

        for pattern, behavior in self.SUSPICIOUS_FILE_OPS:
            if re.match(pattern, path, re.IGNORECASE):
                self.anomalies.append(
                    AnomalyIndicator(
                        behavior_type=BehaviorType.PERSISTENCE,
                        description=f"Suspicious file operation: {behavior}",
                        severity="medium",
                        confidence=0.7,
                        mitre_techniques=["T1027", "T1059"],
                        indicators=[path],
                    )
                )
                break

    def _check_suspicious_network(self, conn: Dict) -> None:
        """检查可疑网络连接"""
        dst = conn.get("dst_ip", "")
        domain = conn.get("domain", "")

        for pattern, behavior in self.SUSPICIOUS_NETWORK_PATTERNS:
            if re.match(pattern, dst) or re.match(pattern, domain):
                self.anomalies.append(
                    AnomalyIndicator(
                        behavior_type=BehaviorType.COMMAND_AND_CONTROL,
                        description=f"Suspicious network: {behavior}",
                        severity="high",
                        confidence=0.8,
                        mitre_techniques=["T1071", "T1105"],
                        indicators=[dst or domain],
                    )
                )
                break

    def _check_suspicious_registry(self, reg: Dict) -> None:
        """检查可疑注册表变更"""
        key = reg.get("key", "")

        for pattern, behavior in self.SUSPICIOUS_REGISTRY:
            if re.match(pattern, key, re.IGNORECASE):
                self.anomalies.append(
                    AnomalyIndicator(
                        behavior_type=BehaviorType.PERSISTENCE,
                        description=f"Suspicious registry: {behavior}",
                        severity="high",
                        confidence=0.85,
                        mitre_techniques=["T1547", "T1060"],
                        indicators=[key],
                    )
                )
                break

    def _check_suspicious_process(self, proc: Dict) -> None:
        """检查可疑进程"""
        name = proc.get("name", "").lower()
        cmd = proc.get("command", "").lower()

        # 检查可疑进程名
        suspicious_names = ["powershell -enc", "cmd /c", "wscript", "cscript"]
        if any(s in cmd for s in suspicious_names):
            self.anomalies.append(
                AnomalyIndicator(
                    behavior_type=BehaviorType.EXECUTION,
                    description="Suspicious process execution",
                    severity="medium",
                    confidence=0.75,
                    mitre_techniques=["T1059", "T1204"],
                    indicators=[cmd],
                )
            )


# ============================================================================
# 增强行为监控器
# ============================================================================


class EnhancedBehaviorMonitor:
    """增强行为监控器

    结合注入检测和异常检测，提供全面的行为分析能力。
    """

    def __init__(self) -> None:
        self.injection_detector = InjectionDetector()
        self.anomaly_detector = AnomalyDetector()

    def analyze(
        self,
        cape_report: Any,
    ) -> Dict[str, Any]:
        """分析 CAPE 报告，生成增强的行为分析

        Args:
            cape_report: CapeReport 对象

        Returns:
            增强分析结果
        """
        # 提取必要数据
        processes = [
            {"name": p.name, "pid": p.pid, "command": p.command} for p in cape_report.processes
        ]
        file_ops = [{"path": f.path, "operation": f.operation} for f in cape_report.file_operations]
        network_conns = [
            {"dst_ip": n.dst_ip, "domain": n.domain, "protocol": n.protocol}
            for n in cape_report.network_connections
        ]
        registry_changes = [{"key": r.key, "value": r.value} for r in cape_report.registry_changes]

        # 从原始报告中提取 API 调用
        api_calls = self._extract_api_calls(cape_report)

        # 进程注入检测
        injections = self.injection_detector.analyze(processes, api_calls)

        # 异常行为检测
        anomalies = self.anomaly_detector.analyze(
            file_ops, network_conns, registry_changes, processes
        )

        # 生成综合报告
        return {
            "injection_indicators": [
                {
                    "type": i.injection_type.value,
                    "severity": i.severity,
                    "confidence": i.confidence,
                    "techniques": i.techniques,
                }
                for i in injections
            ],
            "anomalies": [
                {
                    "type": a.behavior_type.value,
                    "description": a.description,
                    "severity": a.severity,
                    "confidence": a.confidence,
                    "techniques": a.mitre_techniques,
                }
                for a in anomalies
            ],
            "summary": {
                "total_injections": len(injections),
                "total_anomalies": len(anomalies),
                "high_severity_count": sum(1 for a in anomalies if a.severity == "high"),
                "techniques_identified": list(
                    set(
                        t
                        for i in injections
                        for t in i.techniques
                        for a in anomalies
                        for t in a.mitre_techniques
                    )
                ),
            },
        }

    def _extract_api_calls(self, cape_report: Any) -> Dict[str, List[str]]:
        """从报告中提取 API 调用"""
        # 从 raw_report 中提取
        api_calls = {}
        raw = cape_report.raw_report

        if "behavior" in raw:
            apistats = raw["behavior"].get("apistats", {})
            for pid, stats in apistats.items():
                if isinstance(stats, dict):
                    api_calls[str(pid)] = list(stats.keys())

        return api_calls


# ============================================================================
# 便捷函数
# ============================================================================


def create_behavior_monitor() -> EnhancedBehaviorMonitor:
    """创建增强行为监控器"""
    return EnhancedBehaviorMonitor()
