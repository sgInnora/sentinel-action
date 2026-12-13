"""
CAPE Report Parser
=================

CAPE Sandbox 报告解析器，用于将 CAPE JSON 报告转换为结构化数据。
支持行为提取、MITRE ATT&CK 映射、IoC 提取、逃逸检测。

功能特性：
1. 完整报告解析
2. 行为分类 (MITRE ATT&CK)
3. IoC 提取 (文件、网络、注册表)
4. 逃逸检测增强
5. 恶意软件家族识别
6. 风险评分
"""

import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类定义
# ============================================================================


class Verdict(Enum):
    """判定结果"""

    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


@dataclass
class ProcessInfo:
    """进程信息"""

    pid: int
    name: str
    path: str = ""
    command: str = ""
    parent_pid: int = 0


@dataclass
class FileOperation:
    """文件操作"""

    path: str
    operation: str  # read, write, delete, modify
    timestamp: Optional[float] = None


@dataclass
class NetworkConnection:
    """网络连接"""

    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    domain: Optional[str] = None


@dataclass
class RegistryChange:
    """注册表变更"""

    key: str
    value: str = ""
    operation: str = "set"  # set, delete


@dataclass
class Signature:
    """签名/特征"""

    name: str
    description: str
    severity: Severity = Severity.MEDIUM
    mitre_techniques: List[str] = field(default_factory=list)


@dataclass
class EvasionIndicator:
    """逃逸指标"""

    category: str
    technique: str
    description: str
    severity: Severity = Severity.MEDIUM
    indicators: List[str] = field(default_factory=list)


@dataclass
class IOC:
    """IOC 指标"""

    type: str  # file, ip, domain, url, hash, registry
    value: str
    context: str = ""


@dataclass
class CapeReport:
    """CAPE 报告结构"""

    task_id: str
    sha256: str
    verdict: Verdict
    score: float  # 0-10

    # 基础信息
    malware_family: str = ""
    file_name: str = ""
    file_size: int = 0
    file_type: str = ""
    duration: int = 0

    # 行为数据
    processes: List[ProcessInfo] = field(default_factory=list)
    file_operations: List[FileOperation] = field(default_factory=list)
    network_connections: List[NetworkConnection] = field(default_factory=list)
    registry_changes: List[RegistryChange] = field(default_factory=list)

    # 签名与检测
    signatures: List[Signature] = field(default_factory=list)
    evasion_indicators: List[EvasionIndicator] = field(default_factory=list)

    # IoC
    iocs: List[IOC] = field(default_factory=list)

    # MITRE ATT&CK
    mitre_tactics: Set[str] = field(default_factory=set)
    mitre_techniques: Set[str] = field(default_factory=set)

    # 原始数据
    raw_report: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# MITRE ATT&CK 映射
# ============================================================================


class MITREMapper:
    """MITRE ATT&CK 映射器"""

    # API 调用到 MITRE 技术映射
    API_TECHNIQUE_MAP = {
        # 执行
        "CreateProcess": "T1059",
        "ShellExecute": "T1059",
        "WinExec": "T1059",
        "CreateRemoteThread": "T1055",
        "VirtualAllocEx": "T1055",
        "WriteProcessMemory": "T1055",
        # 持久化
        "RegSetValue": "T1547",
        "RegCreateKey": "T1547",
        "SetValue": "T1547",
        "CreateService": "T1543",
        "StartService": "T1543",
        # 权限提升
        "AdjustTokenPrivileges": "T1548",
        # 防御规避
        "DeleteFile": "T1070",
        "DeleteRegistry": "T1070",
        "TerminateProcess": "T1490",
        # 凭证访问
        "GetUserName": "T1003",
        "GetUserInfo": "T1003",
        # 发现
        "GetSystemInfo": "T1082",
        "GetComputerName": "T1082",
        "EnumProcesses": "T1057",
        # 横向移动
        "CreateFile": "T1021",
        # 数据外泄
        "Send": "T1041",
        "HttpSendRequest": "T1041",
    }

    # 签名名称到 MITRE 技术映射
    SIGNATURE_TECHNIQUE_MAP = {
        "persistence": ["T1547", "T1053", "T1543"],
        "exec": ["T1059", "T1204"],
        "injection": ["T1055", "T1124"],
        "network": ["T1071", "T1001"],
        "anti-vm": ["T1497"],
        "anti-debug": ["T1143"],
        "credential": ["T1003", "T1555"],
        "ransomware": ["T1486"],
        "downloader": "T1105",
        "trojan": ["T1053"],
        "backdoor": ["T1053", "T1071"],
        "worm": ["T1200"],
        "adware": ["T1430"],
    }

    # 战术分类
    TACTIC_TECHNIQUES = {
        "TA0001_initial_access": ["T1190", "T1133", "T1200", "T1566"],
        "TA0002_execution": ["T1059", "T1204", "T1047"],
        "TA0003_persistence": ["T1547", "T1053", "T1543", "T1136"],
        "TA0004_privilege_escalation": ["T1548", "T1134", "T1068"],
        "TA0005_defense_evasion": ["T1070", "T1036", "T1027", "T1562"],
        "TA0006_credential_access": ["T1003", "T1110", "T1555"],
        "TA0007_discovery": ["T1087", "T1082", "T1057", "T1046"],
        "TA0008_lateral_movement": ["T1021", "T1072", "T1080"],
        "TA0009_collection": ["T1005", "T1119", "T1560"],
        "TA0010_exfiltration": ["T1041", "T1048", "T1567"],
        "TA0011_command_and_control": ["T1071", "T1105", "T1132"],
        "TA0012_impact": ["T1486", "T1489", "T1490"],
    }

    @classmethod
    def map_api_to_technique(cls, api_call: str) -> Optional[str]:
        """API 调用映射到技术"""
        return cls.API_TECHNIQUE_MAP.get(api_call)

    @classmethod
    def map_signature_to_techniques(cls, signature_name: str) -> List[str]:
        """签名映射到技术列表"""
        name_lower = signature_name.lower()
        for key, techniques in cls.SIGNATURE_TECHNIQUE_MAP.items():
            if key in name_lower:
                return techniques if isinstance(techniques, list) else [techniques]
        return []

    @classmethod
    def get_tactic_for_technique(cls, technique_id: str) -> Optional[str]:
        """获取技术对应的战术"""
        for tactic, techniques in cls.TACTIC_TECHNIQUES.items():
            if technique_id in techniques:
                return tactic
        return None


# ============================================================================
# 报告解析器
# ============================================================================


class CapeReportParser:
    """CAPE 报告解析器"""

    def __init__(self) -> None:
        self.mitre_mapper = MITREMapper()

    def parse(self, report_json: Dict[str, Any]) -> CapeReport:
        """
        解析 CAPE JSON 报告

        Args:
            report_json: CAPE JSON 报告

        Returns:
            CapeReport: 结构化报告对象
        """
        # 提取基础信息
        info = report_json.get("info", {})
        target = report_json.get("target", {})

        task_id = str(info.get("id", ""))
        sha256 = target.get("sha256", "")
        file_name = target.get("file", {}).get("name", "")
        file_size = target.get("file", {}).get("size", 0)
        file_type = target.get("file", {}).get("type", "")
        duration = info.get("duration", 0)
        malware_family = info.get("family", "")

        # 判定与评分
        verdict = self._determine_verdict(report_json)
        score = info.get("score", 0) / 10.0  # 转换为 0-10

        # 创建报告对象
        report = CapeReport(
            task_id=task_id,
            sha256=sha256,
            verdict=verdict,
            score=score,
            malware_family=malware_family,
            file_name=file_name,
            file_size=file_size,
            file_type=file_type,
            duration=duration,
            raw_report=report_json,
        )

        # 解析各部分
        report.processes = self._parse_processes(report_json)
        report.file_operations = self._parse_file_operations(report_json)
        report.network_connections = self._parse_network_connections(report_json)
        report.registry_changes = self._parse_registry_changes(report_json)
        report.signatures = self._parse_signatures(report_json)
        report.evasion_indicators = self._parse_evasion_indicators(report_json)
        report.iocs = self._extract_iocs(report_json)

        # MITRE ATT&CK 映射
        self._map_mitre_attack(report)

        return report

    def _determine_verdict(self, report_json: Dict[str, Any]) -> Verdict:
        """判定恶意软件结果"""
        info = report_json.get("info", {})
        verdict = info.get("verdict", "").lower()

        if verdict == "malicious":
            return Verdict.MALICIOUS
        if verdict == "suspicious":
            return Verdict.SUSPICIOUS
        if verdict == "benign":
            return Verdict.BENIGN
        # 基于签名和评分推断
        score = report_json.get("info", {}).get("score", 0)
        signatures = report_json.get("signatures", [])

        if score >= 8 or len(signatures) >= 3:
            return Verdict.MALICIOUS
        if score >= 4 or len(signatures) >= 1:
            return Verdict.SUSPICIOUS
        return Verdict.UNKNOWN

    def _parse_processes(self, report_json: Dict[str, Any]) -> List[ProcessInfo]:
        """解析进程信息"""
        processes = []
        behavior = report_json.get("behavior", {})
        process_tree = behavior.get("processtree", [])

        if process_tree:
            for proc in process_tree:
                processes.append(
                    ProcessInfo(
                        pid=proc.get("pid", 0),
                        name=proc.get("name", ""),
                        path=proc.get("path", ""),
                        command=proc.get("command_line", ""),
                        parent_pid=proc.get("parent_pid", 0),
                    )
                )

        return processes

    def _parse_file_operations(self, report_json: Dict[str, Any]) -> List[FileOperation]:
        """解析文件操作"""
        file_ops = []
        behavior = report_json.get("behavior", {})

        # 从 summary 提取
        summary = behavior.get("summary", {})
        file_write = summary.get("file_written", [])
        file_delete = summary.get("file_deleted", [])
        file_read = summary.get("file_read", [])

        for path in file_write:
            file_ops.append(FileOperation(path=path, operation="write"))
        for path in file_delete:
            file_ops.append(FileOperation(path=path, operation="delete"))
        for path in file_read:
            file_ops.append(FileOperation(path=path, operation="read"))

        return file_ops

    def _parse_network_connections(self, report_json: Dict[str, Any]) -> List[NetworkConnection]:
        """解析网络连接"""
        connections = []
        network = report_json.get("network", {})

        # DNS 请求
        dns = network.get("dns", [])
        for entry in dns:
            answers = entry.get("answers", [])
            for answer in answers:
                if answer.get("type") == "A":
                    connections.append(
                        NetworkConnection(
                            protocol="dns",
                            src_ip=entry.get("ip", ""),
                            src_port=0,
                            dst_ip=answer.get("data", ""),
                            dst_port=53,
                            domain=entry.get("request", ""),
                        )
                    )

        # HTTP 会话
        http = network.get("http", [])
        for entry in http:
            connections.append(
                NetworkConnection(
                    protocol="http",
                    src_ip="",
                    src_port=0,
                    dst_ip=entry.get("host", ""),
                    dst_port=80,
                    domain=entry.get("uri", ""),
                )
            )

        # TCP/UDP 连接
        tcp = network.get("tcp", [])
        for entry in tcp:
            connections.append(
                NetworkConnection(
                    protocol="tcp",
                    src_ip=entry.get("src", ""),
                    src_port=entry.get("sport", 0),
                    dst_ip=entry.get("dst", ""),
                    dst_port=entry.get("dport", 0),
                )
            )

        return connections

    def _parse_registry_changes(self, report_json: Dict[str, Any]) -> List[RegistryChange]:
        """解析注册表变更"""
        changes = []
        behavior = report_json.get("behavior", {})
        summary = behavior.get("summary", {})

        reg_set = summary.get("registry_set", [])
        reg_delete = summary.get("registry_deleted", [])

        for entry in reg_set:
            if isinstance(entry, dict):
                changes.append(
                    RegistryChange(
                        key=entry.get("key", ""), value=entry.get("value", ""), operation="set"
                    )
                )
            else:
                changes.append(RegistryChange(key=entry, operation="set"))

        for entry in reg_delete:
            changes.append(RegistryChange(key=entry, operation="delete"))

        return changes

    def _parse_signatures(self, report_json: Dict[str, Any]) -> List[Signature]:
        """解析签名/特征"""
        signatures = []
        report_signatures = report_json.get("signatures", [])

        for sig in report_signatures:
            name = sig.get("name", "")
            description = sig.get("description", "")
            severity_str = sig.get("severity", "medium").lower()

            # 转换严重等级
            severity = Severity.MEDIUM
            if severity_str == "critical":
                severity = Severity.CRITICAL
            elif severity_str == "high":
                severity = Severity.HIGH
            elif severity_str == "low":
                severity = Severity.LOW
            elif severity_str == "info":
                severity = Severity.INFO

            # MITRE 技术映射
            techniques = self.mitre_mapper.map_signature_to_techniques(name)

            signatures.append(
                Signature(
                    name=name,
                    description=description,
                    severity=severity,
                    mitre_techniques=techniques,
                )
            )

        return signatures

    def _parse_evasion_indicators(self, report_json: Dict[str, Any]) -> List[EvasionIndicator]:
        """解析逃逸指标"""
        indicators = []

        # CAPE 逃逸检测
        evasions = report_json.get("evasions", [])
        for ev in evasions:
            indicators.append(
                EvasionIndicator(
                    category="cape_evasion",
                    technique=ev.get("technique", ""),
                    description=ev.get("description", ""),
                    severity=Severity.HIGH,
                    indicators=[ev.get("trigger", "")],
                )
            )

        # 检查虚拟机检测
        behavior = report_json.get("behavior", {})
        summary = behavior.get("summary", {})
        vmdetect = summary.get("vmdetect", [])

        for item in vmdetect:
            indicators.append(
                EvasionIndicator(
                    category="vm_detection",
                    technique="T1497",
                    description=f"VM detection: {item}",
                    severity=Severity.MEDIUM,
                    indicators=[item],
                )
            )

        # 检查调试器检测
        dbgdetect = summary.get("debuggerdetect", [])
        for item in dbgdetect:
            indicators.append(
                EvasionIndicator(
                    category="debugger_detection",
                    technique="T1143",
                    description=f"Debugger detection: {item}",
                    severity=Severity.MEDIUM,
                    indicators=[item],
                )
            )

        return indicators

    def _extract_iocs(self, report_json: Dict[str, Any]) -> List[IOC]:
        """提取 IOC 指标"""
        iocs = []
        target = report_json.get("target", {})

        # 文件哈希
        file_info = target.get("file", {})
        for hash_type in ["md5", "sha1", "sha256", "sha512"]:
            if hash_type in file_info:
                iocs.append(
                    IOC(
                        type="hash",
                        value=file_info[hash_type],
                        context=f"{hash_type.upper()} of submitted file",
                    )
                )

        # 网络 IOC
        network = report_json.get("network", {})
        dns = network.get("dns", [])
        for entry in dns:
            if "request" in entry:
                iocs.append(IOC(type="domain", value=entry["request"], context="DNS query"))

        # HTTP IOC
        http = network.get("http", [])
        for entry in http:
            if "host" in entry:
                iocs.append(IOC(type="ip", value=entry["host"], context="HTTP host"))

        return iocs

    def _map_mitre_attack(self, report: CapeReport) -> None:
        """映射 MITRE ATT&CK"""
        techniques = set()

        # 从签名映射
        for sig in report.signatures:
            for technique in sig.mitre_techniques:
                techniques.add(technique)

        # 从 API 调用映射
        behavior = report.raw_report.get("behavior", {})
        apistats = behavior.get("apistats", {})
        for process_apis in apistats.values():
            for api_call in process_apis.keys():
                technique = self.mitre_mapper.map_api_to_technique(api_call)
                if technique:
                    techniques.add(technique)

        report.mitre_techniques = techniques

        # 映射到战术
        for technique in techniques:
            tactic = self.mitre_mapper.get_tactic_for_technique(technique)
            if tactic:
                report.mitre_tactics.add(tactic)

    def generate_summary(self, report: CapeReport) -> Dict[str, Any]:
        """生成报告摘要"""
        return {
            "task_id": report.task_id,
            "sha256": report.sha256[:16] + "...",
            "verdict": report.verdict.value,
            "score": round(report.score, 2),
            "malware_family": report.malware_family,
            "duration": f"{report.duration}s",
            "processes": len(report.processes),
            "file_operations": len(report.file_operations),
            "network_connections": len(report.network_connections),
            "registry_changes": len(report.registry_changes),
            "signatures": len(report.signatures),
            "evasions": len(report.evasion_indicators),
            "iocs": len(report.iocs),
            "mitre_techniques": list(report.mitre_techniques),
            "mitre_tactics": list(report.mitre_tactics),
        }


# ============================================================================
# 便捷函数
# ============================================================================


def parse_cape_report(report_json: Dict[str, Any]) -> CapeReport:
    """解析 CAPE 报告的便捷函数"""
    parser = CapeReportParser()
    return parser.parse(report_json)


def parse_cape_report_file(file_path: str) -> CapeReport:
    """从文件解析 CAPE 报告"""
    with open(file_path, encoding="utf-8") as f:
        report_json = json.load(f)
    return parse_cape_report(report_json)
