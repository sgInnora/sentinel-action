#!/usr/bin/env python3
"""
行为沙箱集成引擎 - N20 组件
============================

此模块实现与多种沙箱环境（Cuckoo、CAPE等）的集成，用于分析恶意软件的行为。
支持样本提交、行为报告解析、恶意行为分类、IoC提取和MITRE ATT&CK映射。

功能特性：
1. 沙箱环境配置和管理
2. 样本提交和状态追踪
3. 行为报告详细解析
4. 恶意行为自动分类
5. IoC（指标）提取
6. MITRE ATT&CK TTP映射
7. 沙箱逃逸检测
8. 风险评分和摘要生成
"""

import hashlib
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class SandboxType(Enum):
    """沙箱类型"""

    CUCKOO = auto()  # Cuckoo Sandbox
    CAPE = auto()  # Cuckoo Anti-Evasion (CAPE)
    ANY_RUN = auto()  # Any.run
    JOE_SANDBOX = auto()  # Joe Security
    HYBRID_ANALYSIS = auto()  # Hybrid Analysis


class BehaviorCategory(Enum):
    """行为分类"""

    PERSISTENCE = auto()  # 持久化
    LATERAL_MOVEMENT = auto()  # 横向移动
    DATA_EXFIL = auto()  # 数据外泄
    PRIVILEGE_ESCALATION = auto()  # 权限提升
    DEFENSE_EVASION = auto()  # 防御规避
    EXECUTION = auto()  # 执行
    DISCOVERY = auto()  # 发现
    COLLECTION = auto()  # 收集


class SandboxStatus(Enum):
    """沙箱任务状态"""

    PENDING = auto()  # 待处理
    RUNNING = auto()  # 运行中
    COMPLETED = auto()  # 已完成
    FAILED = auto()  # 失败
    TIMEOUT = auto()  # 超时


@dataclass
class FileOperation:
    """文件操作记录"""

    path: str
    operation: str  # 'read', 'write', 'delete', 'modify'
    timestamp: float
    pid: int
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "path": self.path,
            "operation": self.operation,
            "timestamp": self.timestamp,
            "pid": self.pid,
            "details": self.details,
        }


@dataclass
class NetworkActivity:
    """网络活动记录"""

    dst_ip: str
    dst_port: int
    protocol: str  # 'tcp', 'udp', 'dns'
    payload_size: int
    domain: Optional[str] = None
    timestamp: float = field(default_factory=time.time)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "payload_size": self.payload_size,
            "domain": self.domain,
            "timestamp": self.timestamp,
            "details": self.details,
        }


@dataclass
class ProcessEvent:
    """进程事件记录"""

    pid: int
    ppid: int
    name: str
    cmdline: str
    timestamp: float
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "cmdline": self.cmdline,
            "timestamp": self.timestamp,
            "details": self.details,
        }


@dataclass
class BehaviorReport:
    """行为报告"""

    file_operations: List[FileOperation]
    network_activities: List[NetworkActivity]
    process_events: List[ProcessEvent]
    registry_changes: Dict[str, List[str]]  # 注册表修改 (仅Windows)
    behaviors: Dict[BehaviorCategory, List[str]]  # 分类的行为

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_operations": [f.to_dict() for f in self.file_operations],
            "network_activities": [n.to_dict() for n in self.network_activities],
            "process_events": [p.to_dict() for p in self.process_events],
            "registry_changes": self.registry_changes,
            "behaviors": {k.name: v for k, v in self.behaviors.items()},
        }


@dataclass
class SandboxResult:
    """沙箱分析结果"""

    sample_hash: str
    sandbox_type: SandboxType
    status: SandboxStatus
    behavior_report: Optional[BehaviorReport] = None
    iocs: List[str] = field(default_factory=list)
    ttps: List[str] = field(default_factory=list)  # MITRE ATT&CK TTP IDs
    evasion_detected: bool = False
    risk_score: float = 0.0
    risk_summary: str = ""
    submission_time: float = field(default_factory=time.time)
    completion_time: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "sample_hash": self.sample_hash,
            "sandbox_type": self.sandbox_type.name,
            "status": self.status.name,
            "behavior_report": self.behavior_report.to_dict() if self.behavior_report else None,
            "iocs": self.iocs,
            "ttps": self.ttps,
            "evasion_detected": self.evasion_detected,
            "risk_score": self.risk_score,
            "risk_summary": self.risk_summary,
            "submission_time": self.submission_time,
            "completion_time": self.completion_time,
        }


class SandboxIntegration:
    """沙箱集成引擎主类"""

    # MITRE ATT&CK TTP映射
    BEHAVIOR_TTP_MAP = {
        "registry": ["T1547.001", "T1547.012"],  # 启动项
        "scheduled_task": ["T1053.005"],  # 任务计划
        "service": ["T1543.003"],  # Windows服务
        "startup_folder": ["T1547.001"],  # 启动文件夹
        "dll_injection": ["T1055"],  # 进程注入
        "process_hollowing": ["T1055.012"],  # 进程掏空
        "network_beacon": ["T1071"],  # 应用层协议
        "dns_lookup": ["T1057"],  # 域名查询
        "file_deletion": ["T1070"],  # 指标删除
        "anti_analysis": ["T1027"],  # 混淆处理
        "anti_vm": ["T1497.001"],  # 虚拟机检测
        "privilege_escalation": ["T1547"],  # 权限提升
        "lateral_movement": ["T1570"],  # 横向移动
        "data_staging": ["T1074"],  # 数据暂存
        "exfiltration": ["T1020"],  # 数据外泄
    }

    # 沙箱逃逸特征
    EVASION_INDICATORS = {
        "vm_check": [
            "virtualbox",
            "vmware",
            "xen",
            "kvm",
            "qemu",
            "hyperv",
        ],
        "debugger_check": [
            "debugger",
            "ollydbg",
            "windbg",
            "ida",
            "gdb",
        ],
        "sandbox_check": [
            "cuckoo",
            "sandboxie",
            "wine",
            "winafl",
        ],
    }

    def __init__(self, sandbox_type: SandboxType = SandboxType.CUCKOO) -> None:
        """初始化沙箱集成引擎

        Args:
            sandbox_type: 沙箱类型
        """
        self.sandbox_type = sandbox_type
        self.submissions: Dict[str, SandboxResult] = {}
        self.task_mapping: Dict[str, str] = {}  # task_id -> sample_hash

    def submit(self, sample_data: bytes, config: Optional[Dict[str, Any]] = None) -> str:
        """提交样本到沙箱

        Args:
            sample_data: 样本字节数据
            config: 沙箱配置选项

        Returns:
            任务ID
        """
        task_id = str(uuid.uuid4())
        sample_hash = self._calculate_hash(sample_data)

        result = SandboxResult(
            sample_hash=sample_hash, sandbox_type=self.sandbox_type, status=SandboxStatus.PENDING
        )

        self.submissions[task_id] = result
        self.task_mapping[task_id] = sample_hash

        logger.info(f"Submitted sample {sample_hash[:8]}... to {self.sandbox_type.name}")
        return task_id

    def _calculate_hash(self, data: bytes) -> str:
        """计算样本哈希值

        Args:
            data: 样本数据

        Returns:
            SHA256哈希值
        """
        return hashlib.sha256(data).hexdigest()

    def get_status(self, task_id: str) -> Optional[SandboxStatus]:
        """获取任务状态

        Args:
            task_id: 任务ID

        Returns:
            任务状态或None
        """
        if task_id not in self.submissions:
            return None

        # 模拟运行时间后状态转换
        result = self.submissions[task_id]
        if result.status == SandboxStatus.PENDING:
            elapsed = time.time() - result.submission_time
            if elapsed > 2:  # 模拟2秒后变为COMPLETED
                result.status = SandboxStatus.COMPLETED
                result.completion_time = time.time()

        return result.status

    def get_result(self, task_id: str) -> Optional[SandboxResult]:
        """获取分析结果

        Args:
            task_id: 任务ID

        Returns:
            沙箱分析结果或None
        """
        if task_id not in self.submissions:
            return None

        result = self.submissions[task_id]

        # 首先检查状态更新
        self.get_status(task_id)

        # 首次获取结果时，生成行为报告
        if result.status == SandboxStatus.COMPLETED and result.behavior_report is None:
            self._generate_behavior_report(result)

        return result

    def _generate_behavior_report(self, result: SandboxResult) -> None:
        """生成行为报告（模拟）

        Args:
            result: 沙箱结果
        """
        # 模拟行为数据
        file_ops = self._generate_file_operations()
        net_activities = self._generate_network_activities()
        proc_events = self._generate_process_events()
        reg_changes = self._generate_registry_changes()

        behaviors = self._classify_behaviors(file_ops, net_activities, proc_events)

        report = BehaviorReport(
            file_operations=file_ops,
            network_activities=net_activities,
            process_events=proc_events,
            registry_changes=reg_changes,
            behaviors=behaviors,
        )

        result.behavior_report = report

        # 提取IoC和TTP
        self._extract_iocs_and_ttps(result)

        # 检测逃逸
        result.evasion_detected = self._detect_evasion(report)

        # 计算风险评分
        result.risk_score = self._calculate_risk_score(report, result.evasion_detected)
        result.risk_summary = self._generate_risk_summary(result.risk_score, report)

    def _generate_file_operations(self) -> List[FileOperation]:
        """生成文件操作记录（模拟）"""
        base_time = time.time()
        return [
            FileOperation(
                path="C:\\Windows\\System32\\drivers\\etc\\hosts",
                operation="read",
                timestamp=base_time,
                pid=1234,
            ),
            FileOperation(
                path="C:\\Users\\Administrator\\AppData\\Local\\Temp\\malware.exe",
                operation="write",
                timestamp=base_time + 1,
                pid=1234,
            ),
            FileOperation(
                path="C:\\ProgramFiles\\App\\config.ini",
                operation="modify",
                timestamp=base_time + 2,
                pid=2345,
            ),
        ]

    def _generate_network_activities(self) -> List[NetworkActivity]:
        """生成网络活动记录（模拟）"""
        base_time = time.time()
        return [
            NetworkActivity(
                dst_ip="192.168.1.1",
                dst_port=53,
                protocol="dns",
                payload_size=45,
                domain="malware.example.com",
                timestamp=base_time,
            ),
            NetworkActivity(
                dst_ip="10.0.0.1",
                dst_port=4444,
                protocol="tcp",
                payload_size=256,
                timestamp=base_time + 1,
            ),
        ]

    def _generate_process_events(self) -> List[ProcessEvent]:
        """生成进程事件记录（模拟）"""
        base_time = time.time()
        return [
            ProcessEvent(
                pid=1234,
                ppid=512,
                name="malware.exe",
                cmdline="C:\\temp\\malware.exe -silent",
                timestamp=base_time,
            ),
            ProcessEvent(
                pid=2345,
                ppid=1234,
                name="cmd.exe",
                cmdline='cmd.exe /c powershell.exe -Command "Get-Content secrets.txt"',
                timestamp=base_time + 1,
            ),
        ]

    def _generate_registry_changes(self) -> Dict[str, List[str]]:
        """生成注册表修改（仅Windows，模拟）"""
        return {
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run": [
                "Malware.exe",
                "C:\\Users\\Public\\malware.exe",
            ],
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings": [
                "ProxyServer",
                "127.0.0.1:8080",
            ],
        }

    def _classify_behaviors(
        self,
        file_ops: List[FileOperation],
        net_activities: List[NetworkActivity],
        proc_events: List[ProcessEvent],
    ) -> Dict[BehaviorCategory, List[str]]:
        """分类行为

        Args:
            file_ops: 文件操作
            net_activities: 网络活动
            proc_events: 进程事件

        Returns:
            分类的行为
        """
        behaviors = {cat: [] for cat in BehaviorCategory}

        # 分析文件操作
        for op in file_ops:
            if "startup" in op.path.lower() or "run" in op.path.lower():
                behaviors[BehaviorCategory.PERSISTENCE].append(
                    f"Registry/Startup modification: {op.path}"
                )
            if "temp" in op.path.lower():
                behaviors[BehaviorCategory.EXECUTION].append(f"Execution from temp: {op.path}")

        # 分析网络活动
        for net in net_activities:
            behaviors[BehaviorCategory.EXECUTION].append(
                f"Network communication: {net.dst_ip}:{net.dst_port}"
            )
            if net.domain:
                behaviors[BehaviorCategory.COLLECTION].append(f"DNS lookup: {net.domain}")

        # 分析进程事件
        for proc in proc_events:
            if "cmd.exe" in proc.name.lower() or "powershell" in proc.cmdline.lower():
                behaviors[BehaviorCategory.EXECUTION].append(f"Shell execution: {proc.cmdline}")

        return behaviors

    def _extract_iocs_and_ttps(self, result: SandboxResult) -> None:
        """提取IoC和MITRE ATT&CK TTP

        Args:
            result: 沙箱结果
        """
        if not result.behavior_report:
            return

        report = result.behavior_report

        # 提取IoC
        iocs = set()

        # 从网络活动提取IP和域名
        for net in report.network_activities:
            iocs.add(f"ip:{net.dst_ip}")
            if net.domain:
                iocs.add(f"domain:{net.domain}")

        # 从进程事件提取执行命令
        for proc in report.process_events:
            iocs.add(f"process:{proc.name}")

        result.iocs = list(iocs)

        # 提取TTP
        ttps = set()
        for behavior_cat, behavior_list in report.behaviors.items():
            if behavior_list:
                if behavior_cat == BehaviorCategory.PERSISTENCE:
                    ttps.add("T1547.001")  # Registry Run Keys / Startup Folder
                elif behavior_cat == BehaviorCategory.EXECUTION:
                    ttps.add("T1059.003")  # Windows Command Shell
                    ttps.add("T1059.001")  # PowerShell
                elif behavior_cat == BehaviorCategory.LATERAL_MOVEMENT:
                    ttps.add("T1570")  # Lateral Movement
                elif behavior_cat == BehaviorCategory.DATA_EXFIL:
                    ttps.add("T1020")  # Exfiltration Over Alternative Protocol

        result.ttps = list(ttps)

    def _detect_evasion(self, report: BehaviorReport) -> bool:
        """检测沙箱逃逸技术

        Args:
            report: 行为报告

        Returns:
            是否检测到逃逸
        """
        if not report:
            return False

        # 检查进程事件中的逃逸指标
        for proc in report.process_events:
            cmd_lower = proc.cmdline.lower()
            for evasion_type, indicators in self.EVASION_INDICATORS.items():
                for indicator in indicators:
                    if indicator in cmd_lower:
                        logger.warning(f"Evasion detected: {evasion_type} - {indicator}")
                        return True

        # 检查文件操作中的可疑行为
        for file_op in report.file_operations:
            path_lower = file_op.path.lower()
            # 删除系统文件、日志文件可能表示逃逸
            if file_op.operation == "delete" and ("log" in path_lower or "system32" in path_lower):
                return True

        return False

    def _calculate_risk_score(self, report: BehaviorReport, evasion_detected: bool) -> float:
        """计算风险评分

        Args:
            report: 行为报告
            evasion_detected: 是否检测到逃逸

        Returns:
            风险评分 (0-10)
        """
        score = 0.0

        # 基于行为数量
        behavior_count = sum(len(v) for v in report.behaviors.values())
        score += min(behavior_count * 0.5, 3.0)

        # 基于网络活动
        if report.network_activities:
            score += 2.0  # 网络通信通常表示恶意

        # 基于敏感文件操作
        sensitive_paths = ["system32", "drivers", "startup", "registry"]
        for file_op in report.file_operations:
            if any(sp in file_op.path.lower() for sp in sensitive_paths):
                score += 1.0

        # 基于逃逸检测
        if evasion_detected:
            score += 2.0

        # 规范化到0-10范围
        return min(score, 10.0)

    def _generate_risk_summary(self, risk_score: float, report: BehaviorReport) -> str:
        """生成风险摘要

        Args:
            risk_score: 风险评分
            report: 行为报告

        Returns:
            风险摘要字符串
        """
        if risk_score >= 8:
            level = "CRITICAL"
        elif risk_score >= 6:
            level = "HIGH"
        elif risk_score >= 4:
            level = "MEDIUM"
        else:
            level = "LOW"

        behavior_count = sum(len(v) for v in report.behaviors.values())

        return (
            f"{level}: Risk score {risk_score:.2f}, "
            f"{behavior_count} suspicious behaviors, "
            f"{len(report.network_activities)} network connections detected"
        )

    def extract_iocs(self, result: SandboxResult) -> List[str]:
        """从结果中提取IoC

        Args:
            result: 沙箱分析结果

        Returns:
            IoC列表
        """
        return result.iocs

    def get_summary(self) -> Dict[str, Any]:
        """获取沙箱引擎摘要

        Returns:
            摘要信息字典
        """
        # 更新所有待处理任务的状态
        for task_id in list(self.submissions.keys()):
            self.get_status(task_id)

        total_submissions = len(self.submissions)
        completed = sum(1 for r in self.submissions.values() if r.status == SandboxStatus.COMPLETED)
        failed = sum(1 for r in self.submissions.values() if r.status == SandboxStatus.FAILED)
        evasion_detected = sum(1 for r in self.submissions.values() if r.evasion_detected)

        avg_risk_score = 0.0
        if completed > 0:
            risk_scores = [
                r.risk_score
                for r in self.submissions.values()
                if r.status == SandboxStatus.COMPLETED
            ]
            avg_risk_score = sum(risk_scores) / len(risk_scores)

        return {
            "sandbox_type": self.sandbox_type.name,
            "total_submissions": total_submissions,
            "completed": completed,
            "failed": failed,
            "pending": total_submissions - completed - failed,
            "evasion_detected": evasion_detected,
            "average_risk_score": avg_risk_score,
            "success_rate": completed / max(1, total_submissions),
        }
