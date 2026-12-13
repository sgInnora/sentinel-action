#!/usr/bin/env python3

"""
威胁检测引擎模块

此模块实现核心威胁检测引擎，协调各个检测组件的工作，包括规则引擎、内存分析、
行为分析和机器学习检测。它提供统一的接口来执行全面的威胁分析。

作者: Claude
日期: 2025-04-12
"""

import hashlib
import json
import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入相关模块 (try/except防止dynamic模块导入链失败)
from ..core.binary_format_analyzer import BinaryAnalysisResult, BinaryInfo

# 从公共模块导入威胁类型（必须在其他模块导入之前以避免循环导入）
from .threat_types import ThreatSeverity, ThreatType


try:
    from ..dynamic.api_tracer import ApiCallContext, ApiCategory, RiskLevel
    from ..dynamic.dynamic_analyzer_base import ApiCall, DynamicAnalysisResult, ExecutionTrace

    DYNAMIC_AVAILABLE = True
except ImportError:
    DynamicAnalysisResult = ExecutionTrace = ApiCall = None
    ApiCategory = RiskLevel = ApiCallContext = None
    DYNAMIC_AVAILABLE = False

# 导入相关检测模块 (使用条件导入避免循环依赖)
from .behavior_analyzer import BehaviorAnalyzer, BehaviorPattern
from .memory_analyzer import MemoryAnalyzer, MemoryScanResult
from .rule_engine import Rule, RuleEngine, RuleMatch


# 尝试导入可选模块
try:
    from .yara_rules_manager import YaraMatch, YaraRulesManager

    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

try:
    from .ml_detector import MLDetector, PredictionResult

    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

logger = logging.getLogger("binary_analysis.threat_detection.threat_detector")


@dataclass
class Threat:
    """威胁描述"""

    id: str  # 威胁唯一ID
    type: ThreatType  # 威胁类型
    severity: ThreatSeverity  # 严重性级别
    name: str  # 威胁名称
    description: str  # 威胁描述
    evidence: Dict[str, Any] = field(default_factory=dict)  # 证据
    mitigations: List[str] = field(default_factory=list)  # 缓解措施
    references: List[str] = field(default_factory=list)  # 参考资料
    context: Dict[str, Any] = field(default_factory=dict)  # 上下文信息
    tags: List[str] = field(default_factory=list)  # 标签
    timestamp: float = field(default_factory=time.time)  # 检测时间戳

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            威胁字典表示
        """
        return {
            "id": self.id,
            "type": self.type.name,
            "severity": self.severity.name,
            "name": self.name,
            "description": self.description,
            "evidence": self.evidence,
            "mitigations": self.mitigations,
            "references": self.references,
            "context": self.context,
            "tags": self.tags,
            "timestamp": self.timestamp,
        }


@dataclass
class ThreatDetectionResult:
    """威胁检测结果"""

    binary_path: str  # 二进制文件路径
    threats: List[Threat] = field(default_factory=list)  # 检测到的威胁
    scan_info: Dict[str, Any] = field(default_factory=dict)  # 扫描信息
    scan_time: float = field(default_factory=time.time)  # 扫描时间

    # 统计信息
    total_threats: int = 0  # 威胁总数
    severity_counts: Dict[str, int] = field(default_factory=dict)  # 严重性计数
    type_counts: Dict[str, int] = field(default_factory=dict)  # 类型计数

    # 检测结果元数据
    detectors_used: List[str] = field(default_factory=list)  # 使用的检测器
    binary_info: Optional[Dict[str, Any]] = None  # 二进制文件信息
    sha256: Optional[str] = None  # 文件SHA256哈希

    def add_threat(self, threat: Threat) -> None:
        """添加威胁

        Args:
            threat: 威胁对象
        """
        self.threats.append(threat)
        self.total_threats += 1

        # 更新计数器
        severity_name = threat.severity.name
        self.severity_counts[severity_name] = self.severity_counts.get(severity_name, 0) + 1

        type_name = threat.type.name
        self.type_counts[type_name] = self.type_counts.get(type_name, 0) + 1

    def has_critical_threats(self) -> bool:
        """检查是否有严重威胁

        Returns:
            如果有严重或高风险威胁则返回True
        """
        return (
            self.severity_counts.get(ThreatSeverity.CRITICAL.name, 0) > 0
            or self.severity_counts.get(ThreatSeverity.HIGH.name, 0) > 0
        )

    def get_threats_by_type(self, threat_type: ThreatType) -> List[Threat]:
        """按类型获取威胁

        Args:
            threat_type: 威胁类型

        Returns:
            匹配类型的威胁列表
        """
        return [t for t in self.threats if t.type == threat_type]

    def get_threats_by_severity(self, severity: ThreatSeverity) -> List[Threat]:
        """按严重性获取威胁

        Args:
            severity: 严重性级别

        Returns:
            匹配严重性的威胁列表
        """
        return [t for t in self.threats if t.severity == severity]

    def calculate_risk_score(self) -> float:
        """计算整体风险评分

        Returns:
            0-100之间的风险评分
        """
        if not self.threats:
            return 0.0

        # 各级别威胁的权重
        weights = {
            ThreatSeverity.CRITICAL.name: 100,
            ThreatSeverity.HIGH.name: 75,
            ThreatSeverity.MEDIUM.name: 50,
            ThreatSeverity.LOW.name: 25,
            ThreatSeverity.INFO.name: 5,
        }

        # 计算加权分数
        total_score = 0
        for severity, count in self.severity_counts.items():
            total_score += weights.get(severity, 0) * count

        # 归一化到0-100
        max_possible = 100 * self.total_threats
        normalized_score = min(100, (total_score / max(1, max_possible)) * 100)

        return normalized_score

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            结果字典表示
        """
        return {
            "binary_path": self.binary_path,
            "threats": [t.to_dict() for t in self.threats],
            "scan_info": self.scan_info,
            "scan_time": self.scan_time,
            "total_threats": self.total_threats,
            "severity_counts": self.severity_counts,
            "type_counts": self.type_counts,
            "detectors_used": self.detectors_used,
            "binary_info": self.binary_info,
            "sha256": self.sha256,
            "risk_score": self.calculate_risk_score(),
        }

    def save_report(self, output_path: Optional[str] = None) -> str:
        """保存检测报告

        Args:
            output_path: 输出文件路径

        Returns:
            保存的文件路径
        """
        if not output_path:
            binary_name = os.path.basename(self.binary_path)
            output_path = f"threat_report_{binary_name}_{int(self.scan_time)}.json"

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)

        return output_path


class ThreatDetector:
    """威胁检测引擎"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化威胁检测器

        Args:
            config: 配置参数字典
        """
        self.config = config or {}

        # 初始化检测组件
        self.rule_engine = RuleEngine(self.config.get("rules", {}))
        self.memory_analyzer = MemoryAnalyzer(self.config.get("memory", {}))
        self.behavior_analyzer = BehaviorAnalyzer(self.config.get("behavior", {}))

        # 初始化可选组件
        if YARA_AVAILABLE:
            self.yara_manager = YaraRulesManager(self.config.get("yara", {}))
        else:
            self.yara_manager = None

        if ML_AVAILABLE:
            self.ml_detector = MLDetector(self.config.get("ml", {}))
        else:
            self.ml_detector = None

        # 加载内置规则和模式
        self._load_builtin_rules()
        self._load_builtin_patterns()

    def _load_builtin_rules(self) -> None:
        """加载内置规则"""
        # 代码注入规则
        self.rule_engine.add_rule(
            Rule(
                name="WriteProcessMemory+CreateRemoteThread代码注入",
                description="检测到经典的代码注入模式，使用WriteProcessMemory和CreateRemoteThread",
                rule_type="api_sequence",
                pattern=[
                    "OpenProcess",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                ],
                severity=ThreatSeverity.HIGH,
                threat_type=ThreatType.CODE_INJECTION,
            )
        )

        # 敏感文件访问规则
        self.rule_engine.add_rule(
            Rule(
                name="访问系统敏感文件",
                description="检测到程序试图访问系统敏感文件",
                rule_type="api_parameter",
                api_name="fopen",
                parameter="path",
                pattern=["/etc/passwd", "/etc/shadow", "/etc/hosts", "/proc/self/maps"],
                severity=ThreatSeverity.MEDIUM,
                threat_type=ThreatType.INFORMATION_THEFT,
            )
        )

        # 注册表自启动规则
        self.rule_engine.add_rule(
            Rule(
                name="注册表自启动项设置",
                description="检测到程序设置启动项，以实现持久化",
                rule_type="api_parameter",
                api_name="RegSetValueEx",
                parameter="lpValueName",
                pattern=["Run", "RunOnce"],
                severity=ThreatSeverity.MEDIUM,
                threat_type=ThreatType.PRIVILEGE_ESCALATION,
            )
        )

        # 反调试技术规则
        self.rule_engine.add_rule(
            Rule(
                name="反调试技术",
                description="检测到程序使用反调试技术，试图检测或逃避分析",
                rule_type="api_name",
                pattern=[
                    "IsDebuggerPresent",
                    "CheckRemoteDebuggerPresent",
                    "NtQueryInformationProcess",
                ],
                severity=ThreatSeverity.MEDIUM,
                threat_type=ThreatType.ANTI_ANALYSIS,
            )
        )

        # 内存执行规则
        self.rule_engine.add_rule(
            Rule(
                name="可执行内存分配",
                description="检测到程序分配了具有执行权限的内存，可能用于动态代码执行",
                rule_type="api_parameter",
                api_name="VirtualAlloc",
                parameter="flProtect",
                pattern=["PAGE_EXECUTE", "PAGE_EXECUTE_READ", "PAGE_EXECUTE_READWRITE"],
                severity=ThreatSeverity.MEDIUM,
                threat_type=ThreatType.SUSPICIOUS_BEHAVIOR,
            )
        )

        # 隐蔽加密流量规则
        self.rule_engine.add_rule(
            Rule(
                name="隐蔽的网络通信",
                description="检测到程序创建隐蔽网络连接，可能尝试规避监控",
                rule_type="api_sequence",
                pattern=["CryptEncrypt", "socket", "connect", "send"],
                severity=ThreatSeverity.MEDIUM,
                threat_type=ThreatType.NETWORK_ATTACK,
            )
        )

    def _load_builtin_patterns(self) -> None:
        """加载内置模式"""
        # 内存模式
        self.memory_analyzer.add_pattern(
            "shellcode_signature", b"\x55\x8b\xec\x83\xec", "常见shellcode序言"
        )
        self.memory_analyzer.add_pattern("stack_pivot", b"\x94\x89\xe5", "栈转移技术")
        self.memory_analyzer.add_pattern(
            "egghunter", b"\x66\x81\xca\xff\x0f\x42\x52\x6a\x02", "EggHunter特征"
        )

        # 行为模式
        self.behavior_analyzer.add_pattern(
            name="Process Hollowing",
            description="进程镂空技术，创建一个暂停的进程并替换其内存区域",
            sequence=[
                "CreateProcess",
                "NtUnmapViewOfSection",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "SetThreadContext",
                "ResumeThread",
            ],
            severity=ThreatSeverity.HIGH,
            threat_type=ThreatType.CODE_INJECTION,
        )

        self.behavior_analyzer.add_pattern(
            name="Keylogger Behavior",
            description="键盘记录器行为，设置键盘钩子并记录按键",
            sequence=["SetWindowsHookEx", "CallNextHookEx", "fopen", "fwrite"],
            severity=ThreatSeverity.HIGH,
            threat_type=ThreatType.KEYLOGGER,
        )

        self.behavior_analyzer.add_pattern(
            name="反虚拟机技术",
            description="检测虚拟机环境的技术",
            sequence=["GetSystemFirmwareTable", "FindWindow", "CreateFile"],
            params={"FindWindow": ["VMwareTrackingWndClass", "VBoxTrayToolWndClass"]},
            severity=ThreatSeverity.MEDIUM,
            threat_type=ThreatType.ANTI_ANALYSIS,
        )

    def detect_threats(
        self, binary_path: str, options: Dict[str, Any] = None
    ) -> ThreatDetectionResult:
        """检测二进制文件中的威胁

        Args:
            binary_path: 二进制文件路径
            options: 检测选项

        Returns:
            威胁检测结果
        """
        if options is None:
            options = {}
        # 创建检测结果对象
        result = ThreatDetectionResult(binary_path=binary_path)

        # 计算文件哈希
        result.sha256 = self._calculate_file_hash(binary_path)

        # 记录检测器信息
        result.detectors_used = ["RuleEngine", "MemoryAnalyzer", "BehaviorAnalyzer"]
        if self.yara_manager:
            result.detectors_used.append("YaraRulesManager")
        if self.ml_detector:
            result.detectors_used.append("MLDetector")

        # 获取静态分析结果(如果提供)
        static_result = options.get("static_result")
        if static_result:
            result.binary_info = self._extract_binary_info(static_result)

        # 获取动态分析结果(如果提供)
        dynamic_result = options.get("dynamic_result")

        # 扫描信息
        result.scan_info = {
            "scan_options": options,
            "start_time": time.time(),
            "detectors": result.detectors_used,
            "static_analysis": static_result is not None,
            "dynamic_analysis": dynamic_result is not None,
        }

        # 执行威胁检测
        try:
            # 规则引擎检测
            rule_threats = self._detect_with_rules(binary_path, static_result, dynamic_result)
            for threat in rule_threats:
                result.add_threat(threat)

            # 内存分析
            if dynamic_result:
                memory_threats = self._analyze_memory(binary_path, dynamic_result)
                for threat in memory_threats:
                    result.add_threat(threat)

            # 行为分析
            if dynamic_result:
                behavior_threats = self._analyze_behavior(binary_path, dynamic_result)
                for threat in behavior_threats:
                    result.add_threat(threat)

            # YARA规则检测
            if self.yara_manager:
                yara_threats = self._detect_with_yara(binary_path)
                for threat in yara_threats:
                    result.add_threat(threat)

            # 机器学习检测
            if self.ml_detector and options.get("use_ml", True):
                ml_threats = self._detect_with_ml(binary_path, static_result, dynamic_result)
                for threat in ml_threats:
                    result.add_threat(threat)

            # 更新扫描信息
            result.scan_info["end_time"] = time.time()
            result.scan_info["duration"] = (
                result.scan_info["end_time"] - result.scan_info["start_time"]
            )
            result.scan_info["success"] = True

        except Exception as e:
            logger.error(f"威胁检测过程中出错: {e!s}")
            result.scan_info["success"] = False
            result.scan_info["error"] = str(e)

        return result

    def _calculate_file_hash(self, file_path: str) -> str:
        """计算文件SHA256哈希

        Args:
            file_path: 文件路径

        Returns:
            SHA256哈希字符串
        """
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def _extract_binary_info(self, static_result: BinaryAnalysisResult) -> Dict[str, Any]:
        """从静态分析结果提取二进制信息

        Args:
            static_result: 静态分析结果

        Returns:
            二进制文件信息字典
        """
        info = {}

        if hasattr(static_result, "binary_info"):
            binary_info = static_result.binary_info
            info["file_type"] = binary_info.type.name if hasattr(binary_info, "type") else "UNKNOWN"
            info["architecture"] = (
                binary_info.arch.name if hasattr(binary_info, "arch") else "UNKNOWN"
            )
            info["entry_point"] = (
                hex(binary_info.entry_point) if hasattr(binary_info, "entry_point") else None
            )
            info["image_base"] = (
                hex(binary_info.image_base) if hasattr(binary_info, "image_base") else None
            )

        if hasattr(static_result, "sections"):
            info["sections"] = [
                {
                    "name": section.name,
                    "address": hex(section.address),
                    "size": section.size,
                    "entropy": section.entropy,
                }
                for section in static_result.sections
            ]

        return info

    def _detect_with_rules(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        dynamic_result: Optional[DynamicAnalysisResult] = None,
    ) -> List[Threat]:
        """使用规则引擎检测威胁

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            dynamic_result: 动态分析结果

        Returns:
            检测到的威胁列表
        """
        threats = []

        # 使用规则引擎对静态结果进行分析
        if static_result:
            static_matches = self.rule_engine.match_static_rules(static_result)
            for match in static_matches:
                threat_id = f"RULE-S-{match.rule.name}-{int(time.time())}"
                threat = Threat(
                    id=threat_id,
                    type=match.rule.threat_type,
                    severity=match.rule.severity,
                    name=match.rule.name,
                    description=match.rule.description,
                    evidence={
                        "rule_type": match.rule.rule_type,
                        "match_details": match.details,
                        "match_location": match.location,
                    },
                )
                threats.append(threat)

        # 使用规则引擎对动态结果进行分析
        if dynamic_result:
            dynamic_matches = self.rule_engine.match_dynamic_rules(dynamic_result)
            for match in dynamic_matches:
                threat_id = f"RULE-D-{match.rule.name}-{int(time.time())}"

                # 提取详细证据
                evidence = {"rule_type": match.rule.rule_type, "match_details": match.details}

                # 对于API调用序列，添加调用详情
                if match.rule.rule_type == "api_sequence" and "api_calls" in match.details:
                    api_calls = []
                    for call_id in match.details["api_calls"]:
                        if hasattr(dynamic_result, "api_calls") and call_id < len(
                            dynamic_result.api_calls
                        ):
                            call = dynamic_result.api_calls[call_id]
                            api_calls.append(
                                {
                                    "api": call.name,
                                    "module": call.module,
                                    "args": {k: str(v) for k, v in call.arguments.items()},
                                    "return": str(call.return_value),
                                }
                            )
                    evidence["call_sequence"] = api_calls

                threat = Threat(
                    id=threat_id,
                    type=match.rule.threat_type,
                    severity=match.rule.severity,
                    name=match.rule.name,
                    description=match.rule.description,
                    evidence=evidence,
                )
                threats.append(threat)

        return threats

    def _analyze_memory(
        self, binary_path: str, dynamic_result: DynamicAnalysisResult
    ) -> List[Threat]:
        """分析内存获取威胁

        Args:
            binary_path: 二进制文件路径
            dynamic_result: 动态分析结果

        Returns:
            检测到的威胁列表
        """
        threats = []

        # 提取内存访问
        memory_accesses = {}
        for trace in dynamic_result.traces:
            for access in trace.memory_accesses:
                if not access.is_read and access.value:
                    # 仅关注写入操作
                    addr = access.address
                    if addr not in memory_accesses:
                        memory_accesses[addr] = []
                    memory_accesses[addr].append(access)

        # 创建内存区域列表
        memory_regions = []
        for addr, accesses in memory_accesses.items():
            # 合并同一地址的多次写入
            combined_data = b"".join([a.value for a in accesses if a.value])
            if len(combined_data) > 16:  # 忽略很小的写入
                memory_regions.append(
                    {"address": addr, "data": combined_data, "accesses": accesses}
                )

        # 使用内存分析器扫描内存区域
        for region in memory_regions:
            scan_result = self.memory_analyzer.scan_memory(region["data"])

            # 处理扫描结果
            for pattern_match in scan_result.matches:
                threat_id = f"MEM-{pattern_match.pattern_name}-{int(time.time())}"

                # 确定威胁类型和严重性
                if "shellcode" in pattern_match.pattern_name.lower():
                    threat_type = ThreatType.CODE_INJECTION
                    severity = ThreatSeverity.HIGH
                elif "stack_pivot" in pattern_match.pattern_name.lower():
                    threat_type = ThreatType.VULNERABILITY
                    severity = ThreatSeverity.HIGH
                else:
                    threat_type = ThreatType.SUSPICIOUS_BEHAVIOR
                    severity = ThreatSeverity.MEDIUM

                threat = Threat(
                    id=threat_id,
                    type=threat_type,
                    severity=severity,
                    name=f"检测到可疑内存模式: {pattern_match.pattern_name}",
                    description=f"在内存地址0x{region['address']:x}处发现可疑代码模式",
                    evidence={
                        "memory_address": hex(region["address"]),
                        "pattern": pattern_match.pattern_name,
                        "description": pattern_match.description,
                        "offset": pattern_match.offset,
                        "data_sample": region["data"][:64].hex(),  # 包含部分数据样本
                    },
                )
                threats.append(threat)

        return threats

    def _analyze_behavior(
        self, binary_path: str, dynamic_result: DynamicAnalysisResult
    ) -> List[Threat]:
        """分析行为获取威胁

        Args:
            binary_path: 二进制文件路径
            dynamic_result: 动态分析结果

        Returns:
            检测到的威胁列表
        """
        threats = []

        # 提取API调用序列
        api_calls = []
        if hasattr(dynamic_result, "api_calls"):
            api_calls = dynamic_result.api_calls
        elif dynamic_result.traces:
            # 从轨迹中合并API调用
            for trace in dynamic_result.traces:
                api_calls.extend(trace.api_calls)

        # 使用行为分析器检查API调用
        behavior_matches = self.behavior_analyzer.analyze(api_calls)

        # 处理匹配结果
        for match in behavior_matches:
            threat_id = f"BEH-{match.pattern.name}-{int(time.time())}"

            # 提取证据
            evidence = {
                "pattern_name": match.pattern.name,
                "description": match.pattern.description,
                "severity": match.pattern.severity.name,
                "api_sequence": [],
            }

            # 添加API调用详情
            for call_idx in match.matched_indexes:
                if call_idx < len(api_calls):
                    call = api_calls[call_idx]
                    evidence["api_sequence"].append(
                        {
                            "api": call.name,
                            "module": call.module,
                            "args": {k: str(v) for k, v in call.arguments.items()},
                            "return": str(call.return_value),
                        }
                    )

            threat = Threat(
                id=threat_id,
                type=match.pattern.threat_type,
                severity=match.pattern.severity,
                name=match.pattern.name,
                description=match.pattern.description,
                evidence=evidence,
            )
            threats.append(threat)

        return threats

    def _detect_with_yara(self, binary_path: str) -> List[Threat]:
        """使用YARA规则检测威胁

        Args:
            binary_path: 二进制文件路径

        Returns:
            检测到的威胁列表
        """
        threats = []

        if not self.yara_manager:
            return threats

        # 使用YARA扫描文件
        matches = self.yara_manager.scan_file(binary_path)

        # 处理匹配结果
        for match in matches:
            threat_id = f"YARA-{match.rule_name}-{int(time.time())}"

            # 从YARA规则元数据提取威胁信息
            metadata = match.meta or {}

            # 获取威胁类型和严重性
            try:
                threat_type = ThreatType[metadata.get("threat_type", "UNKNOWN")]
            except (KeyError, ValueError):
                threat_type = ThreatType.UNKNOWN

            try:
                severity = ThreatSeverity[metadata.get("severity", "MEDIUM")]
            except (KeyError, ValueError):
                severity = ThreatSeverity.MEDIUM

            # 提取描述
            description = metadata.get("description", f"符合YARA规则: {match.rule_name}")

            # 提取证据
            evidence = {"rule_name": match.rule_name, "meta": metadata, "strings": []}

            # 添加匹配的字符串
            for string_id, instances in match.strings.items():
                for offset, matched_data in instances:
                    evidence["strings"].append(
                        {
                            "id": string_id,
                            "offset": offset,
                            "data": (
                                matched_data.hex()
                                if isinstance(matched_data, bytes)
                                else matched_data
                            ),
                        }
                    )

            threat = Threat(
                id=threat_id,
                type=threat_type,
                severity=severity,
                name=f"YARA规则匹配: {match.rule_name}",
                description=description,
                evidence=evidence,
                references=(
                    metadata.get("references", []).split(",")
                    if isinstance(metadata.get("references", ""), str)
                    else []
                ),
            )
            threats.append(threat)

        return threats

    def _detect_with_ml(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        dynamic_result: Optional[DynamicAnalysisResult] = None,
    ) -> List[Threat]:
        """使用机器学习模型检测威胁

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            dynamic_result: 动态分析结果

        Returns:
            检测到的威胁列表
        """
        threats = []

        if not self.ml_detector:
            return threats

        # 使用ML检测器分析文件
        prediction = self.ml_detector.predict(binary_path, static_result, dynamic_result)

        # 处理预测结果
        if prediction.is_malicious and prediction.confidence > 0.6:  # 设置一个置信度阈值
            threat_id = f"ML-{prediction.model_name}-{int(time.time())}"

            # 确定威胁类型和严重性
            threat_type = ThreatType.MALWARE

            # 根据置信度确定严重性
            if prediction.confidence > 0.9:
                severity = ThreatSeverity.HIGH
            elif prediction.confidence > 0.75:
                severity = ThreatSeverity.MEDIUM
            else:
                severity = ThreatSeverity.LOW

            # 提取主要特征
            top_features = (
                prediction.feature_importance[:5] if prediction.feature_importance else []
            )

            threat = Threat(
                id=threat_id,
                type=threat_type,
                severity=severity,
                name="机器学习检测到恶意行为",
                description=f"模型{prediction.model_name}将此文件识别为恶意软件，置信度为{prediction.confidence:.2f}",
                evidence={
                    "model": prediction.model_name,
                    "confidence": prediction.confidence,
                    "prediction": prediction.prediction,
                    "top_features": top_features,
                    "model_details": prediction.model_details,
                },
            )
            threats.append(threat)

        return threats

    def analyze_memory_dump(
        self, memory_data: bytes, metadata: Optional[Dict[str, Any]] = None
    ) -> MemoryScanResult:
        """分析内存转储获取威胁

        Args:
            memory_data: 内存数据
            metadata: 内存元数据(可选)

        Returns:
            内存扫描结果
        """
        return self.memory_analyzer.scan_memory(memory_data, metadata)

    def analyze_api_sequences(
        self, api_calls: List[ApiCall], context: Optional[Dict[str, Any]] = None
    ) -> List[Threat]:
        """分析API调用序列

        Args:
            api_calls: API调用列表
            context: 额外上下文信息(可选)

        Returns:
            检测到的威胁列表
        """
        threats = []

        # 使用行为分析器检查API调用
        behavior_matches = self.behavior_analyzer.analyze(api_calls, context)

        # 处理匹配结果
        for match in behavior_matches:
            threat_id = f"API-{match.pattern.name}-{int(time.time())}"

            # 提取证据
            evidence = {
                "pattern_name": match.pattern.name,
                "description": match.pattern.description,
                "api_sequence": [],
            }

            # 添加API调用详情
            for call_idx in match.matched_indexes:
                if call_idx < len(api_calls):
                    call = api_calls[call_idx]
                    evidence["api_sequence"].append(
                        {
                            "api": call.name,
                            "module": call.module,
                            "args": call.arguments,
                            "return": call.return_value,
                        }
                    )

            threat = Threat(
                id=threat_id,
                type=match.pattern.threat_type,
                severity=match.pattern.severity,
                name=match.pattern.name,
                description=match.pattern.description,
                evidence=evidence,
            )
            threats.append(threat)

        return threats

    def detect_vulnerability(
        self, binary_path: str, static_result: Optional[BinaryAnalysisResult] = None
    ) -> List[Threat]:
        """检测二进制漏洞

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果(可选)

        Returns:
            检测到的威胁列表
        """
        # 此功能留待未来实现
        # 目前返回空列表
        return []

    def detect_malware_patterns(self, binary_data: bytes, heuristics: bool = True) -> List[Threat]:
        """检测恶意软件模式

        Args:
            binary_data: 二进制数据
            heuristics: 是否使用启发式检测

        Returns:
            检测到的威胁列表
        """
        threats = []

        # 使用YARA规则扫描二进制数据
        if self.yara_manager:
            matches = self.yara_manager.scan_data(binary_data)

            # 处理匹配结果
            for match in matches:
                threat_id = f"MAL-{match.rule_name}-{int(time.time())}"

                # 从YARA规则元数据提取威胁信息
                metadata = match.meta or {}

                # 获取威胁类型和严重性
                try:
                    threat_type = ThreatType[metadata.get("threat_type", "MALWARE")]
                except (KeyError, ValueError):
                    threat_type = ThreatType.MALWARE

                try:
                    severity = ThreatSeverity[metadata.get("severity", "MEDIUM")]
                except (KeyError, ValueError):
                    severity = ThreatSeverity.MEDIUM

                # 提取描述
                description = metadata.get("description", f"符合恶意软件规则: {match.rule_name}")

                threat = Threat(
                    id=threat_id,
                    type=threat_type,
                    severity=severity,
                    name=f"恶意软件模式: {match.rule_name}",
                    description=description,
                    evidence={
                        "rule_name": match.rule_name,
                        "meta": metadata,
                        "match_count": len(match.strings) if hasattr(match, "strings") else 0,
                    },
                )
                threats.append(threat)

        # 使用启发式检测(如果启用)
        if heuristics:
            # 检查已知的恶意软件特征字节序列
            known_patterns = [
                (b"MZ\x90\x00\x03\x00\x00\x00\x04", "DOS MZ头部异常", ThreatType.MALWARE),
                (b"This program cannot be run in DOS mode", "DOS stub消息", ThreatType.MALWARE),
                (
                    b"\x00Virtual Protect\x00",
                    "使用VirtualProtect API",
                    ThreatType.SUSPICIOUS_BEHAVIOR,
                ),
                (b"\x00LoadLibrary\x00", "动态库加载", ThreatType.SUSPICIOUS_BEHAVIOR),
                (b"\x00CreateProcess\x00", "创建进程", ThreatType.SUSPICIOUS_BEHAVIOR),
                (b"\x00cmd.exe\x00", "命令行执行", ThreatType.SUSPICIOUS_BEHAVIOR),
                (b"\x00WScript\x00", "脚本引擎", ThreatType.SUSPICIOUS_BEHAVIOR),
                (
                    b"\x00HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "启动项注册表",
                    ThreatType.SUSPICIOUS_BEHAVIOR,
                ),
            ]

            for pattern, description, threat_type in known_patterns:
                if pattern in binary_data:
                    threat_id = f"HEU-{description}-{int(time.time())}"

                    threat = Threat(
                        id=threat_id,
                        type=threat_type,
                        severity=ThreatSeverity.MEDIUM,
                        name=f"启发式检测: {description}",
                        description=f"在二进制文件中发现可疑特征: {description}",
                        evidence={
                            "pattern": pattern.decode("utf-8", errors="replace"),
                            "description": description,
                            "detection_method": "heuristic",
                        },
                    )
                    threats.append(threat)

            # 检查熵值(高熵可能表示加密或打包)
            try:
                import math

                chunk_size = min(1024 * 1024, len(binary_data))  # 最多检查1MB
                entropy = self._calculate_entropy(binary_data[:chunk_size])

                if entropy > 7.5:  # 非常高的熵值
                    threat = Threat(
                        id=f"HEU-HighEntropy-{int(time.time())}",
                        type=ThreatType.PACKER,
                        severity=ThreatSeverity.MEDIUM,
                        name="检测到高熵值，可能是壳或加密器",
                        description=f"二进制数据的熵值为{entropy:.2f}，表明可能使用了加密、压缩或打包技术",
                        evidence={"entropy": entropy, "detection_method": "entropy_analysis"},
                    )
                    threats.append(threat)
            except Exception as e:
                logger.warning(f"熵值计算失败: {e!s}")

        return threats

    def _calculate_entropy(self, data: bytes) -> float:
        """计算数据的熵值

        Args:
            data: 二进制数据

        Returns:
            熵值(0-8)
        """
        import math

        if not data:
            return 0.0

        # 计算每个字节的频率
        byte_counts = {}
        for byte in data:
            if byte not in byte_counts:
                byte_counts[byte] = 0
            byte_counts[byte] += 1

        # 计算熵值
        entropy = 0.0
        for count in byte_counts.values():
            probability = count / len(data)
            entropy -= probability * math.log2(probability)

        return entropy

    def generate_report(
        self, detection_results: ThreatDetectionResult, output_format: str = "json"
    ) -> str:
        """生成检测报告

        Args:
            detection_results: 威胁检测结果
            output_format: 输出格式(json, html, markdown)

        Returns:
            报告内容
        """
        if output_format == "json":
            # 返回JSON格式
            return json.dumps(detection_results.to_dict(), indent=2, ensure_ascii=False)

        if output_format == "markdown":
            # 生成Markdown报告
            return self._generate_markdown_report(detection_results)

        if output_format == "html":
            # 生成HTML报告
            return self._generate_html_report(detection_results)

        # 默认返回JSON
        return json.dumps(detection_results.to_dict(), indent=2, ensure_ascii=False)

    def _generate_markdown_report(self, results: ThreatDetectionResult) -> str:
        """生成Markdown格式报告

        Args:
            results: 威胁检测结果

        Returns:
            Markdown格式的报告
        """
        binary_name = os.path.basename(results.binary_path)
        risk_score = results.calculate_risk_score()

        # 构建报告头部
        report = f"# 威胁检测报告: {binary_name}\n\n"
        report += f"**生成时间:** {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(results.scan_time))}\n\n"
        report += f"**风险评分:** {risk_score:.1f}/100\n\n"

        # 摘要部分
        report += "## 摘要\n\n"
        report += f"- **文件路径:** {results.binary_path}\n"
        report += f"- **SHA256:** {results.sha256}\n"
        report += f"- **检测到的威胁:** {results.total_threats}\n"

        # 威胁严重性统计
        report += "### 威胁严重性分布\n\n"
        for severity, count in sorted(
            results.severity_counts.items(),
            key=lambda x: ThreatSeverity[x[0]].value if x[0] in ThreatSeverity.__members__ else 0,
            reverse=True,
        ):
            report += f"- **{severity}:** {count}\n"

        # 威胁类型统计
        report += "\n### 威胁类型分布\n\n"
        for threat_type, count in results.type_counts.items():
            report += f"- **{threat_type}:** {count}\n"

        # 详细威胁信息
        report += "\n## 详细威胁信息\n\n"

        # 按严重性对威胁排序
        sorted_threats = sorted(
            results.threats,
            key=lambda x: x.severity.value if hasattr(x.severity, "value") else 0,
            reverse=True,
        )

        for i, threat in enumerate(sorted_threats):
            report += f"### {i + 1}. {threat.name}\n\n"
            report += f"- **ID:** {threat.id}\n"
            report += f"- **类型:** {threat.type.name}\n"
            report += f"- **严重性:** {threat.severity.name}\n"
            report += f"- **描述:** {threat.description}\n"

            # 证据
            if threat.evidence:
                report += "\n#### 证据\n\n"
                report += "```json\n"
                report += json.dumps(threat.evidence, indent=2, ensure_ascii=False)
                report += "\n```\n"

            # 缓解措施
            if threat.mitigations:
                report += "\n#### 缓解措施\n\n"
                for m in threat.mitigations:
                    report += f"- {m}\n"

            # 参考资料
            if threat.references:
                report += "\n#### 参考资料\n\n"
                for r in threat.references:
                    report += f"- {r}\n"

            report += "\n---\n\n"

        # 扫描信息
        report += "## 扫描信息\n\n"
        report += f"- **扫描开始时间:** {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(results.scan_info.get('start_time', 0)))}\n"
        report += f"- **扫描持续时间:** {results.scan_info.get('duration', 0):.2f} 秒\n"
        report += f"- **使用的检测器:** {', '.join(results.detectors_used)}\n"

        return report

    def _generate_html_report(self, results: ThreatDetectionResult) -> str:
        """生成HTML格式报告

        Args:
            results: 威胁检测结果

        Returns:
            HTML格式的报告
        """
        # 将Markdown报告转换为HTML
        # 这里使用简单的替换转换，实际应用可使用markdown库
        markdown_report = self._generate_markdown_report(results)

        # 简单HTML头部和样式
        html_report = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>威胁检测报告: {os.path.basename(results.binary_path)}</title>
    <style>
        body {{ font-family: Arial, sans-serif; line-height: 1.6; max-width: 1000px; margin: 0 auto; padding: 20px; }}
        h1 {{ color: #2c3e50; border-bottom: 1px solid #eee; padding-bottom: 10px; }}
        h2 {{ color: #3498db; margin-top: 30px; }}
        h3 {{ color: #2980b9; }}
        h4 {{ color: #16a085; }}
        pre {{ background-color: #f8f9fa; padding: 10px; border-radius: 4px; overflow-x: auto; }}
        .threat-critical {{ background-color: #ffebee; border-left: 5px solid #c62828; padding: 10px; margin: 10px 0; }}
        .threat-high {{ background-color: #fff8e1; border-left: 5px solid #ff8f00; padding: 10px; margin: 10px 0; }}
        .threat-medium {{ background-color: #fffde7; border-left: 5px solid #ffd600; padding: 10px; margin: 10px 0; }}
        .threat-low {{ background-color: #f1f8e9; border-left: 5px solid #7cb342; padding: 10px; margin: 10px 0; }}
        .threat-info {{ background-color: #e3f2fd; border-left: 5px solid #1976d2; padding: 10px; margin: 10px 0; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
"""

        # 替换Markdown为HTML
        # 标题
        markdown_report = re.sub(r"^# (.*?)$", r"<h1>\1</h1>", markdown_report, flags=re.MULTILINE)
        markdown_report = re.sub(r"^## (.*?)$", r"<h2>\1</h2>", markdown_report, flags=re.MULTILINE)
        markdown_report = re.sub(
            r"^### (.*?)$", r"<h3>\1</h3>", markdown_report, flags=re.MULTILINE
        )
        markdown_report = re.sub(
            r"^#### (.*?)$", r"<h4>\1</h4>", markdown_report, flags=re.MULTILINE
        )

        # 列表
        markdown_report = re.sub(r"^- (.*?)$", r"<li>\1</li>", markdown_report, flags=re.MULTILINE)
        markdown_report = re.sub(r"<li>(.*?)<\/li>\n<li>", r"<li>\1</li>\n<li>", markdown_report)
        markdown_report = re.sub(r"\n\n<li>", r"\n\n<ul>\n<li>", markdown_report)
        markdown_report = re.sub(r"<\/li>\n\n", r"</li>\n</ul>\n\n", markdown_report)

        # 代码块
        markdown_report = re.sub(
            r"```json\n(.*?)\n```",
            r'<pre><code class="language-json">\1</code></pre>',
            markdown_report,
            flags=re.DOTALL,
        )

        # 分隔线
        markdown_report = re.sub(r"^---$", r"<hr>", markdown_report, flags=re.MULTILINE)

        # 格式化威胁严重性样式
        for threat in results.threats:
            severity = threat.severity.name
            threat_html_class = f"threat-{severity.lower()}"

            # 替换威胁块为带样式的div
            threat_pattern = rf"<h3>\d+\. {re.escape(threat.name)}</h3>"
            threat_block_pattern = rf"{threat_pattern}[\s\S]+?(?=<hr>|<h3>|$)"

            markdown_report = re.sub(
                threat_block_pattern,
                lambda m, _cls=threat_html_class: f'<div class="{_cls}">{m.group(0)}</div>',
                markdown_report,
            )

        # 添加HTML尾部
        html_report += markdown_report
        html_report += "\n</body>\n</html>"

        return html_report
