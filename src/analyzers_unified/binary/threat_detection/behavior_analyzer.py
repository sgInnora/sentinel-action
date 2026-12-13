#!/usr/bin/env python3

"""
行为分析模块

此模块实现对二进制文件的行为分析，通过识别API调用序列和行为特征来检测
潜在的恶意行为，如数据泄露、持久化安装、反调试技术等。

作者: Claude
日期: 2025-04-12
"""

import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入威胁类型（避免循环导入）
from .threat_types import (  # canonical source, not the threat_detector re-export (breaks cycle, H2)
    ThreatSeverity,
    ThreatType,
)


logger = logging.getLogger("binary_analysis.threat_detection.behavior_analyzer")


@dataclass
class BehaviorPattern:
    """行为模式"""

    name: str  # 模式名称
    description: str  # 模式描述
    sequence: List[str]  # API调用序列
    severity: ThreatSeverity = ThreatSeverity.MEDIUM  # 严重性
    threat_type: ThreatType = ThreatType.SUSPICIOUS_BEHAVIOR  # 威胁类型
    max_distance: int = 10  # 最大API调用距离
    params: Dict[str, List[str]] = field(default_factory=dict)  # 参数约束
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据


@dataclass
class BehaviorTrigger:
    """行为触发条件"""

    api_name: str  # API名称
    params: Dict[str, str] = field(default_factory=dict)  # 参数条件
    min_count: int = 1  # 最小调用次数
    time_window: Optional[float] = None  # 时间窗口（秒）


@dataclass
class BehaviorContext:
    """行为上下文"""

    api_calls: List[Dict[str, Any]] = field(default_factory=list)  # API调用列表
    variables: Dict[str, Any] = field(default_factory=dict)  # 上下文变量
    execution_path: List[str] = field(default_factory=list)  # 执行路径
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据


@dataclass
class BehaviorMatch:
    """行为匹配结果"""

    pattern: BehaviorPattern  # 匹配的模式
    matched_indexes: List[int]  # 匹配的API调用索引
    context: Dict[str, Any] = field(default_factory=dict)  # 匹配上下文
    confidence: float = 1.0  # 匹配置信度
    match_time: float = field(default_factory=time.time)  # 匹配时间


class BehaviorAnalyzer:
    """行为分析器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化行为分析器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.patterns: List[BehaviorPattern] = []

        # 加载内置行为模式
        self._load_builtin_patterns()

        # 从配置中加载行为模式
        self._load_patterns_from_config()

    def _load_builtin_patterns(self) -> None:
        """加载内置行为模式"""
        # 常见恶意行为模式

        # 1. 数据泄露
        self.add_pattern(
            name="敏感数据收集与泄露",
            description="收集设备敏感信息并发送到远程服务器",
            sequence=[
                "getDeviceId",
                "getSubscriberId",
                "getLine1Number",
                "HttpURLConnection.connect",
                "OutputStream.write",
            ],
            severity=ThreatSeverity.HIGH,
            threat_type=ThreatType.INFORMATION_THEFT,
        )

        # 2. 代码注入
        self.add_pattern(
            name="远程代码执行",
            description="从远程服务器下载并执行代码",
            sequence=[
                "URL.openConnection",
                "InputStream.read",
                "DexClassLoader",
                "loadClass",
                "invoke",
            ],
            severity=ThreatSeverity.CRITICAL,
            threat_type=ThreatType.CODE_INJECTION,
        )

        # 3. 持久化安装
        self.add_pattern(
            name="开机自启动注册",
            description="注册开机自启动接收器以实现持久化",
            sequence=[
                "registerReceiver",
                "BOOT_COMPLETED",
                "PackageManager.setComponentEnabledSetting",
            ],
            severity=ThreatSeverity.MEDIUM,
            threat_type=ThreatType.SUSPICIOUS_BEHAVIOR,
        )

        # 4. 权限提升
        self.add_pattern(
            name="Root权限获取尝试",
            description="尝试获取root权限或执行提权操作",
            sequence=["Runtime.exec", "su", "chmod", "mount"],
            severity=ThreatSeverity.HIGH,
            threat_type=ThreatType.PRIVILEGE_ESCALATION,
        )

        # 5. 反分析技术
        self.add_pattern(
            name="反调试检测",
            description="使用多种技术检测调试器和模拟器环境",
            sequence=["isDebuggerConnected", "getSystemProperty", "exit"],
            severity=ThreatSeverity.MEDIUM,
            threat_type=ThreatType.ANTI_ANALYSIS,
        )

        # 6. 短信窃取
        self.add_pattern(
            name="短信拦截与转发",
            description="拦截并转发短信，可用于窃取验证码",
            sequence=["registerReceiver", "SMS_RECEIVED", "getMessageBody", "sendTextMessage"],
            severity=ThreatSeverity.HIGH,
            threat_type=ThreatType.INFORMATION_THEFT,
        )

        # 7. 隐藏图标
        self.add_pattern(
            name="应用图标隐藏",
            description="隐藏应用图标以避免用户察觉",
            sequence=[
                "getPackageManager",
                "setComponentEnabledSetting",
                "COMPONENT_ENABLED_STATE_DISABLED",
            ],
            severity=ThreatSeverity.MEDIUM,
            threat_type=ThreatType.SUSPICIOUS_BEHAVIOR,
        )

        # 8. 命令与控制通信
        self.add_pattern(
            name="命令与控制通信",
            description="与命令控制服务器建立连接并接收指令",
            sequence=["HttpURLConnection.connect", "getInputStream", "JSONObject.parse", "invoke"],
            severity=ThreatSeverity.HIGH,
            threat_type=ThreatType.NETWORK_ATTACK,
        )

        # 9. 屏幕锁定
        self.add_pattern(
            name="勒索软件行为",
            description="锁定设备屏幕并显示勒索信息",
            sequence=[
                "WindowManager.addView",
                "FLAG_FULLSCREEN",
                "FLAG_DISMISS_KEYGUARD",
                "WebView.loadUrl",
                "startActivity",
            ],
            severity=ThreatSeverity.CRITICAL,
            threat_type=ThreatType.RANSOMWARE,
        )

        # 10. 键盘记录
        self.add_pattern(
            name="键盘记录",
            description="捕获用户按键输入并记录",
            sequence=["getDefaultInputMethodInfo", "createInputContext", "onKey", "write"],
            severity=ThreatSeverity.HIGH,
            threat_type=ThreatType.SPYWARE,
        )

    def _load_patterns_from_config(self) -> None:
        """从配置中加载行为模式"""
        patterns_config = self.config.get("patterns", [])

        for pattern_config in patterns_config:
            try:
                name = pattern_config.get("name")
                description = pattern_config.get("description", "")
                sequence = pattern_config.get("sequence", [])

                if not all([name, sequence]):
                    logger.warning(f"行为模式配置缺少必要参数: {pattern_config}")
                    continue

                # 获取其他参数
                severity_name = pattern_config.get("severity", "MEDIUM")
                try:
                    severity = ThreatSeverity[severity_name]
                except KeyError:
                    logger.warning(f"无效的严重性级别: {severity_name}，使用默认值")
                    severity = ThreatSeverity.MEDIUM

                threat_type_name = pattern_config.get("threat_type", "SUSPICIOUS_BEHAVIOR")
                try:
                    threat_type = ThreatType[threat_type_name]
                except KeyError:
                    logger.warning(f"无效的威胁类型: {threat_type_name}，使用默认值")
                    threat_type = ThreatType.SUSPICIOUS_BEHAVIOR

                max_distance = pattern_config.get("max_distance", 10)
                params = pattern_config.get("params", {})
                metadata = pattern_config.get("metadata", {})

                # 创建行为模式
                pattern = BehaviorPattern(
                    name=name,
                    description=description,
                    sequence=sequence,
                    severity=severity,
                    threat_type=threat_type,
                    max_distance=max_distance,
                    params=params,
                    metadata=metadata,
                )

                self.patterns.append(pattern)
                logger.info(f"从配置加载行为模式: {name}")

            except Exception as e:
                logger.error(f"加载行为模式配置时出错: {e!s}")

    def add_pattern(
        self,
        name: str,
        description: str,
        sequence: List[str],
        severity: ThreatSeverity = ThreatSeverity.MEDIUM,
        threat_type: ThreatType = ThreatType.SUSPICIOUS_BEHAVIOR,
        max_distance: int = 10,
        params: Dict[str, List[str]] = None,
        metadata: Dict[str, Any] = None,
    ) -> None:
        """添加行为模式

        Args:
            name: 模式名称
            description: 模式描述
            sequence: API调用序列
            severity: 严重性级别
            threat_type: 威胁类型
            max_distance: 最大API调用距离
            params: 参数约束
            metadata: 元数据
        """
        # 检查是否已存在同名模式
        if any(p.name == name for p in self.patterns):
            logger.warning(f"行为模式已存在: {name}")
            return

        pattern = BehaviorPattern(
            name=name,
            description=description,
            sequence=sequence,
            severity=severity,
            threat_type=threat_type,
            max_distance=max_distance,
            params=params or {},
            metadata=metadata or {},
        )

        self.patterns.append(pattern)
        logger.info(f"添加行为模式: {name}")

    def remove_pattern(self, name: str) -> bool:
        """移除行为模式

        Args:
            name: 模式名称

        Returns:
            如果移除成功则返回True，否则返回False
        """
        for i, pattern in enumerate(self.patterns):
            if pattern.name == name:
                del self.patterns[i]
                logger.info(f"移除行为模式: {name}")
                return True

        logger.warning(f"行为模式不存在: {name}")
        return False

    def analyze(
        self, api_calls: List[Dict[str, Any]], context: Optional[Dict[str, Any]] = None
    ) -> List[BehaviorMatch]:
        """分析API调用序列，识别行为模式

        Args:
            api_calls: API调用列表，每个调用包含name、module、arguments等信息
            context: 分析上下文

        Returns:
            匹配的行为列表
        """
        matches = []
        analysis_context = context or {}

        # 如果没有API调用记录，返回空结果
        if not api_calls:
            return matches

        # 提取API名称序列
        api_names = [call.get("name", "") for call in api_calls]

        # 分析每个行为模式
        for pattern in self.patterns:
            # 查找序列匹配
            match_result = self._find_sequence_match(pattern, api_calls, api_names)
            if match_result:
                matches.append(match_result)

        # 在分析上下文中记录结果
        analysis_context["behavior_matches"] = len(matches)

        return matches

    def _find_sequence_match(
        self, pattern: BehaviorPattern, api_calls: List[Dict[str, Any]], api_names: List[str]
    ) -> Optional[BehaviorMatch]:
        """查找API序列中的模式匹配

        Args:
            pattern: 行为模式
            api_calls: API调用列表
            api_names: API名称列表

        Returns:
            匹配结果，如果没有匹配则返回None
        """
        sequence = pattern.sequence
        max_distance = pattern.max_distance

        # 如果序列为空，返回None
        if not sequence:
            return None

        # 查找序列的第一个元素
        for i, api_name in enumerate(api_names):
            # 使用模糊匹配检查是否匹配第一个元素
            if self._match_api_name(sequence[0], api_name):
                # 尝试匹配完整序列
                matched_indexes = [i]
                current_index = i
                sequence_matched = True

                # 匹配后续元素
                for j in range(1, len(sequence)):
                    next_api = sequence[j]
                    found = False

                    # 在限定距离内寻找下一个API
                    for k in range(1, max_distance + 1):
                        next_idx = current_index + k
                        if next_idx < len(api_names):
                            if self._match_api_name(next_api, api_names[next_idx]):
                                # 检查参数约束（如果有）
                                if pattern.params and next_api in pattern.params:
                                    # 获取API调用对象
                                    call = api_calls[next_idx]
                                    # 检查是否满足参数约束
                                    if not self._check_params_constraint(
                                        call, pattern.params[next_api]
                                    ):
                                        continue  # 参数不满足约束，继续查找

                                matched_indexes.append(next_idx)
                                current_index = next_idx
                                found = True
                                break

                    # 如果没有找到匹配的下一个API，则序列不匹配
                    if not found:
                        sequence_matched = False
                        break

                # 如果完整序列匹配，创建匹配结果
                if sequence_matched:
                    return BehaviorMatch(
                        pattern=pattern,
                        matched_indexes=matched_indexes,
                        context={
                            "api_calls": [api_calls[idx] for idx in matched_indexes],
                            "first_occurrence": i,
                            "sequence_length": len(matched_indexes),
                        },
                    )

        # 没有找到匹配
        return None

    def _match_api_name(self, pattern: str, api_name: str) -> bool:
        """匹配API名称

        Args:
            pattern: API名称模式
            api_name: 实际API名称

        Returns:
            如果匹配则返回True，否则返回False
        """
        # 尝试直接匹配
        if pattern == api_name:
            return True

        # 尝试子字符串匹配
        if pattern in api_name:
            return True

        # 尝试正则表达式匹配
        try:
            if re.search(pattern, api_name, re.IGNORECASE):
                return True
        except re.error:
            # 如果正则表达式无效，回退到字符串比较
            pass

        return False

    def _check_params_constraint(self, call: Dict[str, Any], param_constraints: List[str]) -> bool:
        """检查API调用参数是否满足约束

        Args:
            call: API调用信息
            param_constraints: 参数约束列表

        Returns:
            如果满足约束则返回True，否则返回False
        """
        # 获取参数
        arguments = call.get("arguments", {})
        if not arguments:
            return False

        # 检查是否有任何参数匹配约束
        for param_value in arguments.values():
            param_str = str(param_value)
            # 检查参数值是否匹配任何约束
            if any(
                self._match_param_value(constraint, param_str) for constraint in param_constraints
            ):
                return True

        return False

    def _match_param_value(self, constraint: str, value: str) -> bool:
        """匹配参数值

        Args:
            constraint: 参数约束
            value: 参数值

        Returns:
            如果匹配则返回True，否则返回False
        """
        # 直接匹配
        if constraint == value:
            return True

        # 子字符串匹配
        if constraint in value:
            return True

        # 正则表达式匹配
        try:
            if re.search(constraint, value, re.IGNORECASE):
                return True
        except re.error:
            # 如果正则表达式无效，回退到字符串比较
            pass

        return False

    def get_behavior_description(self, pattern_name: str) -> str:
        """获取行为模式描述

        Args:
            pattern_name: 模式名称

        Returns:
            行为描述
        """
        for pattern in self.patterns:
            if pattern.name == pattern_name:
                return pattern.description

        return "未知行为模式"

    def get_mitigation_advice(self, pattern_name: str) -> str:
        """获取缓解建议

        Args:
            pattern_name: 模式名称

        Returns:
            缓解建议
        """
        # 常见缓解建议映射
        mitigation_advice = {
            "敏感数据收集与泄露": "审查应用的数据收集和传输策略。实施强数据加密，限制敏感API的访问权限。",
            "远程代码执行": "禁止动态加载不可信来源的代码，加强代码完整性验证。实施应用签名检查。",
            "开机自启动注册": "审查应用自启动需求，仅在必要时启用。监控系统自启动项。",
            "Root权限获取尝试": "加强系统权限检查，禁止提升权限的操作。应用沙箱隔离。",
            "反调试检测": "在生产环境中禁用调试代码，审查反调试行为是否合理。",
            "短信拦截与转发": "审查应用的短信处理权限和代码。实施短信访问控制和监控。",
            "应用图标隐藏": "确保应用保持可见，避免影响用户体验。监控组件可见性变更。",
            "命令与控制通信": "审查网络通信模式，实施网络流量监控和过滤。强制使用加密传输。",
            "勒索软件行为": "限制应用修改系统UI的能力，监控全屏锁定行为。实施行为拦截。",
            "键盘记录": "限制对输入法和按键事件的访问，审查输入处理代码。实施输入方法沙箱。",
        }

        # 尝试查找特定行为的建议
        for pattern in self.patterns:
            if pattern.name == pattern_name:
                # 如果在映射中找到，返回特定建议
                if pattern.name in mitigation_advice:
                    return mitigation_advice[pattern.name]

                # 根据威胁类型提供通用建议
                if pattern.threat_type == ThreatType.INFORMATION_THEFT:
                    return "保护敏感数据，限制数据访问和传输。实施强加密和访问控制。"
                if pattern.threat_type == ThreatType.CODE_INJECTION:
                    return (
                        "防止外部代码注入，强化内存保护和代码完整性检查。禁止不安全的动态代码加载。"
                    )
                if pattern.threat_type == ThreatType.PRIVILEGE_ESCALATION:
                    return "应用最小权限原则，加强权限检查和访问控制。监控异常权限请求。"
                if pattern.threat_type == ThreatType.ANTI_ANALYSIS:
                    return "审查应用的反分析技术使用，确保不影响合法使用和安全分析。"
                if pattern.threat_type == ThreatType.NETWORK_ATTACK:
                    return "实施网络流量监控和过滤，强制使用加密通信，检测和拦截异常网络行为。"
                if pattern.threat_type == ThreatType.RANSOMWARE:
                    return "限制应用的系统修改能力，实施行为监控和阻止，确保数据备份策略。"
                if pattern.threat_type == ThreatType.SPYWARE:
                    return "限制对用户数据和设备传感器的访问，审查数据收集和传输行为。"

                # 默认建议
                return "深入审查识别出的可疑行为，评估其安全风险，并实施适当的防护措施。"

        return "未找到该行为模式，无法提供具体缓解建议。建议进行全面的安全评估和代码审查。"
