#!/usr/bin/env python3

"""
规则引擎模块

此模块实现规则引擎，用于检测二进制文件中的威胁模式。支持静态规则和动态规则，
可以检测API调用模式、参数特征、控制流特征等。

作者: Claude
日期: 2025-04-12
"""

import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from re import Pattern
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入相关模块
from ..core.binary_format_analyzer import BinaryAnalysisResult
from ..dynamic.dynamic_analyzer_base import ApiCall, DynamicAnalysisResult

# 导入威胁类型和严重性（从公共模块导入避免循环导入）
from .threat_types import ThreatSeverity, ThreatType


logger = logging.getLogger("binary_analysis.threat_detection.rule_engine")


class RuleType(Enum):
    """规则类型枚举"""

    STATIC = auto()  # 静态规则
    DYNAMIC = auto()  # 动态规则
    HYBRID = auto()  # 混合规则


@dataclass
class Rule:
    """检测规则"""

    name: str  # 规则名称
    description: str  # 规则描述
    rule_type: str  # 规则类型（section, import, api_name, api_sequence, api_parameter等）
    pattern: Union[str, List[str], bytes]  # 匹配模式
    severity: ThreatSeverity = ThreatSeverity.MEDIUM  # 严重性
    threat_type: ThreatType = ThreatType.SUSPICIOUS_BEHAVIOR  # 威胁类型
    enabled: bool = True  # 是否启用
    tags: List[str] = field(default_factory=list)  # 标签
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据

    # 特定规则类型的附加参数
    api_name: Optional[str] = None  # API名称（用于api_parameter类型）
    parameter: Optional[str] = None  # 参数名称（用于api_parameter类型）
    max_distance: int = 10  # 最大API调用距离（用于api_sequence类型）

    # 编译后的正则表达式
    _compiled_pattern: Optional[Pattern] = None  # 编译后的正则表达式

    def __post_init__(self) -> None:
        """初始化后处理"""
        # 编译正则表达式（如果适用）
        if self.rule_type in ["string", "section_name", "import_name"] and isinstance(
            self.pattern, str
        ):
            try:
                self._compiled_pattern = re.compile(self.pattern, re.IGNORECASE)
            except re.error as e:
                logger.error(f"正则表达式编译错误[{self.name}]: {e!s}")
                self._compiled_pattern = None


@dataclass
class RuleMatch:
    """规则匹配结果"""

    rule: Rule  # 匹配的规则
    match_time: float = field(default_factory=time.time)  # 匹配时间
    details: Dict[str, Any] = field(default_factory=dict)  # 匹配详情
    location: Optional[Dict[str, Any]] = None  # 匹配位置
    context: Dict[str, Any] = field(default_factory=dict)  # 匹配上下文


class RuleEngine:
    """规则引擎"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化规则引擎

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.rules: List[Rule] = []  # 规则列表

        # 从配置中加载规则
        self._load_rules_from_config()

    def _load_rules_from_config(self) -> None:
        """从配置中加载规则"""
        rules_config = self.config.get("rules", [])

        for rule_config in rules_config:
            try:
                # 获取规则参数
                name = rule_config.get("name")
                description = rule_config.get("description")
                rule_type = rule_config.get("rule_type")
                pattern = rule_config.get("pattern")

                # 检查必要参数
                if not all([name, rule_type, pattern]):
                    logger.warning(f"规则配置缺少必要参数: {rule_config}")
                    continue

                # 获取可选参数
                severity_name = rule_config.get("severity", "MEDIUM")
                try:
                    severity = ThreatSeverity[severity_name]
                except KeyError:
                    severity = ThreatSeverity.MEDIUM
                    logger.warning(f"无效的严重性级别: {severity_name}，使用默认值")

                threat_type_name = rule_config.get("threat_type", "SUSPICIOUS_BEHAVIOR")
                try:
                    threat_type = ThreatType[threat_type_name]
                except KeyError:
                    threat_type = ThreatType.SUSPICIOUS_BEHAVIOR
                    logger.warning(f"无效的威胁类型: {threat_type_name}，使用默认值")

                # 创建规则对象
                rule = Rule(
                    name=name,
                    description=description,
                    rule_type=rule_type,
                    pattern=pattern,
                    severity=severity,
                    threat_type=threat_type,
                    enabled=rule_config.get("enabled", True),
                    tags=rule_config.get("tags", []),
                    metadata=rule_config.get("metadata", {}),
                    api_name=rule_config.get("api_name"),
                    parameter=rule_config.get("parameter"),
                    max_distance=rule_config.get("max_distance", 10),
                )

                self.rules.append(rule)
                logger.info(f"加载规则: {rule.name}")

            except Exception as e:
                logger.error(f"加载规则配置时出错: {e!s}")

    def add_rule(self, rule: Rule) -> None:
        """添加规则

        Args:
            rule: 规则对象
        """
        # 检查规则是否已存在
        if any(r.name == rule.name for r in self.rules):
            logger.warning(f"规则已存在: {rule.name}")
            return

        self.rules.append(rule)
        logger.info(f"添加规则: {rule.name}")

    def remove_rule(self, rule_name: str) -> bool:
        """移除规则

        Args:
            rule_name: 规则名称

        Returns:
            如果移除成功则返回True，否则返回False
        """
        for i, rule in enumerate(self.rules):
            if rule.name == rule_name:
                del self.rules[i]
                logger.info(f"移除规则: {rule_name}")
                return True

        logger.warning(f"规则不存在: {rule_name}")
        return False

    def enable_rule(self, rule_name: str) -> bool:
        """启用规则

        Args:
            rule_name: 规则名称

        Returns:
            如果启用成功则返回True，否则返回False
        """
        for rule in self.rules:
            if rule.name == rule_name:
                rule.enabled = True
                logger.info(f"启用规则: {rule_name}")
                return True

        logger.warning(f"规则不存在: {rule_name}")
        return False

    def disable_rule(self, rule_name: str) -> bool:
        """禁用规则

        Args:
            rule_name: 规则名称

        Returns:
            如果禁用成功则返回True，否则返回False
        """
        for rule in self.rules:
            if rule.name == rule_name:
                rule.enabled = False
                logger.info(f"禁用规则: {rule_name}")
                return True

        logger.warning(f"规则不存在: {rule_name}")
        return False

    def match_static_rules(self, result: BinaryAnalysisResult) -> List[RuleMatch]:
        """匹配静态规则

        Args:
            result: 静态分析结果

        Returns:
            匹配的规则列表
        """
        matches = []

        # 筛选启用的静态规则
        static_rules = [
            rule
            for rule in self.rules
            if rule.enabled
            and rule.rule_type in ["section", "import", "string", "section_name", "import_name"]
        ]

        # 遍历规则
        for rule in static_rules:
            # 根据规则类型进行匹配
            if rule.rule_type == "section_name":
                # 匹配节名称
                if hasattr(result, "sections"):
                    for section in result.sections:
                        if rule._compiled_pattern and rule._compiled_pattern.search(section.name):
                            match = RuleMatch(
                                rule=rule,
                                details={"matched_section": section.name},
                                location={"section": section.name, "address": hex(section.address)},
                            )
                            matches.append(match)
                            break

            elif rule.rule_type == "import_name":
                # 匹配导入名称
                if hasattr(result, "imports"):
                    for imp in result.imports:
                        if rule._compiled_pattern and rule._compiled_pattern.search(imp.name):
                            match = RuleMatch(
                                rule=rule,
                                details={"matched_import": imp.name},
                                location={"import": imp.name},
                            )
                            matches.append(match)
                            break

            elif rule.rule_type == "string":
                # 匹配字符串
                if hasattr(result, "strings"):
                    for string in result.strings:
                        if rule._compiled_pattern and rule._compiled_pattern.search(string.value):
                            match = RuleMatch(
                                rule=rule,
                                details={"matched_string": string.value},
                                location={
                                    "address": hex(string.address),
                                    "string": string.value[:100],
                                },
                            )
                            matches.append(match)
                            break

        return matches

    def match_dynamic_rules(self, result: DynamicAnalysisResult) -> List[RuleMatch]:
        """匹配动态规则

        Args:
            result: 动态分析结果

        Returns:
            匹配的规则列表
        """
        matches = []

        # 筛选启用的动态规则
        dynamic_rules = [
            rule
            for rule in self.rules
            if rule.enabled and rule.rule_type in ["api_name", "api_sequence", "api_parameter"]
        ]

        # 获取API调用列表
        api_calls = []
        if hasattr(result, "api_calls"):
            api_calls = result.api_calls
        elif result.traces:
            # 从轨迹中合并API调用
            for trace in result.traces:
                api_calls.extend(trace.api_calls)

        # 如果没有API调用记录，返回空列表
        if not api_calls:
            return matches

        # 遍历规则
        for rule in dynamic_rules:
            if rule.rule_type == "api_name":
                # 匹配API名称
                if isinstance(rule.pattern, list):
                    api_patterns = rule.pattern
                else:
                    api_patterns = [rule.pattern]

                matched_apis = []
                for api_pattern in api_patterns:
                    for i, call in enumerate(api_calls):
                        if re.search(api_pattern, call.name, re.IGNORECASE):
                            matched_apis.append(
                                {"index": i, "name": call.name, "module": call.module}
                            )

                if matched_apis:
                    match = RuleMatch(
                        rule=rule, details={"matched_apis": matched_apis, "pattern": rule.pattern}
                    )
                    matches.append(match)

            elif rule.rule_type == "api_parameter":
                # 匹配API参数
                api_name = rule.api_name
                param_name = rule.parameter

                if not api_name or not param_name:
                    continue

                # 参数匹配模式
                if isinstance(rule.pattern, list):
                    param_patterns = rule.pattern
                else:
                    param_patterns = [rule.pattern]

                matched_params = []
                for i, call in enumerate(api_calls):
                    if call.name == api_name or re.search(api_name, call.name, re.IGNORECASE):
                        # 检查参数
                        for param, value in call.arguments.items():
                            if param == param_name or re.search(param_name, param, re.IGNORECASE):
                                # 将参数值转换为字符串
                                value_str = str(value)

                                # 检查是否匹配任何模式
                                for pattern in param_patterns:
                                    if re.search(pattern, value_str, re.IGNORECASE):
                                        matched_params.append(
                                            {
                                                "index": i,
                                                "api": call.name,
                                                "module": call.module,
                                                "parameter": param,
                                                "value": value_str,
                                                "pattern": pattern,
                                            }
                                        )

                if matched_params:
                    match = RuleMatch(
                        rule=rule,
                        details={
                            "matched_params": matched_params,
                            "api_name": api_name,
                            "parameter": param_name,
                            "patterns": param_patterns,
                        },
                    )
                    matches.append(match)

            elif rule.rule_type == "api_sequence":
                # 匹配API调用序列
                if not isinstance(rule.pattern, list):
                    continue

                sequence = rule.pattern
                max_distance = rule.max_distance

                # 查找序列的第一个API
                matched_sequences = []
                for i, call in enumerate(api_calls):
                    if call.name == sequence[0] or re.search(sequence[0], call.name, re.IGNORECASE):
                        # 尝试匹配完整序列
                        matched_indexes = [i]
                        current_index = i
                        sequence_matched = True

                        for j in range(1, len(sequence)):
                            next_api = sequence[j]
                            found = False

                            # 在限定距离内寻找下一个API
                            for k in range(1, max_distance + 1):
                                if current_index + k < len(api_calls):
                                    next_call = api_calls[current_index + k]
                                    if next_call.name == next_api or re.search(
                                        next_api, next_call.name, re.IGNORECASE
                                    ):
                                        matched_indexes.append(current_index + k)
                                        current_index = current_index + k
                                        found = True
                                        break

                            if not found:
                                sequence_matched = False
                                break

                        if sequence_matched:
                            matched_apis = []
                            for idx in matched_indexes:
                                call = api_calls[idx]
                                matched_apis.append(
                                    {
                                        "index": idx,
                                        "name": call.name,
                                        "module": call.module,
                                        "args": call.arguments,
                                    }
                                )

                            matched_sequences.append(
                                {
                                    "start_index": i,
                                    "matched_indexes": matched_indexes,
                                    "apis": matched_apis,
                                }
                            )

                if matched_sequences:
                    match = RuleMatch(
                        rule=rule,
                        details={
                            "matched_sequences": matched_sequences,
                            "sequence": sequence,
                            "max_distance": max_distance,
                            "api_calls": matched_sequences[0][
                                "matched_indexes"
                            ],  # 添加匹配的API调用索引
                        },
                    )
                    matches.append(match)

        return matches

    def match_rules(
        self,
        static_result: Optional[BinaryAnalysisResult] = None,
        dynamic_result: Optional[DynamicAnalysisResult] = None,
    ) -> List[RuleMatch]:
        """匹配所有规则

        Args:
            static_result: 静态分析结果
            dynamic_result: 动态分析结果

        Returns:
            匹配的规则列表
        """
        matches = []

        # 匹配静态规则
        if static_result:
            static_matches = self.match_static_rules(static_result)
            matches.extend(static_matches)

        # 匹配动态规则
        if dynamic_result:
            dynamic_matches = self.match_dynamic_rules(dynamic_result)
            matches.extend(dynamic_matches)

        return matches
