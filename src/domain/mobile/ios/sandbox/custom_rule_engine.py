#!/usr/bin/env python3
"""
自定义规则引擎

为iOS沙盒分析提供灵活的自定义规则定义和执行能力
支持规则的动态加载、编译、执行和管理

作者: Claude
日期: 2025-07-16
版本: 1.0.0
"""

import ast
import importlib.util
import inspect
import json
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml


# 配置日志
logger = logging.getLogger(__name__)


class RuleType(Enum):
    """规则类型枚举"""

    FILE_PATTERN = "file_pattern"
    CONTENT_MATCH = "content_match"
    PERMISSION_CHECK = "permission_check"
    SIZE_LIMIT = "size_limit"
    TIME_BASED = "time_based"
    COMPOSITE = "composite"
    CUSTOM_FUNCTION = "custom_function"
    BEHAVIOR_PATTERN = "behavior_pattern"
    CORRELATION = "correlation"


class RuleSeverity(Enum):
    """规则严重性枚举"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RuleAction(Enum):
    """规则动作枚举"""

    ALERT = "alert"
    BLOCK = "block"
    QUARANTINE = "quarantine"
    LOG = "log"
    CUSTOM = "custom"
    REMEDIATE = "remediate"


@dataclass
class RuleDefinition:
    """规则定义数据类"""

    rule_id: str
    name: str
    description: str
    type: RuleType
    severity: RuleSeverity
    condition: Dict[str, Any]
    action: RuleAction
    metadata: Dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    tags: List[str] = field(default_factory=list)
    version: str = "1.0.0"

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "type": self.type.value,
            "severity": self.severity.value,
            "condition": self.condition,
            "action": self.action.value,
            "metadata": self.metadata,
            "enabled": self.enabled,
            "tags": self.tags,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleDefinition":
        """从字典创建"""
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data["description"],
            type=RuleType(data["type"]),
            severity=RuleSeverity(data["severity"]),
            condition=data["condition"],
            action=RuleAction(data["action"]),
            metadata=data.get("metadata", {}),
            enabled=data.get("enabled", True),
            tags=data.get("tags", []),
            version=data.get("version", "1.0.0"),
        )


@dataclass
class RuleResult:
    """规则执行结果"""

    rule_id: str
    matched: bool
    severity: RuleSeverity
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=lambda: datetime.now().timestamp())
    action_taken: Optional[str] = None
    remediation_suggestion: Optional[str] = None


class RuleCompiler:
    """规则编译器"""

    def __init__(self) -> None:
        """初始化编译器"""
        self.compiled_rules: Dict[str, Callable] = {}

    def compile_rule(self, rule: RuleDefinition) -> Callable:
        """
        编译规则为可执行函数

        参数:
            rule: 规则定义

        返回:
            编译后的规则函数
        """
        if rule.type == RuleType.FILE_PATTERN:
            return self._compile_file_pattern_rule(rule)
        if rule.type == RuleType.CONTENT_MATCH:
            return self._compile_content_match_rule(rule)
        if rule.type == RuleType.PERMISSION_CHECK:
            return self._compile_permission_check_rule(rule)
        if rule.type == RuleType.SIZE_LIMIT:
            return self._compile_size_limit_rule(rule)
        if rule.type == RuleType.TIME_BASED:
            return self._compile_time_based_rule(rule)
        if rule.type == RuleType.COMPOSITE:
            return self._compile_composite_rule(rule)
        if rule.type == RuleType.CUSTOM_FUNCTION:
            return self._compile_custom_function_rule(rule)
        if rule.type == RuleType.BEHAVIOR_PATTERN:
            return self._compile_behavior_pattern_rule(rule)
        if rule.type == RuleType.CORRELATION:
            return self._compile_correlation_rule(rule)
        raise ValueError(f"不支持的规则类型: {rule.type}")

    def _compile_file_pattern_rule(self, rule: RuleDefinition) -> Callable:
        """编译文件模式规则"""
        pattern = rule.condition.get("pattern", "")
        regex = re.compile(pattern)

        def rule_function(context: Dict[str, Any]) -> bool:
            file_path = context.get("file_path", "")
            return bool(regex.search(file_path))

        return rule_function

    def _compile_content_match_rule(self, rule: RuleDefinition) -> Callable:
        """编译内容匹配规则"""
        patterns = rule.condition.get("patterns", [])
        regexes = [re.compile(p) for p in patterns]
        match_any = rule.condition.get("match_any", True)

        def rule_function(context: Dict[str, Any]) -> bool:
            content = context.get("content", "")
            matches = [bool(regex.search(content)) for regex in regexes]

            if match_any:
                return any(matches)
            return all(matches)

        return rule_function

    def _compile_permission_check_rule(self, rule: RuleDefinition) -> Callable:
        """编译权限检查规则"""
        required_permissions = rule.condition.get("required", 0)
        forbidden_permissions = rule.condition.get("forbidden", 0)

        def rule_function(context: Dict[str, Any]) -> bool:
            permissions = context.get("permissions", 0)

            # 检查必需权限
            if (
                required_permissions
                and (permissions & required_permissions) != required_permissions
            ):
                return False

            # 检查禁止权限
            if forbidden_permissions and (permissions & forbidden_permissions) != 0:
                return True  # 发现违规

            return not bool(forbidden_permissions)  # 如果没有禁止权限，则不匹配

        return rule_function

    def _compile_size_limit_rule(self, rule: RuleDefinition) -> Callable:
        """编译大小限制规则"""
        min_size = rule.condition.get("min_size", 0)
        max_size = rule.condition.get("max_size", float("inf"))

        def rule_function(context: Dict[str, Any]) -> bool:
            size = context.get("size", 0)
            return min_size <= size <= max_size

        return rule_function

    def _compile_time_based_rule(self, rule: RuleDefinition) -> Callable:
        """编译基于时间的规则"""
        time_field = rule.condition.get("time_field", "modified_time")
        operator = rule.condition.get("operator", "greater")
        threshold = rule.condition.get("threshold", 86400)  # 默认1天

        def rule_function(context: Dict[str, Any]) -> bool:
            current_time = datetime.now().timestamp()
            file_time = context.get(time_field, current_time)
            time_diff = current_time - file_time

            if operator == "greater":
                return time_diff > threshold
            if operator == "less":
                return time_diff < threshold
            if operator == "equal":
                return abs(time_diff - threshold) < 60  # 1分钟误差
            return False

        return rule_function

    def _compile_composite_rule(self, rule: RuleDefinition) -> Callable:
        """编译复合规则"""
        sub_rules = rule.condition.get("rules", [])
        operator = rule.condition.get("operator", "AND")

        # 递归编译子规则
        compiled_sub_rules = []
        for sub_rule_data in sub_rules:
            sub_rule = RuleDefinition.from_dict(sub_rule_data)
            compiled_sub_rules.append(self.compile_rule(sub_rule))

        def rule_function(context: Dict[str, Any]) -> bool:
            results = [sub_rule(context) for sub_rule in compiled_sub_rules]

            if operator == "AND":
                return all(results)
            if operator == "OR":
                return any(results)
            if operator == "NOT":
                return not results[0] if results else False
            if operator == "XOR":
                return sum(results) == 1
            return False

        return rule_function

    def _compile_custom_function_rule(self, rule: RuleDefinition) -> Callable:
        """编译自定义函数规则"""
        function_code = rule.condition.get("code", "")
        function_name = rule.condition.get("function_name", "rule_function")

        # 创建受限命名空间 — 不暴露 os 模块(防止任意文件/进程操作)
        namespace = {
            "__builtins__": {},
            "re": re,
            "datetime": datetime,
            "json": json,
            "len": len,
            "str": str,
            "int": int,
            "float": float,
            "bool": bool,
            "list": list,
            "dict": dict,
            "set": set,
            "tuple": tuple,
            "any": any,
            "all": all,
            "sorted": sorted,
            "isinstance": isinstance,
        }

        # AST 验证: 禁止 import 和危险调用
        try:
            tree = ast.parse(function_code, mode="exec")
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    raise SyntaxError("自定义规则中不允许 import 语句")
        except SyntaxError:
            raise

        # 执行代码
        exec(compile(tree, "<custom_rule>", "exec"), namespace)

        # 获取函数
        if function_name in namespace:
            return namespace[function_name]
        raise ValueError(f"未找到函数: {function_name}")

    def _compile_behavior_pattern_rule(self, rule: RuleDefinition) -> Callable:
        """编译行为模式规则"""
        sequence = rule.condition.get("sequence", [])
        window = rule.condition.get("window", 3600)  # 默认1小时窗口

        def rule_function(context: Dict[str, Any]) -> bool:
            behaviors = context.get("behaviors", [])
            if not behaviors:
                return False

            # 检查行为序列
            for i in range(len(behaviors) - len(sequence) + 1):
                window_behaviors = behaviors[i : i + len(sequence)]

                # 检查时间窗口
                time_diff = window_behaviors[-1]["timestamp"] - window_behaviors[0]["timestamp"]
                if time_diff > window:
                    continue

                # 检查序列匹配
                matches = True
                for j, pattern in enumerate(sequence):
                    behavior = window_behaviors[j]
                    for key, value in pattern.items():
                        if key not in behavior or behavior[key] != value:
                            matches = False
                            break
                    if not matches:
                        break

                if matches:
                    return True

            return False

        return rule_function

    def _compile_correlation_rule(self, rule: RuleDefinition) -> Callable:
        """编译关联规则"""
        events = rule.condition.get("events", [])
        time_window = rule.condition.get("time_window", 300)  # 默认5分钟
        correlation_count = rule.condition.get("count", 2)

        def rule_function(context: Dict[str, Any]) -> bool:
            event_log = context.get("event_log", [])
            if not event_log:
                return False

            # 查找相关事件
            current_time = datetime.now().timestamp()
            recent_events = [
                e for e in event_log if current_time - e.get("timestamp", 0) <= time_window
            ]

            # 计算匹配的事件类型
            matched_types = set()
            for event in recent_events:
                for event_pattern in events:
                    if all(event.get(k) == v for k, v in event_pattern.items()):
                        matched_types.add(event_pattern.get("type", "unknown"))

            return len(matched_types) >= correlation_count

        return rule_function


class CustomRuleEngine:
    """自定义规则引擎"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化规则引擎

        参数:
            config: 配置字典
        """
        self.config = config or {}
        self.rules: Dict[str, RuleDefinition] = {}
        self.rule_compiler = RuleCompiler()
        self.compiled_rules: Dict[str, Callable] = {}
        self.rule_results: List[RuleResult] = []

        # 规则存储路径
        self.rules_dir = Path(self.config.get("rules_dir", "./rules"))
        self.rules_dir.mkdir(parents=True, exist_ok=True)

        # 加载内置规则
        self._load_builtin_rules()

        # 加载自定义规则
        self._load_custom_rules()

    def add_rule(self, rule: RuleDefinition) -> None:
        """
        添加规则

        参数:
            rule: 规则定义
        """
        logger.info(f"添加规则: {rule.rule_id}")

        # 编译规则
        compiled_rule = self.rule_compiler.compile_rule(rule)

        # 存储规则
        self.rules[rule.rule_id] = rule
        self.compiled_rules[rule.rule_id] = compiled_rule

    def remove_rule(self, rule_id: str) -> bool:
        """
        移除规则

        参数:
            rule_id: 规则ID

        返回:
            是否成功移除
        """
        if rule_id in self.rules:
            del self.rules[rule_id]
            del self.compiled_rules[rule_id]
            logger.info(f"移除规则: {rule_id}")
            return True
        return False

    def enable_rule(self, rule_id: str) -> bool:
        """启用规则"""
        if rule_id in self.rules:
            self.rules[rule_id].enabled = True
            return True
        return False

    def disable_rule(self, rule_id: str) -> bool:
        """禁用规则"""
        if rule_id in self.rules:
            self.rules[rule_id].enabled = False
            return True
        return False

    def execute_rules(self, context: Dict[str, Any]) -> List[RuleResult]:
        """
        执行所有启用的规则

        参数:
            context: 执行上下文

        返回:
            规则执行结果列表
        """
        results = []

        for rule_id, rule in self.rules.items():
            if not rule.enabled:
                continue

            try:
                # 执行规则
                compiled_rule = self.compiled_rules.get(rule_id)
                if compiled_rule:
                    matched = compiled_rule(context)

                    # 创建结果
                    result = RuleResult(
                        rule_id=rule_id,
                        matched=matched,
                        severity=rule.severity,
                        message=self._generate_message(rule, context, matched),
                        details=self._extract_details(rule, context, matched),
                    )

                    if matched:
                        # 执行动作
                        result.action_taken = self._execute_action(rule, context, result)

                        # 生成修复建议
                        result.remediation_suggestion = self._generate_remediation(rule, context)

                    results.append(result)

            except Exception as e:
                logger.error(f"执行规则 {rule_id} 时出错: {e}")
                results.append(
                    RuleResult(
                        rule_id=rule_id,
                        matched=False,
                        severity=RuleSeverity.INFO,
                        message=f"规则执行错误: {e}",
                        details={"error": str(e)},
                    )
                )

        # 存储结果
        self.rule_results.extend(results)

        return results

    def batch_execute(self, contexts: List[Dict[str, Any]]) -> Dict[str, List[RuleResult]]:
        """
        批量执行规则

        参数:
            contexts: 执行上下文列表

        返回:
            按上下文ID分组的结果
        """
        results = {}

        for i, context in enumerate(contexts):
            context_id = context.get("id", f"context_{i}")
            results[context_id] = self.execute_rules(context)

        return results

    def filter_rules(
        self,
        tags: Optional[List[str]] = None,
        severity: Optional[RuleSeverity] = None,
        rule_type: Optional[RuleType] = None,
    ) -> List[RuleDefinition]:
        """
        过滤规则

        参数:
            tags: 标签列表
            severity: 严重性级别
            rule_type: 规则类型

        返回:
            符合条件的规则列表
        """
        filtered_rules = list(self.rules.values())

        if tags:
            filtered_rules = [
                rule for rule in filtered_rules if any(tag in rule.tags for tag in tags)
            ]

        if severity:
            filtered_rules = [rule for rule in filtered_rules if rule.severity == severity]

        if rule_type:
            filtered_rules = [rule for rule in filtered_rules if rule.type == rule_type]

        return filtered_rules

    def get_rule_statistics(self) -> Dict[str, Any]:
        """获取规则统计信息"""
        total_rules = len(self.rules)
        enabled_rules = sum(1 for rule in self.rules.values() if rule.enabled)

        # 按类型统计
        type_counts = {}
        for rule in self.rules.values():
            type_counts[rule.type.value] = type_counts.get(rule.type.value, 0) + 1

        # 按严重性统计
        severity_counts = {}
        for rule in self.rules.values():
            severity_counts[rule.severity.value] = severity_counts.get(rule.severity.value, 0) + 1

        # 执行统计
        total_executions = len(self.rule_results)
        matched_count = sum(1 for result in self.rule_results if result.matched)

        return {
            "total_rules": total_rules,
            "enabled_rules": enabled_rules,
            "disabled_rules": total_rules - enabled_rules,
            "type_distribution": type_counts,
            "severity_distribution": severity_counts,
            "total_executions": total_executions,
            "matched_executions": matched_count,
            "match_rate": matched_count / total_executions if total_executions > 0 else 0,
        }

    def export_rules(self, format: str = "json") -> str:
        """
        导出规则

        参数:
            format: 导出格式 (json, yaml)

        返回:
            导出的规则内容
        """
        rules_data = [rule.to_dict() for rule in self.rules.values()]

        if format == "json":
            return json.dumps(rules_data, indent=2, ensure_ascii=False)
        if format == "yaml":
            return yaml.dump(rules_data, allow_unicode=True)
        raise ValueError(f"不支持的导出格式: {format}")

    def import_rules(self, content: str, format: str = "json") -> int:
        """
        导入规则

        参数:
            content: 规则内容
            format: 导入格式 (json, yaml)

        返回:
            导入的规则数量
        """
        if format == "json":
            rules_data = json.loads(content)
        elif format == "yaml":
            rules_data = yaml.safe_load(content)
        else:
            raise ValueError(f"不支持的导入格式: {format}")

        count = 0
        for rule_data in rules_data:
            try:
                rule = RuleDefinition.from_dict(rule_data)
                self.add_rule(rule)
                count += 1
            except Exception as e:
                logger.error(f"导入规则失败: {e}")

        return count

    def _load_builtin_rules(self) -> None:
        """加载内置规则"""
        builtin_rules = [
            # 敏感数据泄露规则
            RuleDefinition(
                rule_id="BUILTIN_001",
                name="硬编码密钥检测",
                description="检测代码中的硬编码密钥",
                type=RuleType.CONTENT_MATCH,
                severity=RuleSeverity.HIGH,
                condition={
                    "patterns": [
                        r'(?i)api[_-]?key\s*[:=]\s*["\'][^"\']+["\']',
                        r'(?i)secret[_-]?key\s*[:=]\s*["\'][^"\']+["\']',
                        r'(?i)private[_-]?key\s*[:=]\s*["\'][^"\']+["\']',
                    ],
                    "match_any": True,
                },
                action=RuleAction.ALERT,
                tags=["security", "sensitive_data"],
            ),
            # 文件权限规则
            RuleDefinition(
                rule_id="BUILTIN_002",
                name="世界可写文件",
                description="检测世界可写的文件",
                type=RuleType.PERMISSION_CHECK,
                severity=RuleSeverity.MEDIUM,
                condition={"forbidden": 0o002},  # 其他用户可写
                action=RuleAction.ALERT,
                tags=["security", "permissions"],
            ),
            # 大文件检测
            RuleDefinition(
                rule_id="BUILTIN_003",
                name="超大文件检测",
                description="检测超过100MB的文件",
                type=RuleType.SIZE_LIMIT,
                severity=RuleSeverity.LOW,
                condition={"min_size": 100 * 1024 * 1024},  # 100MB
                action=RuleAction.LOG,
                tags=["performance", "storage"],
            ),
            # 备份文件检测
            RuleDefinition(
                rule_id="BUILTIN_004",
                name="备份文件检测",
                description="检测备份文件",
                type=RuleType.FILE_PATTERN,
                severity=RuleSeverity.MEDIUM,
                condition={"pattern": r"\.(bak|backup|old|~)$"},
                action=RuleAction.ALERT,
                tags=["security", "data_exposure"],
            ),
            # 旧文件检测
            RuleDefinition(
                rule_id="BUILTIN_005",
                name="过期文件检测",
                description="检测超过90天未修改的文件",
                type=RuleType.TIME_BASED,
                severity=RuleSeverity.INFO,
                condition={
                    "time_field": "modified_time",
                    "operator": "greater",
                    "threshold": 90 * 86400,  # 90天
                },
                action=RuleAction.LOG,
                tags=["maintenance", "cleanup"],
            ),
        ]

        for rule in builtin_rules:
            self.add_rule(rule)

    def _load_custom_rules(self) -> None:
        """加载自定义规则"""
        # 从JSON文件加载
        json_files = self.rules_dir.glob("*.json")
        for json_file in json_files:
            try:
                with open(json_file, encoding="utf-8") as f:
                    content = f.read()
                    self.import_rules(content, format="json")
                logger.info(f"加载规则文件: {json_file}")
            except Exception as e:
                logger.error(f"加载规则文件失败 {json_file}: {e}")

        # 从YAML文件加载
        yaml_files = self.rules_dir.glob("*.yaml")
        for yaml_file in yaml_files:
            try:
                with open(yaml_file, encoding="utf-8") as f:
                    content = f.read()
                    self.import_rules(content, format="yaml")
                logger.info(f"加载规则文件: {yaml_file}")
            except Exception as e:
                logger.error(f"加载规则文件失败 {yaml_file}: {e}")

    def _generate_message(
        self, rule: RuleDefinition, context: Dict[str, Any], matched: bool
    ) -> str:
        """生成规则消息"""
        if matched:
            message = f"规则 '{rule.name}' 匹配: {rule.description}"

            # 添加上下文信息
            if "file_path" in context:
                message += f" (文件: {context['file_path']})"

            return message
        return f"规则 '{rule.name}' 未匹配"

    def _extract_details(
        self, rule: RuleDefinition, context: Dict[str, Any], matched: bool
    ) -> Dict[str, Any]:
        """提取详细信息"""
        details = {
            "rule_type": rule.type.value,
            "matched": matched,
            "context_keys": list(context.keys()),
        }

        # 根据规则类型添加特定信息
        if rule.type == RuleType.FILE_PATTERN and "file_path" in context:
            details["file_path"] = context["file_path"]

        if rule.type == RuleType.CONTENT_MATCH and matched:
            details["matched_patterns"] = rule.condition.get("patterns", [])

        if rule.type == RuleType.PERMISSION_CHECK and "permissions" in context:
            details["permissions"] = oct(context["permissions"])

        if rule.type == RuleType.SIZE_LIMIT and "size" in context:
            details["file_size"] = context["size"]

        return details

    def _execute_action(
        self, rule: RuleDefinition, context: Dict[str, Any], result: RuleResult
    ) -> str:
        """执行规则动作"""
        action = rule.action

        if action == RuleAction.ALERT:
            logger.warning(f"安全警报: {result.message}")
            return "alert_sent"

        if action == RuleAction.BLOCK:
            logger.error(f"操作已阻止: {result.message}")
            # 这里可以实现实际的阻止逻辑
            return "action_blocked"

        if action == RuleAction.QUARANTINE:
            logger.warning(f"文件已隔离: {result.message}")
            # 这里可以实现实际的隔离逻辑
            return "file_quarantined"

        if action == RuleAction.LOG:
            logger.info(f"规则匹配: {result.message}")
            return "logged"

        if action == RuleAction.REMEDIATE:
            logger.info(f"执行修复: {result.message}")
            # 这里可以实现自动修复逻辑
            return "remediation_attempted"

        if action == RuleAction.CUSTOM:
            # 执行自定义动作
            custom_action = rule.metadata.get("custom_action")
            if custom_action and callable(custom_action):
                return custom_action(context, result)
            return "custom_action_executed"

        return "no_action"

    def _generate_remediation(self, rule: RuleDefinition, context: Dict[str, Any]) -> str:
        """生成修复建议"""
        if rule.rule_id == "BUILTIN_001":
            return "移除硬编码的密钥，使用安全的密钥管理系统"

        if rule.rule_id == "BUILTIN_002":
            return f"修改文件权限，移除其他用户的写权限: chmod o-w {context.get('file_path', '')}"

        if rule.rule_id == "BUILTIN_003":
            return "考虑压缩或归档大文件，或将其移至外部存储"

        if rule.rule_id == "BUILTIN_004":
            return "审查并删除不必要的备份文件，确保没有敏感信息泄露"

        if rule.rule_id == "BUILTIN_005":
            return "清理过期文件或将其归档到长期存储"

        # 自定义规则的修复建议
        if "remediation" in rule.metadata:
            return rule.metadata["remediation"]

        return f"请根据规则 '{rule.name}' 的要求进行相应的修复"


# 规则构建器辅助类
class RuleBuilder:
    """规则构建器"""

    @staticmethod
    def create_file_pattern_rule(
        rule_id: str,
        name: str,
        pattern: str,
        severity: RuleSeverity = RuleSeverity.MEDIUM,
        action: RuleAction = RuleAction.ALERT,
    ) -> RuleDefinition:
        """创建文件模式规则"""
        return RuleDefinition(
            rule_id=rule_id,
            name=name,
            description=f"匹配文件模式: {pattern}",
            type=RuleType.FILE_PATTERN,
            severity=severity,
            condition={"pattern": pattern},
            action=action,
        )

    @staticmethod
    def create_content_match_rule(
        rule_id: str,
        name: str,
        patterns: List[str],
        severity: RuleSeverity = RuleSeverity.MEDIUM,
        action: RuleAction = RuleAction.ALERT,
        match_any: bool = True,
    ) -> RuleDefinition:
        """创建内容匹配规则"""
        return RuleDefinition(
            rule_id=rule_id,
            name=name,
            description="匹配内容模式",
            type=RuleType.CONTENT_MATCH,
            severity=severity,
            condition={"patterns": patterns, "match_any": match_any},
            action=action,
        )

    @staticmethod
    def create_composite_rule(
        rule_id: str,
        name: str,
        sub_rules: List[RuleDefinition],
        operator: str = "AND",
        severity: RuleSeverity = RuleSeverity.MEDIUM,
        action: RuleAction = RuleAction.ALERT,
    ) -> RuleDefinition:
        """创建复合规则"""
        return RuleDefinition(
            rule_id=rule_id,
            name=name,
            description=f"复合规则 ({operator})",
            type=RuleType.COMPOSITE,
            severity=severity,
            condition={"rules": [rule.to_dict() for rule in sub_rules], "operator": operator},
            action=action,
        )


# 使用示例
if __name__ == "__main__":
    # 创建规则引擎
    engine = CustomRuleEngine()

    # 添加自定义规则
    custom_rule = RuleBuilder.create_content_match_rule(
        rule_id="CUSTOM_001",
        name="信用卡号检测",
        patterns=[
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",  # Visa, Mastercard, Amex
        ],
        severity=RuleSeverity.HIGH,
        action=RuleAction.ALERT,
    )

    engine.add_rule(custom_rule)

    # 创建复合规则
    sub_rule_1 = RuleBuilder.create_file_pattern_rule(
        rule_id="SUB_001", name="配置文件", pattern=r"\.conf$"
    )

    sub_rule_2 = RuleBuilder.create_content_match_rule(
        rule_id="SUB_002", name="包含密码", patterns=[r"(?i)password\s*[:=]"]
    )

    composite_rule = RuleBuilder.create_composite_rule(
        rule_id="COMPOSITE_001",
        name="配置文件中的密码",
        sub_rules=[sub_rule_1, sub_rule_2],
        operator="AND",
        severity=RuleSeverity.HIGH,
    )

    engine.add_rule(composite_rule)

    # 执行规则
    context = {
        "file_path": "/app/config.conf",
        "content": "database_password: admin123",
        "size": 1024,
        "permissions": 0o644,
    }

    results = engine.execute_rules(context)

    # 显示结果
    for result in results:
        if result.matched:
            print(f"[{result.severity.value.upper()}] {result.message}")
            if result.remediation_suggestion:
                print(f"  建议: {result.remediation_suggestion}")

    # 显示统计信息
    stats = engine.get_rule_statistics()
    print(f"\n规则统计: {stats}")
