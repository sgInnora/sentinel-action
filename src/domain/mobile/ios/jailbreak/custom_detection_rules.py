#!/usr/bin/env python3
"""
自定义检测规则引擎

提供灵活的越狱检测规则定义和执行：
- 规则DSL（领域特定语言）
- 规则编译和验证
- 动态规则加载
- 规则优先级管理
- 规则条件组合
- 自定义动作执行
- 规则性能优化

作者: Claude
日期: 2025-07-17
版本: 1.0.0
"""

import ast
import hashlib
import json
import logging
import os
import re
import sys
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

import yaml


# 配置日志
logger = logging.getLogger(__name__)


class RuleType(Enum):
    """规则类型枚举"""

    FILESYSTEM = "filesystem"
    PROCESS = "process"
    NETWORK = "network"
    BEHAVIOR = "behavior"
    MEMORY = "memory"
    SIGNATURE = "signature"
    COMPOSITE = "composite"


class RuleOperator(Enum):
    """规则操作符枚举"""

    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    MATCHES = "matches"  # 正则匹配
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    IN = "in"
    NOT_IN = "not_in"
    EXISTS = "exists"
    NOT_EXISTS = "not_exists"


class LogicalOperator(Enum):
    """逻辑操作符枚举"""

    AND = "and"
    OR = "or"
    NOT = "not"


@dataclass
class RuleCondition:
    """规则条件"""

    field: str
    operator: RuleOperator
    value: Any
    case_sensitive: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleAction:
    """规则动作"""

    action_type: str
    parameters: Dict[str, Any]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CustomRule:
    """自定义规则"""

    rule_id: str
    name: str
    description: str
    rule_type: RuleType
    conditions: List[Union[RuleCondition, "RuleGroup"]]
    actions: List[RuleAction]
    severity: str  # low, medium, high, critical
    confidence: float = 0.8
    enabled: bool = True
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)


@dataclass
class RuleGroup:
    """规则条件组"""

    operator: LogicalOperator
    conditions: List[Union[RuleCondition, "RuleGroup"]]


class CustomDetectionRuleEngine:
    """自定义检测规则引擎"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化规则引擎

        参数:
            config: 配置字典
        """
        self.config = config or {}
        self.rules: Dict[str, CustomRule] = {}
        self.rule_cache: Dict[str, Any] = {}
        self.evaluators: Dict[RuleOperator, Callable] = self._init_evaluators()
        self.action_handlers: Dict[str, Callable] = self._init_action_handlers()
        self.rule_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

        # 加载规则
        self._load_rules()

    def _init_evaluators(self) -> Dict[RuleOperator, Callable]:
        """初始化条件评估器"""
        return {
            RuleOperator.EQUALS: lambda a, b, cs: a == b,
            RuleOperator.NOT_EQUALS: lambda a, b, cs: a != b,
            RuleOperator.CONTAINS: lambda a, b, cs: self._contains(a, b, cs),
            RuleOperator.NOT_CONTAINS: lambda a, b, cs: not self._contains(a, b, cs),
            RuleOperator.MATCHES: lambda a, b, cs: self._matches(a, b, cs),
            RuleOperator.GREATER_THAN: lambda a, b, cs: float(a) > float(b),
            RuleOperator.LESS_THAN: lambda a, b, cs: float(a) < float(b),
            RuleOperator.IN: lambda a, b, cs: a in b,
            RuleOperator.NOT_IN: lambda a, b, cs: a not in b,
            RuleOperator.EXISTS: lambda a, b, cs: a is not None,
            RuleOperator.NOT_EXISTS: lambda a, b, cs: a is None,
        }

    def _init_action_handlers(self) -> Dict[str, Callable]:
        """初始化动作处理器"""
        return {
            "log": self._action_log,
            "alert": self._action_alert,
            "block": self._action_block,
            "collect": self._action_collect,
            "tag": self._action_tag,
            "score": self._action_score,
            "custom": self._action_custom,
        }

    def _load_rules(self) -> None:
        """加载规则"""
        # 从默认规则文件加载
        default_rules = self._load_default_rules()
        for rule in default_rules:
            self.add_rule(rule)

        # 从配置文件加载
        rules_dir = self.config.get("rules_directory", "./rules")
        if os.path.exists(rules_dir):
            for rule_file in Path(rules_dir).glob("*.yaml"):
                try:
                    rules = self._load_rules_from_file(rule_file)
                    for rule in rules:
                        self.add_rule(rule)
                except Exception as e:
                    logger.warning(f"加载规则文件失败 {rule_file}: {e}")

    def _load_default_rules(self) -> List[CustomRule]:
        """加载默认规则"""
        default_rules = []

        # 1. 文件系统规则
        cydia_rule = CustomRule(
            rule_id="default_cydia_detection",
            name="Cydia应用检测",
            description="检测Cydia应用的存在",
            rule_type=RuleType.FILESYSTEM,
            conditions=[
                RuleCondition(
                    field="path", operator=RuleOperator.EXISTS, value="/Applications/Cydia.app"
                )
            ],
            actions=[
                RuleAction(action_type="log", parameters={"message": "检测到Cydia应用"}),
                RuleAction(action_type="score", parameters={"value": 0.9}),
            ],
            severity="high",
            confidence=0.95,
            tags=["jailbreak", "cydia"],
        )
        default_rules.append(cydia_rule)

        # 2. 进程规则
        ssh_rule = CustomRule(
            rule_id="default_ssh_process",
            name="SSH守护进程检测",
            description="检测SSH守护进程",
            rule_type=RuleType.PROCESS,
            conditions=[
                RuleCondition(field="process_name", operator=RuleOperator.EQUALS, value="sshd")
            ],
            actions=[
                RuleAction(action_type="log", parameters={"message": "检测到SSH守护进程"}),
                RuleAction(action_type="alert", parameters={"level": "medium"}),
            ],
            severity="medium",
            confidence=0.8,
            tags=["jailbreak", "ssh"],
        )
        default_rules.append(ssh_rule)

        # 3. 签名规则
        substrate_rule = CustomRule(
            rule_id="default_substrate_signature",
            name="MobileSubstrate签名检测",
            description="检测MobileSubstrate框架签名",
            rule_type=RuleType.SIGNATURE,
            conditions=[
                RuleCondition(
                    field="binary_content", operator=RuleOperator.CONTAINS, value=b"MSHookFunction"
                )
            ],
            actions=[
                RuleAction(action_type="log", parameters={"message": "检测到MobileSubstrate签名"}),
                RuleAction(action_type="tag", parameters={"tag": "substrate_hook"}),
            ],
            severity="high",
            confidence=0.9,
            tags=["jailbreak", "substrate", "hook"],
        )
        default_rules.append(substrate_rule)

        # 4. 组合规则
        composite_rule = CustomRule(
            rule_id="default_composite_detection",
            name="综合越狱检测",
            description="基于多个指标的综合检测",
            rule_type=RuleType.COMPOSITE,
            conditions=[
                RuleGroup(
                    operator=LogicalOperator.OR,
                    conditions=[
                        RuleCondition(
                            field="path",
                            operator=RuleOperator.EXISTS,
                            value="/Applications/Cydia.app",
                        ),
                        RuleCondition(
                            field="path", operator=RuleOperator.EXISTS, value="/var/lib/dpkg"
                        ),
                        RuleGroup(
                            operator=LogicalOperator.AND,
                            conditions=[
                                RuleCondition(
                                    field="process_name",
                                    operator=RuleOperator.IN,
                                    value=["jailbreakd", "substituted"],
                                ),
                                RuleCondition(
                                    field="binary_content",
                                    operator=RuleOperator.MATCHES,
                                    value=r"lib(substrate|substitute|hooker)\.dylib",
                                ),
                            ],
                        ),
                    ],
                )
            ],
            actions=[
                RuleAction(action_type="log", parameters={"message": "综合指标显示设备已越狱"}),
                RuleAction(action_type="score", parameters={"value": 0.95}),
                RuleAction(action_type="alert", parameters={"level": "critical"}),
            ],
            severity="critical",
            confidence=0.95,
            tags=["jailbreak", "composite"],
        )
        default_rules.append(composite_rule)

        return default_rules

    def _load_rules_from_file(self, filepath: Path) -> List[CustomRule]:
        """从文件加载规则"""
        rules = []

        try:
            with open(filepath, encoding="utf-8") as f:
                if filepath.suffix == ".yaml" or filepath.suffix == ".yml":
                    rule_data = yaml.safe_load(f)
                elif filepath.suffix == ".json":
                    rule_data = json.load(f)
                else:
                    logger.warning(f"不支持的规则文件格式: {filepath}")
                    return rules

            # 解析规则数据
            if isinstance(rule_data, list):
                for item in rule_data:
                    rule = self._parse_rule_data(item)
                    if rule:
                        rules.append(rule)
            elif isinstance(rule_data, dict):
                rule = self._parse_rule_data(rule_data)
                if rule:
                    rules.append(rule)

        except Exception as e:
            logger.error(f"加载规则文件失败 {filepath}: {e}")

        return rules

    def _parse_rule_data(self, data: Dict[str, Any]) -> Optional[CustomRule]:
        """解析规则数据"""
        try:
            # 解析条件
            conditions = self._parse_conditions(data.get("conditions", []))

            # 解析动作
            actions = []
            for action_data in data.get("actions", []):
                action = RuleAction(
                    action_type=action_data["type"],
                    parameters=action_data.get("parameters", {}),
                    metadata=action_data.get("metadata", {}),
                )
                actions.append(action)

            # 创建规则
            rule = CustomRule(
                rule_id=data["id"],
                name=data["name"],
                description=data.get("description", ""),
                rule_type=RuleType(data["type"]),
                conditions=conditions,
                actions=actions,
                severity=data.get("severity", "medium"),
                confidence=data.get("confidence", 0.8),
                enabled=data.get("enabled", True),
                tags=data.get("tags", []),
                metadata=data.get("metadata", {}),
            )

            return rule

        except Exception as e:
            logger.error(f"解析规则数据失败: {e}")
            return None

    def _parse_conditions(
        self, conditions_data: List[Dict[str, Any]]
    ) -> List[Union[RuleCondition, RuleGroup]]:
        """解析条件数据"""
        conditions = []

        for condition_data in conditions_data:
            if "operator" in condition_data and condition_data["operator"] in ["and", "or", "not"]:
                # 这是一个条件组
                group = RuleGroup(
                    operator=LogicalOperator(condition_data["operator"]),
                    conditions=self._parse_conditions(condition_data.get("conditions", [])),
                )
                conditions.append(group)
            else:
                # 这是一个普通条件
                condition = RuleCondition(
                    field=condition_data["field"],
                    operator=RuleOperator(condition_data["operator"]),
                    value=condition_data["value"],
                    case_sensitive=condition_data.get("case_sensitive", True),
                    metadata=condition_data.get("metadata", {}),
                )
                conditions.append(condition)

        return conditions

    def add_rule(self, rule: CustomRule) -> None:
        """添加规则"""
        self.rules[rule.rule_id] = rule
        self.rule_cache.pop(rule.rule_id, None)  # 清除缓存
        logger.info(f"添加规则: {rule.rule_id} - {rule.name}")

    def remove_rule(self, rule_id: str) -> None:
        """删除规则"""
        if rule_id in self.rules:
            del self.rules[rule_id]
            self.rule_cache.pop(rule_id, None)
            logger.info(f"删除规则: {rule_id}")

    def enable_rule(self, rule_id: str) -> None:
        """启用规则"""
        if rule_id in self.rules:
            self.rules[rule_id].enabled = True
            logger.info(f"启用规则: {rule_id}")

    def disable_rule(self, rule_id: str) -> None:
        """禁用规则"""
        if rule_id in self.rules:
            self.rules[rule_id].enabled = False
            logger.info(f"禁用规则: {rule_id}")

    def evaluate_rules(
        self,
        context: Dict[str, Any],
        rule_types: Optional[List[RuleType]] = None,
        tags: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        评估规则

        参数:
            context: 评估上下文
            rule_types: 要评估的规则类型（可选）
            tags: 要评估的规则标签（可选）

        返回:
            匹配的规则结果列表
        """
        results = []

        for rule_id, rule in self.rules.items():
            # 检查规则是否启用
            if not rule.enabled:
                continue

            # 过滤规则类型
            if rule_types and rule.rule_type not in rule_types:
                continue

            # 过滤标签
            if tags and not any(tag in rule.tags for tag in tags):
                continue

            # 评估规则
            result = self._evaluate_rule(rule, context)
            if result["matched"]:
                results.append(result)

        # 按严重程度和置信度排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        results.sort(
            key=lambda r: (severity_order.get(r["rule"]["severity"], 4), -r["rule"]["confidence"])
        )

        return results

    def _evaluate_rule(self, rule: CustomRule, context: Dict[str, Any]) -> Dict[str, Any]:
        """评估单个规则"""
        start_time = time.time()

        # 检查缓存
        cache_key = self._generate_cache_key(rule, context)
        if cache_key in self.rule_cache:
            cached_result = self.rule_cache[cache_key]
            self.rule_stats[rule.rule_id]["cache_hits"] += 1
            return cached_result

        # 评估条件
        matched = self._evaluate_conditions(rule.conditions, context)

        # 构建结果
        result = {
            "rule": {
                "id": rule.rule_id,
                "name": rule.name,
                "type": rule.rule_type.value,
                "severity": rule.severity,
                "confidence": rule.confidence,
                "tags": rule.tags,
            },
            "matched": matched,
            "timestamp": time.time(),
            "evaluation_time": time.time() - start_time,
        }

        # 执行动作
        if matched:
            actions_result = self._execute_actions(rule.actions, context, rule)
            result["actions_result"] = actions_result
            self.rule_stats[rule.rule_id]["matches"] += 1

        # 缓存结果
        self.rule_cache[cache_key] = result
        self.rule_stats[rule.rule_id]["evaluations"] += 1

        return result

    def _evaluate_conditions(
        self, conditions: List[Union[RuleCondition, RuleGroup]], context: Dict[str, Any]
    ) -> bool:
        """评估条件列表（默认AND逻辑）"""
        if not conditions:
            return True

        for condition in conditions:
            if isinstance(condition, RuleGroup):
                if not self._evaluate_condition_group(condition, context):
                    return False
            else:
                if not self._evaluate_condition(condition, context):
                    return False

        return True

    def _evaluate_condition_group(self, group: RuleGroup, context: Dict[str, Any]) -> bool:
        """评估条件组"""
        if group.operator == LogicalOperator.AND:
            return all(self._evaluate_condition_or_group(c, context) for c in group.conditions)
        if group.operator == LogicalOperator.OR:
            return any(self._evaluate_condition_or_group(c, context) for c in group.conditions)
        if group.operator == LogicalOperator.NOT:
            return not any(self._evaluate_condition_or_group(c, context) for c in group.conditions)

        return False

    def _evaluate_condition_or_group(
        self, condition: Union[RuleCondition, RuleGroup], context: Dict[str, Any]
    ) -> bool:
        """评估条件或条件组"""
        if isinstance(condition, RuleGroup):
            return self._evaluate_condition_group(condition, context)
        return self._evaluate_condition(condition, context)

    def _evaluate_condition(self, condition: RuleCondition, context: Dict[str, Any]) -> bool:
        """评估单个条件"""
        try:
            # 获取字段值
            field_value = self._get_field_value(condition.field, context)

            # 获取评估器
            evaluator = self.evaluators.get(condition.operator)
            if not evaluator:
                logger.warning(f"未知的操作符: {condition.operator}")
                return False

            # 评估条件
            return evaluator(field_value, condition.value, condition.case_sensitive)

        except Exception as e:
            logger.error(f"条件评估失败: {e}")
            return False

    def _get_field_value(self, field: str, context: Dict[str, Any]) -> Any:
        """获取字段值（支持嵌套字段）"""
        if "." in field:
            # 支持点号访问嵌套字段
            parts = field.split(".")
            value = context
            for part in parts:
                if isinstance(value, dict):
                    value = value.get(part)
                else:
                    return None
            return value
        return context.get(field)

    def _execute_actions(
        self, actions: List[RuleAction], context: Dict[str, Any], rule: CustomRule
    ) -> List[Dict[str, Any]]:
        """执行动作列表"""
        results = []

        for action in actions:
            try:
                handler = self.action_handlers.get(action.action_type)
                if handler:
                    result = handler(action, context, rule)
                    results.append(
                        {"action_type": action.action_type, "success": True, "result": result}
                    )
                else:
                    logger.warning(f"未知的动作类型: {action.action_type}")
                    results.append(
                        {
                            "action_type": action.action_type,
                            "success": False,
                            "error": "Unknown action type",
                        }
                    )
            except Exception as e:
                logger.error(f"动作执行失败 {action.action_type}: {e}")
                results.append(
                    {"action_type": action.action_type, "success": False, "error": str(e)}
                )

        return results

    # 条件评估辅助方法

    def _contains(self, value: Any, pattern: Any, case_sensitive: bool) -> bool:
        """字符串包含检查"""
        if isinstance(value, str) and isinstance(pattern, str):
            if not case_sensitive:
                return pattern.lower() in value.lower()
            return pattern in value
        if isinstance(value, bytes) and isinstance(pattern, bytes):
            return pattern in value
        if isinstance(value, list):
            return pattern in value
        return False

    def _matches(self, value: Any, pattern: str, case_sensitive: bool) -> bool:
        """正则表达式匹配"""
        if not isinstance(value, str):
            value = str(value)

        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            return bool(re.match(pattern, value, flags))
        except Exception as e:
            logger.error(f"正则匹配失败: {e}")
            return False

    # 动作处理方法

    def _action_log(self, action: RuleAction, context: Dict[str, Any], rule: CustomRule) -> Any:
        """日志动作"""
        message = action.parameters.get("message", f"Rule {rule.rule_id} matched")
        level = action.parameters.get("level", "INFO")

        log_message = f"[{rule.rule_id}] {message}"

        if level == "DEBUG":
            logger.debug(log_message)
        elif level == "INFO":
            logger.info(log_message)
        elif level == "WARNING":
            logger.warning(log_message)
        elif level == "ERROR":
            logger.error(log_message)

        return {"logged": True, "message": log_message}

    def _action_alert(self, action: RuleAction, context: Dict[str, Any], rule: CustomRule) -> Any:
        """警报动作"""
        alert_level = action.parameters.get("level", "medium")
        alert_message = action.parameters.get("message", f"Rule {rule.name} triggered")

        # 这里应该调用实际的警报系统
        alert_data = {
            "rule_id": rule.rule_id,
            "rule_name": rule.name,
            "severity": rule.severity,
            "level": alert_level,
            "message": alert_message,
            "timestamp": time.time(),
        }

        logger.warning(f"ALERT: {alert_data}")

        return alert_data

    def _action_block(self, action: RuleAction, context: Dict[str, Any], rule: CustomRule) -> Any:
        """阻止动作"""
        target = action.parameters.get("target", "access")
        duration = action.parameters.get("duration", 3600)  # 默认1小时

        # 这里应该调用实际的阻止机制
        block_data = {
            "rule_id": rule.rule_id,
            "target": target,
            "duration": duration,
            "timestamp": time.time(),
        }

        logger.info(f"BLOCK: {block_data}")

        return block_data

    def _action_collect(self, action: RuleAction, context: Dict[str, Any], rule: CustomRule) -> Any:
        """收集动作"""
        fields = action.parameters.get("fields", [])
        destination = action.parameters.get("destination", "evidence")

        # 收集指定字段
        collected_data = {}
        for field in fields:
            value = self._get_field_value(field, context)
            if value is not None:
                collected_data[field] = value

        # 这里应该实际保存收集的数据
        collection_result = {
            "rule_id": rule.rule_id,
            "collected_fields": list(collected_data.keys()),
            "destination": destination,
            "timestamp": time.time(),
        }

        logger.info(f"COLLECT: {collection_result}")

        return collection_result

    def _action_tag(self, action: RuleAction, context: Dict[str, Any], rule: CustomRule) -> Any:
        """标记动作"""
        tag = action.parameters.get("tag", rule.rule_id)

        # 添加标记到上下文
        if "tags" not in context:
            context["tags"] = []

        if tag not in context["tags"]:
            context["tags"].append(tag)

        return {"tag_added": tag}

    def _action_score(self, action: RuleAction, context: Dict[str, Any], rule: CustomRule) -> Any:
        """评分动作"""
        score_value = action.parameters.get("value", 0.5)
        score_type = action.parameters.get("type", "risk")

        # 更新评分
        if "scores" not in context:
            context["scores"] = {}

        current_score = context["scores"].get(score_type, 0.0)
        new_score = min(current_score + score_value, 1.0)
        context["scores"][score_type] = new_score

        return {"score_type": score_type, "new_score": new_score}

    def _action_custom(self, action: RuleAction, context: Dict[str, Any], rule: CustomRule) -> Any:
        """自定义动作"""
        handler_name = action.parameters.get("handler")

        if handler_name:
            # 查找自定义处理器
            custom_handler = self.config.get("custom_handlers", {}).get(handler_name)
            if custom_handler and callable(custom_handler):
                return custom_handler(action, context, rule)

        logger.warning(f"未找到自定义处理器: {handler_name}")
        return {"error": "Custom handler not found"}

    def _generate_cache_key(self, rule: CustomRule, context: Dict[str, Any]) -> str:
        """生成缓存键"""
        # 使用规则ID和上下文的哈希值
        context_str = json.dumps(context, sort_keys=True)
        context_hash = hashlib.md5(context_str.encode()).hexdigest()  # nosec B324
        return f"{rule.rule_id}_{context_hash}"

    def compile_rule(self, rule_code: str) -> Optional[CustomRule]:
        """编译规则代码（支持DSL）"""
        try:
            # 解析DSL代码
            parsed = self._parse_dsl(rule_code)

            # 创建规则对象
            rule = CustomRule(
                rule_id=parsed.get("id", str(time.time())),
                name=parsed["name"],
                description=parsed.get("description", ""),
                rule_type=RuleType(parsed["type"]),
                conditions=self._compile_conditions(parsed["conditions"]),
                actions=self._compile_actions(parsed["actions"]),
                severity=parsed.get("severity", "medium"),
                confidence=parsed.get("confidence", 0.8),
                tags=parsed.get("tags", []),
            )

            return rule

        except Exception as e:
            logger.error(f"规则编译失败: {e}")
            return None

    def _parse_dsl(self, dsl_code: str) -> Dict[str, Any]:
        """解析DSL代码"""
        # 这里可以实现自定义的DSL解析器
        # 为简化，我们使用Python的eval（实际应用中应该使用更安全的解析器）

        # 安全的eval环境
        safe_globals = {
            "Rule": dict,
            "Condition": dict,
            "Action": dict,
            "And": lambda *args: {"operator": "and", "conditions": args},
            "Or": lambda *args: {"operator": "or", "conditions": args},
            "Not": lambda *args: {"operator": "not", "conditions": args},
        }

        try:
            import ast

            tree = ast.parse(dsl_code, mode="eval")
            _ALLOWED_NAMES = frozenset(safe_globals.keys())
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id not in _ALLOWED_NAMES:
                    raise NameError(f"DSL中不允许的名称: {node.id}")
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    raise SyntaxError("DSL中不允许import语句")
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    if node.value.id.startswith("_"):
                        raise SyntaxError(f"DSL中不允许访问私有属性: {node.value.id}")
            code = compile(tree, "<dsl>", "eval")
            parsed = eval(code, {"__builtins__": {}}, safe_globals)
            return parsed
        except (NameError, SyntaxError):
            raise
        except Exception as e:
            raise ValueError(f"DSL解析失败: {e}")

    def _compile_conditions(self, conditions_dsl: Any) -> List[Union[RuleCondition, RuleGroup]]:
        """编译条件DSL"""
        # 实现条件编译逻辑
        return self._parse_conditions(
            conditions_dsl if isinstance(conditions_dsl, list) else [conditions_dsl]
        )

    def _compile_actions(self, actions_dsl: Any) -> List[RuleAction]:
        """编译动作DSL"""
        # 实现动作编译逻辑
        actions = []
        for action_dsl in actions_dsl if isinstance(actions_dsl, list) else [actions_dsl]:
            action = RuleAction(
                action_type=action_dsl["type"], parameters=action_dsl.get("parameters", {})
            )
            actions.append(action)
        return actions

    def validate_rule(self, rule: CustomRule) -> List[str]:
        """验证规则"""
        errors = []

        # 验证必填字段
        if not rule.rule_id:
            errors.append("规则ID不能为空")
        if not rule.name:
            errors.append("规则名称不能为空")

        # 验证条件
        if not rule.conditions:
            errors.append("规则必须至少包含一个条件")

        # 验证动作
        if not rule.actions:
            errors.append("规则必须至少包含一个动作")

        # 验证动作处理器
        for action in rule.actions:
            if action.action_type not in self.action_handlers:
                errors.append(f"未知的动作类型: {action.action_type}")

        # 验证严重程度
        valid_severities = ["low", "medium", "high", "critical"]
        if rule.severity not in valid_severities:
            errors.append(f"无效的严重程度: {rule.severity}")

        # 验证置信度
        if not 0 <= rule.confidence <= 1:
            errors.append(f"置信度必须在0-1之间: {rule.confidence}")

        return errors

    def export_rules(self, format: str = "yaml") -> str:
        """导出规则"""
        rules_data = []

        for rule_id, rule in self.rules.items():
            rule_data = {
                "id": rule.rule_id,
                "name": rule.name,
                "description": rule.description,
                "type": rule.rule_type.value,
                "conditions": self._export_conditions(rule.conditions),
                "actions": self._export_actions(rule.actions),
                "severity": rule.severity,
                "confidence": rule.confidence,
                "enabled": rule.enabled,
                "tags": rule.tags,
                "metadata": rule.metadata,
            }
            rules_data.append(rule_data)

        if format == "yaml":
            return yaml.dump(rules_data, default_flow_style=False)
        if format == "json":
            return json.dumps(rules_data, indent=2)
        raise ValueError(f"不支持的导出格式: {format}")

    def _export_conditions(
        self, conditions: List[Union[RuleCondition, RuleGroup]]
    ) -> List[Dict[str, Any]]:
        """导出条件"""
        exported = []

        for condition in conditions:
            if isinstance(condition, RuleGroup):
                exported.append(
                    {
                        "operator": condition.operator.value,
                        "conditions": self._export_conditions(condition.conditions),
                    }
                )
            else:
                exported.append(
                    {
                        "field": condition.field,
                        "operator": condition.operator.value,
                        "value": condition.value,
                        "case_sensitive": condition.case_sensitive,
                        "metadata": condition.metadata,
                    }
                )

        return exported

    def _export_actions(self, actions: List[RuleAction]) -> List[Dict[str, Any]]:
        """导出动作"""
        exported = []

        for action in actions:
            exported.append(
                {
                    "type": action.action_type,
                    "parameters": action.parameters,
                    "metadata": action.metadata,
                }
            )

        return exported

    def get_statistics(self) -> Dict[str, Any]:
        """获取规则引擎统计信息"""
        return {
            "total_rules": len(self.rules),
            "enabled_rules": len([r for r in self.rules.values() if r.enabled]),
            "rules_by_type": self._count_rules_by_type(),
            "rules_by_severity": self._count_rules_by_severity(),
            "rule_stats": dict(self.rule_stats),
            "cache_size": len(self.rule_cache),
        }

    def _count_rules_by_type(self) -> Dict[str, int]:
        """按类型统计规则"""
        counts = defaultdict(int)
        for rule in self.rules.values():
            counts[rule.rule_type.value] += 1
        return dict(counts)

    def _count_rules_by_severity(self) -> Dict[str, int]:
        """按严重程度统计规则"""
        counts = defaultdict(int)
        for rule in self.rules.values():
            counts[rule.severity] += 1
        return dict(counts)

    def cleanup(self) -> None:
        """清理资源"""
        self.rules.clear()
        self.rule_cache.clear()
        self.rule_stats.clear()


# 使用示例
if __name__ == "__main__":
    # 创建规则引擎
    engine = CustomDetectionRuleEngine()

    # 创建自定义规则
    custom_rule = CustomRule(
        rule_id="custom_advanced_detection",
        name="高级越狱检测",
        description="使用多种技术的高级检测",
        rule_type=RuleType.COMPOSITE,
        conditions=[
            RuleGroup(
                operator=LogicalOperator.AND,
                conditions=[
                    RuleCondition(
                        field="confidence", operator=RuleOperator.GREATER_THAN, value=0.7
                    ),
                    RuleGroup(
                        operator=LogicalOperator.OR,
                        conditions=[
                            RuleCondition(
                                field="jailbreak_type",
                                operator=RuleOperator.IN,
                                value=["rootless", "traditional"],
                            ),
                            RuleCondition(
                                field="bypass_techniques",
                                operator=RuleOperator.CONTAINS,
                                value="advanced",
                            ),
                        ],
                    ),
                ],
            )
        ],
        actions=[
            RuleAction(
                action_type="log", parameters={"message": "高级越狱技术检测到", "level": "WARNING"}
            ),
            RuleAction(action_type="score", parameters={"value": 0.9, "type": "risk"}),
            RuleAction(
                action_type="alert", parameters={"level": "high", "message": "需要立即响应"}
            ),
        ],
        severity="high",
        confidence=0.9,
        tags=["advanced", "jailbreak", "priority"],
    )

    # 添加规则
    engine.add_rule(custom_rule)

    # 准备上下文
    context = {
        "confidence": 0.85,
        "jailbreak_type": "rootless",
        "bypass_techniques": ["substrate_hook", "advanced_hiding"],
        "path": "/Applications/Cydia.app",
        "process_name": "jailbreakd",
    }

    # 评估规则
    results = engine.evaluate_rules(context)

    # 显示结果
    for result in results:
        print(f"\n规则匹配: {result['rule']['name']}")
        print(f"严重程度: {result['rule']['severity']}")
        print(f"置信度: {result['rule']['confidence']}")
        if "actions_result" in result:
            print(f"执行的动作: {len(result['actions_result'])} 个")

    # 导出规则
    yaml_rules = engine.export_rules(format="yaml")
    print(f"\n导出的规则:\n{yaml_rules}")

    # 获取统计信息
    stats = engine.get_statistics()
    print("\n规则引擎统计:")
    print(f"总规则数: {stats['total_rules']}")
    print(f"启用规则数: {stats['enabled_rules']}")
    print(f"按类型分布: {stats['rules_by_type']}")
    print(f"按严重程度分布: {stats['rules_by_severity']}")

    # 清理资源
    engine.cleanup()
