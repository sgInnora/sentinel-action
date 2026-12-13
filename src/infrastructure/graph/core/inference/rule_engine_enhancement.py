"""
规则引擎增强模块

为RuleEngine提供高级扩展，增强知识图谱推理的规则处理能力，
支持复杂规则模板、规则优化、自动规则生成和规则可视化。
"""

import json
import logging
import os
import re
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from ..entity_model import EntityModel, EntityType
from ..graph_query import GraphQuery
from ..relation_manager import RelationManager, RelationQuery
from ..relation_model import RelationModel, RelationType
from .inference_engine import InferenceResult
from .rule_engine import (
    Rule,
    RuleAction,
    RuleActionType,
    RuleCondition,
    RuleConditionOperator,
    RuleEngine,
    RuleType,
)


# 配置日志
logger = logging.getLogger(__name__)


class RuleTemplate:
    """
    规则模板

    定义通用规则模板，支持参数化定制规则。
    """

    def __init__(
        self,
        template_id: str,
        name: str,
        rule_type: RuleType,
        description: str = "",
        parameters: Dict[str, Any] = None,
    ):
        """
        初始化规则模板

        Args:
            template_id: 模板ID
            name: 模板名称
            rule_type: 规则类型
            description: 模板描述
            parameters: 模板参数
        """
        self.template_id = template_id
        self.name = name
        self.rule_type = rule_type
        self.description = description
        self.parameters = parameters or {}
        self.condition_templates = []
        self.action_templates = []
        self.created_at = time.strftime("%Y-%m-%d %H:%M:%S")

    def add_condition_template(
        self,
        field_template: str,
        operator: RuleConditionOperator,
        value_template: Any,
        description: str = "",
    ):
        """
        添加条件模板

        Args:
            field_template: 字段模板，可包含参数占位符
            operator: 条件操作符
            value_template: 值模板，可包含参数占位符
            description: 条件描述
        """
        self.condition_templates.append(
            {
                "field_template": field_template,
                "operator": operator,
                "value_template": value_template,
                "description": description,
            }
        )

    def add_action_template(
        self,
        action_type: RuleActionType,
        parameter_templates: Dict[str, Any],
        description: str = "",
    ):
        """
        添加动作模板

        Args:
            action_type: 动作类型
            parameter_templates: 参数模板，可包含参数占位符
            description: 动作描述
        """
        self.action_templates.append(
            {
                "action_type": action_type,
                "parameter_templates": parameter_templates,
                "description": description,
            }
        )

    def instantiate_rule(self, rule_id: str, parameter_values: Dict[str, Any]) -> Rule:
        """
        实例化规则

        使用提供的参数值创建具体的规则实例。

        Args:
            rule_id: 规则ID
            parameter_values: 参数值

        Returns:
            规则实例
        """
        # 替换名称和描述中的参数
        name = self._replace_parameters(self.name, parameter_values)
        description = self._replace_parameters(self.description, parameter_values)

        # 创建条件实例
        conditions = []
        for template in self.condition_templates:
            field = self._replace_parameters(template["field_template"], parameter_values)

            # 处理值模板
            value_template = template["value_template"]
            value = self._process_value_template(value_template, parameter_values)

            # 创建条件
            condition = RuleCondition(
                field=field,
                operator=template["operator"],
                value=value,
                description=self._replace_parameters(template["description"], parameter_values),
            )
            conditions.append(condition)

        # 创建动作实例
        actions = []
        for template in self.action_templates:
            # 处理参数模板
            parameters = {}
            for key, value_template in template["parameter_templates"].items():
                parameters[key] = self._process_value_template(value_template, parameter_values)

            # 创建动作
            action = RuleAction(
                action_type=template["action_type"],
                parameters=parameters,
                description=self._replace_parameters(template["description"], parameter_values),
            )
            actions.append(action)

        # 创建规则
        rule = Rule(
            id=rule_id,
            name=name,
            rule_type=self.rule_type,
            conditions=conditions,
            actions=actions,
            description=description,
            priority=parameter_values.get("priority", 0),
            enabled=parameter_values.get("enabled", True),
            confidence_factor=parameter_values.get("confidence_factor", 0.9),
        )

        return rule

    def _replace_parameters(self, template: str, parameter_values: Dict[str, Any]) -> str:
        """
        替换参数

        Args:
            template: 模板字符串
            parameter_values: 参数值

        Returns:
            替换后的字符串
        """
        if not isinstance(template, str):
            return template

        result = template
        for key, value in parameter_values.items():
            placeholder = "{{" + key + "}}"
            if placeholder in result:
                result = result.replace(placeholder, str(value))

        return result

    def _process_value_template(self, value_template: Any, parameter_values: Dict[str, Any]) -> Any:
        """
        处理值模板

        处理不同类型的值模板，包括字符串、列表、字典等。

        Args:
            value_template: 值模板
            parameter_values: 参数值

        Returns:
            处理后的值
        """
        if isinstance(value_template, str):
            return self._replace_parameters(value_template, parameter_values)

        if isinstance(value_template, list):
            return [self._process_value_template(item, parameter_values) for item in value_template]

        if isinstance(value_template, dict):
            return {
                k: self._process_value_template(v, parameter_values)
                for k, v in value_template.items()
            }

        if isinstance(value_template, dict) and "_param" in value_template:
            # 直接引用参数
            param_name = value_template["_param"]
            default_value = value_template.get("_default")
            return parameter_values.get(param_name, default_value)

        return value_template

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        return {
            "template_id": self.template_id,
            "name": self.name,
            "rule_type": self.rule_type.value,
            "description": self.description,
            "parameters": self.parameters,
            "condition_templates": [
                {
                    "field_template": t["field_template"],
                    "operator": t["operator"].value,
                    "value_template": t["value_template"],
                    "description": t["description"],
                }
                for t in self.condition_templates
            ],
            "action_templates": [
                {
                    "action_type": t["action_type"].value,
                    "parameter_templates": t["parameter_templates"],
                    "description": t["description"],
                }
                for t in self.action_templates
            ],
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleTemplate":
        """
        从字典创建模板

        Args:
            data: 字典数据

        Returns:
            规则模板
        """
        template = cls(
            template_id=data["template_id"],
            name=data["name"],
            rule_type=RuleType(data["rule_type"]),
            description=data.get("description", ""),
            parameters=data.get("parameters", {}),
        )

        # 添加条件模板
        for condition_data in data.get("condition_templates", []):
            template.add_condition_template(
                field_template=condition_data["field_template"],
                operator=RuleConditionOperator(condition_data["operator"]),
                value_template=condition_data["value_template"],
                description=condition_data.get("description", ""),
            )

        # 添加动作模板
        for action_data in data.get("action_templates", []):
            template.add_action_template(
                action_type=RuleActionType(action_data["action_type"]),
                parameter_templates=action_data["parameter_templates"],
                description=action_data.get("description", ""),
            )

        # 设置创建时间
        if "created_at" in data:
            template.created_at = data["created_at"]

        return template


class RuleOptimizer:
    """
    规则优化器

    优化规则集，处理冗余、冲突和性能问题。
    """

    def __init__(self) -> None:
        """初始化规则优化器"""
        pass

    def optimize_rules(self, rules: List[Rule]) -> Tuple[List[Rule], Dict[str, Any]]:
        """
        优化规则集

        Args:
            rules: 规则列表

        Returns:
            优化后的规则列表和优化报告
        """
        if not rules:
            return [], {"message": "没有规则需要优化"}

        # 复制规则列表
        optimized_rules = rules.copy()

        # 执行优化
        redundant_rules = self._detect_redundant_rules(optimized_rules)
        conflicting_rules = self._detect_conflicting_rules(optimized_rules)
        performance_issues = self._detect_performance_issues(optimized_rules)
        optimization_suggestions = self._generate_optimization_suggestions(
            optimized_rules, redundant_rules, conflicting_rules, performance_issues
        )

        # 移除冗余规则
        for rule_id in redundant_rules:
            optimized_rules = [rule for rule in optimized_rules if rule.id != rule_id]

        # 准备优化报告
        optimization_report = {
            "original_rule_count": len(rules),
            "optimized_rule_count": len(optimized_rules),
            "redundant_rules": redundant_rules,
            "conflicting_rules": conflicting_rules,
            "performance_issues": performance_issues,
            "optimization_suggestions": optimization_suggestions,
        }

        return optimized_rules, optimization_report

    def _detect_redundant_rules(self, rules: List[Rule]) -> List[str]:
        """
        检测冗余规则

        Args:
            rules: 规则列表

        Returns:
            冗余规则ID列表
        """
        redundant_rules = []

        # 规则索引
        rule_index = {rule.id: rule for rule in rules}

        # 检测完全重复的规则
        for i, rule1 in enumerate(rules):
            for j, rule2 in enumerate(rules[i + 1 :], i + 1):
                if rule1.id != rule2.id and self._is_rule_subset(rule1, rule2):
                    # rule1是rule2的子集，rule1可能是冗余的
                    redundant_rules.append(rule1.id)
                    break
                elif rule1.id != rule2.id and self._is_rule_subset(rule2, rule1):
                    # rule2是rule1的子集，rule2可能是冗余的
                    redundant_rules.append(rule2.id)

        return redundant_rules

    def _is_rule_subset(self, rule1: Rule, rule2: Rule) -> bool:
        """
        检查rule1是否是rule2的子集

        Args:
            rule1: 规则1
            rule2: 规则2

        Returns:
            rule1是否是rule2的子集
        """
        # 检查条件
        # 如果rule1的所有条件都在rule2中，且rule2可能有更多条件
        if not all(
            any(self._are_conditions_equivalent(cond1, cond2) for cond2 in rule2.conditions)
            for cond1 in rule1.conditions
        ):
            return False

        # 检查动作
        # 如果rule1的所有动作都在rule2中，且rule2可能有更多动作
        if not all(
            any(self._are_actions_equivalent(act1, act2) for act2 in rule2.actions)
            for act1 in rule1.actions
        ):
            return False

        # 规则类型相同
        if rule1.rule_type != rule2.rule_type:
            return False

        # rule1优先级不高于rule2
        if rule1.priority > rule2.priority:
            return False

        return True

    def _are_conditions_equivalent(self, cond1: RuleCondition, cond2: RuleCondition) -> bool:
        """
        检查两个条件是否等效

        Args:
            cond1: 条件1
            cond2: 条件2

        Returns:
            条件是否等效
        """
        return (
            cond1.field == cond2.field
            and cond1.operator == cond2.operator
            and cond1.value == cond2.value
        )

    def _are_actions_equivalent(self, act1: RuleAction, act2: RuleAction) -> bool:
        """
        检查两个动作是否等效

        Args:
            act1: 动作1
            act2: 动作2

        Returns:
            动作是否等效
        """
        return act1.action_type == act2.action_type and act1.parameters == act2.parameters

    def _detect_conflicting_rules(self, rules: List[Rule]) -> List[Dict[str, Any]]:
        """
        检测冲突规则

        Args:
            rules: 规则列表

        Returns:
            冲突规则信息列表
        """
        conflicting_rules = []

        # 规则索引
        rule_index = {rule.id: rule for rule in rules}

        # 检测条件相似但动作冲突的规则
        for i, rule1 in enumerate(rules):
            for j, rule2 in enumerate(rules[i + 1 :], i + 1):
                # 检查条件是否相似
                if self._are_conditions_similar(rule1.conditions, rule2.conditions):
                    # 检查动作是否冲突
                    conflicts = self._detect_action_conflicts(rule1.actions, rule2.actions)

                    if conflicts:
                        conflicting_rules.append(
                            {"rule1_id": rule1.id, "rule2_id": rule2.id, "conflicts": conflicts}
                        )

        return conflicting_rules

    def _are_conditions_similar(
        self, conditions1: List[RuleCondition], conditions2: List[RuleCondition]
    ) -> bool:
        """
        检查两组条件是否相似

        Args:
            conditions1: 条件组1
            conditions2: 条件组2

        Returns:
            条件是否相似
        """
        # 简单实现：检查是否有相同的字段和操作符
        fields1 = {(cond.field, cond.operator) for cond in conditions1}
        fields2 = {(cond.field, cond.operator) for cond in conditions2}

        # 如果有至少一半的字段和操作符相同，认为相似
        common_fields = fields1.intersection(fields2)
        similarity = len(common_fields) / max(1, min(len(fields1), len(fields2)))

        return similarity >= 0.5

    def _detect_action_conflicts(
        self, actions1: List[RuleAction], actions2: List[RuleAction]
    ) -> List[Dict[str, Any]]:
        """
        检测动作冲突

        Args:
            actions1: 动作列表1
            actions2: 动作列表2

        Returns:
            冲突信息列表
        """
        conflicts = []

        for act1 in actions1:
            for act2 in actions2:
                # 检查是否操作相同的资源但执行不同的操作
                if self._are_actions_conflicting(act1, act2):
                    conflicts.append(
                        {
                            "action1_type": act1.action_type.value,
                            "action1_params": act1.parameters,
                            "action2_type": act2.action_type.value,
                            "action2_params": act2.parameters,
                            "conflict_type": "contradictory_actions",
                        }
                    )

        return conflicts

    def _are_actions_conflicting(self, act1: RuleAction, act2: RuleAction) -> bool:
        """
        检查两个动作是否冲突

        Args:
            act1: 动作1
            act2: 动作2

        Returns:
            动作是否冲突
        """
        # 检查创建和删除同一关系的冲突
        if (
            act1.action_type == RuleActionType.CREATE_RELATION
            and act2.action_type == RuleActionType.DELETE_RELATION
        ):
            rel1 = (
                act1.parameters.get("source_id"),
                act1.parameters.get("target_id"),
                act1.parameters.get("relation_type"),
            )

            rel2 = (
                act2.parameters.get("source_id"),
                act2.parameters.get("target_id"),
                act2.parameters.get("relation_type"),
            )

            return rel1 == rel2

        # 检查相反的操作
        if (
            act1.action_type == RuleActionType.DELETE_RELATION
            and act2.action_type == RuleActionType.CREATE_RELATION
        ):
            return self._are_actions_conflicting(act2, act1)

        # 更新同一实体的不同字段不算冲突
        if (
            act1.action_type == RuleActionType.UPDATE_ENTITY
            and act2.action_type == RuleActionType.UPDATE_ENTITY
        ):
            entity1 = act1.parameters.get("entity_id")
            entity2 = act2.parameters.get("entity_id")

            if entity1 == entity2:
                # 检查是否更新相同字段
                properties1 = act1.parameters.get("properties", {})
                properties2 = act2.parameters.get("properties", {})

                # 找出共同字段
                common_fields = set(properties1.keys()) & set(properties2.keys())

                # 检查共同字段的值是否不同
                for field in common_fields:
                    if properties1[field] != properties2[field]:
                        return True

        return False

    def _detect_performance_issues(self, rules: List[Rule]) -> List[Dict[str, Any]]:
        """
        检测性能问题

        Args:
            rules: 规则列表

        Returns:
            性能问题信息列表
        """
        performance_issues = []

        for rule in rules:
            # 检查规则复杂度
            if len(rule.conditions) > 10:
                performance_issues.append(
                    {
                        "rule_id": rule.id,
                        "issue_type": "high_complexity",
                        "description": f"规则包含 {len(rule.conditions)} 个条件，可能导致性能问题",
                    }
                )

            # 检查正则表达式使用
            regex_conditions = [
                cond
                for cond in rule.conditions
                if cond.operator == RuleConditionOperator.REGEX_MATCH
            ]

            if regex_conditions:
                for cond in regex_conditions:
                    if self._is_complex_regex(cond.value):
                        performance_issues.append(
                            {
                                "rule_id": rule.id,
                                "issue_type": "complex_regex",
                                "description": f"复杂正则表达式 '{cond.value}' 可能导致性能问题",
                            }
                        )

            # 检查大量动作
            if len(rule.actions) > 5:
                performance_issues.append(
                    {
                        "rule_id": rule.id,
                        "issue_type": "many_actions",
                        "description": f"规则包含 {len(rule.actions)} 个动作，可能导致性能问题",
                    }
                )

        return performance_issues

    def _is_complex_regex(self, pattern: str) -> bool:
        """
        检查正则表达式是否复杂

        Args:
            pattern: 正则表达式

        Returns:
            是否复杂
        """
        # 检查是否包含回溯可能导致性能问题的特性
        complex_features = [
            r".*",
            r".+",  # 贪婪量词
            r"{10,}",
            r"{100,}",  # 大量重复
            r"\(.*\)\(.*\)",  # 多个捕获组
            r"\(\?<\w+>",  # 命名捕获组
            r"\(\?:.*\|\.\*\)",  # 复杂选择结构
            r"\(\?=",
            r"\(\?!",  # 前向断言
        ]

        return any(re.search(feature, pattern) for feature in complex_features)

    def _generate_optimization_suggestions(
        self,
        rules: List[Rule],
        redundant_rules: List[str],
        conflicting_rules: List[Dict[str, Any]],
        performance_issues: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        生成优化建议

        Args:
            rules: 规则列表
            redundant_rules: 冗余规则ID列表
            conflicting_rules: 冲突规则信息列表
            performance_issues: 性能问题信息列表

        Returns:
            优化建议列表
        """
        suggestions = []

        # 处理冗余规则
        if redundant_rules:
            suggestions.append(
                {
                    "type": "redundant_rules",
                    "description": f"移除 {len(redundant_rules)} 个冗余规则",
                    "rule_ids": redundant_rules,
                }
            )

        # 处理冲突规则
        if conflicting_rules:
            for conflict in conflicting_rules:
                rule1_id = conflict["rule1_id"]
                rule2_id = conflict["rule2_id"]

                # 查找规则
                rule1 = next((r for r in rules if r.id == rule1_id), None)
                rule2 = next((r for r in rules if r.id == rule2_id), None)

                if rule1 and rule2:
                    # 根据优先级提出建议
                    if rule1.priority > rule2.priority:
                        suggestions.append(
                            {
                                "type": "resolve_conflict",
                                "description": f"规则 '{rule1_id}' 和 '{rule2_id}' 存在冲突，建议保留优先级更高的规则 '{rule1_id}' 并移除或修改 '{rule2_id}'",
                                "rule_ids": [rule1_id, rule2_id],
                            }
                        )
                    elif rule2.priority > rule1.priority:
                        suggestions.append(
                            {
                                "type": "resolve_conflict",
                                "description": f"规则 '{rule1_id}' 和 '{rule2_id}' 存在冲突，建议保留优先级更高的规则 '{rule2_id}' 并移除或修改 '{rule1_id}'",
                                "rule_ids": [rule1_id, rule2_id],
                            }
                        )
                    else:
                        suggestions.append(
                            {
                                "type": "resolve_conflict",
                                "description": f"规则 '{rule1_id}' 和 '{rule2_id}' 存在冲突且优先级相同，建议合并规则或调整优先级",
                                "rule_ids": [rule1_id, rule2_id],
                            }
                        )

        # 处理性能问题
        for issue in performance_issues:
            rule_id = issue["rule_id"]
            issue_type = issue["issue_type"]

            if issue_type == "high_complexity":
                suggestions.append(
                    {
                        "type": "simplify_rule",
                        "description": f"规则 '{rule_id}' 条件过多，建议拆分为多个规则或简化条件",
                        "rule_ids": [rule_id],
                    }
                )

            elif issue_type == "complex_regex":
                suggestions.append(
                    {
                        "type": "optimize_regex",
                        "description": f"规则 '{rule_id}' 包含复杂正则表达式，建议简化或替换为多个简单条件",
                        "rule_ids": [rule_id],
                    }
                )

            elif issue_type == "many_actions":
                suggestions.append(
                    {
                        "type": "reduce_actions",
                        "description": f"规则 '{rule_id}' 动作过多，建议拆分为多个规则或减少动作数量",
                        "rule_ids": [rule_id],
                    }
                )

        return suggestions


class RuleGenerator:
    """
    规则生成器

    自动从数据和模式中生成规则。
    """

    def __init__(
        self,
        relation_manager: RelationManager,
        graph_query: GraphQuery,
        rule_templates: List[RuleTemplate] = None,
    ):
        """
        初始化规则生成器

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            rule_templates: 规则模板列表
        """
        self.relation_manager = relation_manager
        self.graph_query = graph_query
        self.rule_templates = rule_templates or []
        self.rule_patterns = {}  # 记录发现的规则模式

    def add_rule_template(self, template: RuleTemplate) -> None:
        """
        添加规则模板

        Args:
            template: 规则模板
        """
        self.rule_templates.append(template)

    def discover_rule_patterns(
        self, data_samples: List[Dict[str, Any]], min_support: int = 3, min_confidence: float = 0.7
    ) -> Dict[str, Any]:
        """
        发现规则模式

        从数据样本中发现重复出现的规则模式。

        Args:
            data_samples: 数据样本列表
            min_support: 最小支持度（出现次数）
            min_confidence: 最小置信度

        Returns:
            发现的规则模式
        """
        if not data_samples:
            return {}

        # 提取特征
        field_values = defaultdict(set)  # 字段 -> 值集合
        field_cooccurrences = defaultdict(int)  # (字段1, 字段2) -> 共现次数

        # 统计字段和值
        for sample in data_samples:
            # 记录样本中的字段
            sample_fields = set()

            # 处理字段和值
            for field, value in sample.items():
                # 记录字段值
                field_values[field].add(str(value))

                # 记录字段
                sample_fields.add(field)

            # 记录字段共现
            for field1 in sample_fields:
                for field2 in sample_fields:
                    if field1 < field2:  # 避免重复计数
                        field_cooccurrences[(field1, field2)] += 1

        # 发现频繁字段
        frequent_fields = [
            field for field, values in field_values.items() if len(values) > 1
        ]  # 有多个不同的值

        # 发现频繁共现字段对
        frequent_cooccurrences = [
            (field1, field2)
            for (field1, field2), count in field_cooccurrences.items()
            if count >= min_support and field1 in frequent_fields and field2 in frequent_fields
        ]

        # 构建关联规则
        association_rules = []

        for field1, field2 in frequent_cooccurrences:
            # 对于每个频繁共现的字段对，尝试发现规则

            # 获取字段的所有值组合
            value_pairs = []
            for sample in data_samples:
                if field1 in sample and field2 in sample:
                    value_pairs.append((str(sample[field1]), str(sample[field2])))

            # 统计值对的频率
            value_pair_counts = defaultdict(int)
            for pair in value_pairs:
                value_pair_counts[pair] += 1

            # 找出频繁的值对
            frequent_value_pairs = [
                pair for pair, count in value_pair_counts.items() if count >= min_support
            ]

            # 计算条件概率
            for val1, val2 in frequent_value_pairs:
                count_val1_val2 = value_pair_counts[(val1, val2)]
                count_val1 = sum(
                    1 for sample in data_samples if field1 in sample and str(sample[field1]) == val1
                )

                if count_val1 > 0:
                    confidence = count_val1_val2 / count_val1

                    if confidence >= min_confidence:
                        # 创建关联规则
                        rule = {
                            "field1": field1,
                            "value1": val1,
                            "field2": field2,
                            "value2": val2,
                            "support": count_val1_val2 / len(data_samples),
                            "confidence": confidence,
                        }

                        association_rules.append(rule)

        # 保存发现的规则模式
        rule_patterns = {
            "frequent_fields": frequent_fields,
            "frequent_cooccurrences": frequent_cooccurrences,
            "association_rules": association_rules,
        }

        self.rule_patterns = rule_patterns
        return rule_patterns

    def generate_rules_from_patterns(self, rule_type: RuleType, max_rules: int = 10) -> List[Rule]:
        """
        从模式生成规则

        Args:
            rule_type: 规则类型
            max_rules: 最大规则数量

        Returns:
            生成的规则列表
        """
        if not self.rule_patterns or "association_rules" not in self.rule_patterns:
            return []

        # 排序关联规则，置信度高的优先
        sorted_rules = sorted(
            self.rule_patterns["association_rules"], key=lambda r: r["confidence"], reverse=True
        )

        # 限制数量
        if max_rules > 0:
            sorted_rules = sorted_rules[:max_rules]

        # 将关联规则转换为实际规则
        rules = []

        for i, assoc_rule in enumerate(sorted_rules):
            # 生成规则ID
            rule_id = f"generated_rule_{rule_type.value}_{i + 1}"

            # 创建条件
            condition = RuleCondition(
                field=assoc_rule["field1"],
                operator=RuleConditionOperator.EQUALS,
                value=assoc_rule["value1"],
                description=f"当 {assoc_rule['field1']} 等于 {assoc_rule['value1']} 时",
            )

            # 创建动作
            action = RuleAction(
                action_type=RuleActionType.UPDATE_ENTITY,
                parameters={
                    "entity_id": "{{entity_id}}",
                    "properties": {assoc_rule["field2"]: assoc_rule["value2"]},
                },
                description=f"设置 {assoc_rule['field2']} 为 {assoc_rule['value2']}",
            )

            # 创建规则
            rule = Rule(
                id=rule_id,
                name=f"检测到 {assoc_rule['field1']}={assoc_rule['value1']} 时更新 {assoc_rule['field2']}",
                rule_type=rule_type,
                conditions=[condition],
                actions=[action],
                description=f"自动生成的规则，基于发现的关联模式，置信度 {assoc_rule['confidence']:.2f}",
                priority=0,
                enabled=True,
                confidence_factor=assoc_rule["confidence"],
            )

            rules.append(rule)

        return rules

    def generate_rules_from_template(
        self, template_id: str, parameter_sets: List[Dict[str, Any]]
    ) -> List[Rule]:
        """
        从模板生成规则

        Args:
            template_id: 模板ID
            parameter_sets: 参数集列表

        Returns:
            生成的规则列表
        """
        # 查找模板
        template = next((t for t in self.rule_templates if t.template_id == template_id), None)

        if not template:
            logger.warning(f"未找到模板: {template_id}")
            return []

        # 使用参数集生成规则
        rules = []

        for i, params in enumerate(parameter_sets):
            # 生成规则ID
            rule_id = params.get("rule_id", f"{template_id}_instance_{i + 1}")

            # 实例化规则
            rule = template.instantiate_rule(rule_id, params)
            rules.append(rule)

        return rules

    def learn_rules_from_relations(
        self,
        relation_type: RelationType,
        sample_size: int = 100,
        min_support: int = 3,
        min_confidence: float = 0.7,
    ) -> List[Rule]:
        """
        从关系学习规则

        Args:
            relation_type: 关系类型
            sample_size: 样本大小
            min_support: 最小支持度
            min_confidence: 最小置信度

        Returns:
            学习到的规则列表
        """
        # 查询关系样本
        relations = self.relation_manager.query_relations(
            RelationQuery(relation_types=[relation_type], limit=sample_size)
        )

        if not relations:
            return []

        # 从关系构建数据样本
        data_samples = []

        for relation in relations:
            # 获取源实体和目标实体
            source_entity = self.graph_query.get_entity(relation.source_id)
            target_entity = self.graph_query.get_entity(relation.target_id)

            if not source_entity or not target_entity:
                continue

            # 构建样本
            sample = {
                "source_id": relation.source_id,
                "target_id": relation.target_id,
                "relation_type": relation.relationship_type.value,
            }

            # 添加源实体属性
            if hasattr(source_entity, "properties"):
                for key, value in source_entity.properties.items():
                    sample[f"source_{key}"] = value

            # 添加目标实体属性
            if hasattr(target_entity, "properties"):
                for key, value in target_entity.properties.items():
                    sample[f"target_{key}"] = value

            # 添加关系属性
            if hasattr(relation, "properties"):
                for key, value in relation.properties.items():
                    sample[f"relation_{key}"] = value

            data_samples.append(sample)

        # 发现规则模式
        patterns = self.discover_rule_patterns(data_samples, min_support, min_confidence)

        # 从模式生成规则
        rules = self.generate_rules_from_patterns(rule_type=RuleType.CUSTOM, max_rules=10)

        return rules


class RuleVisualizer:
    """
    规则可视化器

    生成规则的可视化表示。
    """

    def __init__(self) -> None:
        """初始化规则可视化器"""
        pass

    def create_rule_graph(self, rules: List[Rule]) -> Dict[str, Any]:
        """
        创建规则图

        生成规则的图表示，包括规则、条件和动作的关系。

        Args:
            rules: 规则列表

        Returns:
            规则图数据
        """
        # 创建有向图
        G = nx.DiGraph()

        # 添加规则节点
        for rule in rules:
            # 添加规则节点
            G.add_node(
                rule.id,
                node_type="rule",
                name=rule.name,
                rule_type=rule.rule_type.value,
                priority=rule.priority,
                enabled=rule.enabled,
                confidence=rule.confidence_factor,
            )

            # 添加条件节点和边
            for i, condition in enumerate(rule.conditions):
                condition_id = f"{rule.id}_condition_{i}"

                # 添加条件节点
                G.add_node(
                    condition_id,
                    node_type="condition",
                    field=condition.field,
                    operator=condition.operator.value,
                    value=str(condition.value),
                    description=condition.description,
                )

                # 添加规则到条件的边
                G.add_edge(rule.id, condition_id, edge_type="has_condition")

            # 添加动作节点和边
            for i, action in enumerate(rule.actions):
                action_id = f"{rule.id}_action_{i}"

                # 添加动作节点
                G.add_node(
                    action_id,
                    node_type="action",
                    action_type=action.action_type.value,
                    description=action.description,
                )

                # 添加规则到动作的边
                G.add_edge(rule.id, action_id, edge_type="has_action")

                # 如果是触发其他规则的动作，添加相应的边
                if action.action_type == RuleActionType.TRIGGER_RULE:
                    target_rule_id = action.parameters.get("rule_id")
                    if target_rule_id and target_rule_id in [r.id for r in rules]:
                        G.add_edge(action_id, target_rule_id, edge_type="triggers")

        # 添加规则之间的依赖关系
        for rule in rules:
            for action in rule.actions:
                if action.action_type == RuleActionType.TRIGGER_RULE:
                    target_rule_id = action.parameters.get("rule_id")
                    if target_rule_id:
                        G.add_edge(rule.id, target_rule_id, edge_type="triggers")

        # 转换为JSON格式
        nodes = []
        for node, attrs in G.nodes(data=True):
            node_data = attrs.copy()
            node_data["id"] = node
            nodes.append(node_data)

        edges = []
        for source, target, attrs in G.edges(data=True):
            edge_data = attrs.copy()
            edge_data["source"] = source
            edge_data["target"] = target
            edges.append(edge_data)

        return {"nodes": nodes, "edges": edges}

    def generate_rule_summary(self, rules: List[Rule]) -> Dict[str, Any]:
        """
        生成规则摘要

        生成规则集的统计摘要。

        Args:
            rules: 规则列表

        Returns:
            规则摘要
        """
        if not rules:
            return {
                "rule_count": 0,
                "rule_types": {},
                "condition_counts": {},
                "action_types": {},
                "average_conditions": 0,
                "average_actions": 0,
            }

        # 统计规则类型
        rule_types = defaultdict(int)
        for rule in rules:
            rule_types[rule.rule_type.value] += 1

        # 统计条件数量分布
        condition_counts = defaultdict(int)
        for rule in rules:
            condition_counts[len(rule.conditions)] += 1

        # 统计动作类型
        action_types = defaultdict(int)
        for rule in rules:
            for action in rule.actions:
                action_types[action.action_type.value] += 1

        # 计算平均条件和动作数量
        total_conditions = sum(len(rule.conditions) for rule in rules)
        total_actions = sum(len(rule.actions) for rule in rules)

        average_conditions = total_conditions / len(rules)
        average_actions = total_actions / len(rules)

        # 生成摘要
        summary = {
            "rule_count": len(rules),
            "rule_types": dict(rule_types),
            "condition_counts": dict(condition_counts),
            "action_types": dict(action_types),
            "average_conditions": average_conditions,
            "average_actions": average_actions,
            "enabled_count": sum(1 for rule in rules if rule.enabled),
            "disabled_count": sum(1 for rule in rules if not rule.enabled),
        }

        return summary

    def export_rules_to_mermaid(self, rules: List[Rule]) -> str:
        """
        导出规则为Mermaid图表

        Args:
            rules: 规则列表

        Returns:
            Mermaid图表代码
        """
        mermaid_code = ["graph TD"]

        # 添加规则节点
        for rule in rules:
            # 格式化规则节点
            rule_id = rule.id.replace("-", "_")
            rule_label = f"{rule.name} ({rule.rule_type.value})"

            # 添加规则节点
            mermaid_code.append(f'    {rule_id}["{rule_label}"]')

            # 添加条件节点
            for i, condition in enumerate(rule.conditions):
                condition_id = f"{rule_id}_c{i}"
                operator_str = condition.operator.value.replace("_", " ")
                condition_label = f"{condition.field} {operator_str} {condition.value}"

                mermaid_code.append(f'    {condition_id}["条件: {condition_label}"]')
                mermaid_code.append(f"    {rule_id} -->|has condition| {condition_id}")

            # 添加动作节点
            for i, action in enumerate(rule.actions):
                action_id = f"{rule_id}_a{i}"
                action_label = f"{action.action_type.value}"

                mermaid_code.append(f'    {action_id}["动作: {action_label}"]')
                mermaid_code.append(f"    {rule_id} -->|has action| {action_id}")

                # 如果是触发其他规则的动作，添加相应的边
                if action.action_type == RuleActionType.TRIGGER_RULE:
                    target_rule_id = action.parameters.get("rule_id", "").replace("-", "_")
                    if target_rule_id and target_rule_id in [r.id.replace("-", "_") for r in rules]:
                        mermaid_code.append(f"    {action_id} -->|triggers| {target_rule_id}")

        # 添加样式
        mermaid_code.append("    classDef rule fill:#f9f,stroke:#333,stroke-width:2px;")
        mermaid_code.append("    classDef condition fill:#bbf,stroke:#333,stroke-width:1px;")
        mermaid_code.append("    classDef action fill:#bfb,stroke:#333,stroke-width:1px;")

        # 应用样式
        for rule in rules:
            rule_id = rule.id.replace("-", "_")
            mermaid_code.append(f"    class {rule_id} rule;")

            for i in range(len(rule.conditions)):
                condition_id = f"{rule_id}_c{i}"
                mermaid_code.append(f"    class {condition_id} condition;")

            for i in range(len(rule.actions)):
                action_id = f"{rule_id}_a{i}"
                mermaid_code.append(f"    class {action_id} action;")

        return "\n".join(mermaid_code)


class EnhancedRuleEngine:
    """
    增强型规则引擎

    扩展基本规则引擎，提供模板、优化、自动生成和可视化功能。
    """

    def __init__(
        self,
        base_engine: RuleEngine,
        relation_manager: RelationManager = None,
        graph_query: GraphQuery = None,
    ):
        """
        初始化增强型规则引擎

        Args:
            base_engine: 基础规则引擎
            relation_manager: 关系管理器
            graph_query: 图查询
        """
        self.base_engine = base_engine
        self.relation_manager = relation_manager or base_engine.relation_manager
        self.graph_query = graph_query or base_engine.graph_query

        # 创建组件
        self.rule_templates = {}  # ID -> 模板
        self.optimizer = RuleOptimizer()
        self.generator = RuleGenerator(
            relation_manager=self.relation_manager, graph_query=self.graph_query
        )
        self.visualizer = RuleVisualizer()

    def register_template(self, template: RuleTemplate) -> None:
        """
        注册规则模板

        Args:
            template: 规则模板
        """
        self.rule_templates[template.template_id] = template
        self.generator.add_rule_template(template)

    def create_rule_from_template(
        self, template_id: str, rule_id: str, parameters: Dict[str, Any]
    ) -> Optional[Rule]:
        """
        从模板创建规则

        Args:
            template_id: 模板ID
            rule_id: 规则ID
            parameters: 参数

        Returns:
            创建的规则，失败则返回None
        """
        if template_id not in self.rule_templates:
            logger.warning(f"未找到模板: {template_id}")
            return None

        # 获取模板
        template = self.rule_templates[template_id]

        # 创建规则
        try:
            rule = template.instantiate_rule(rule_id, parameters)
            return rule
        except Exception as e:
            logger.error(f"从模板创建规则时出错: {e}")
            return None

    def optimize_rules(self) -> Dict[str, Any]:
        """
        优化规则集

        Returns:
            优化报告
        """
        # 获取所有规则
        rules = self.base_engine.get_all_rules()

        # 执行优化
        optimized_rules, optimization_report = self.optimizer.optimize_rules(rules)

        # 更新规则
        for rule in self.base_engine.get_all_rules():
            # 检查是否在优化后的规则中
            if not any(r.id == rule.id for r in optimized_rules):
                # 如果不在，禁用规则
                self.base_engine.disable_rule(rule.id)

        return optimization_report

    def generate_rules_from_data(
        self,
        data_samples: List[Dict[str, Any]],
        rule_type: RuleType = RuleType.CUSTOM,
        min_support: int = 3,
        min_confidence: float = 0.7,
        max_rules: int = 10,
    ) -> List[Rule]:
        """
        从数据生成规则

        Args:
            data_samples: 数据样本
            rule_type: 规则类型
            min_support: 最小支持度
            min_confidence: 最小置信度
            max_rules: 最大规则数量

        Returns:
            生成的规则列表
        """
        # 发现规则模式
        patterns = self.generator.discover_rule_patterns(data_samples, min_support, min_confidence)

        # 从模式生成规则
        rules = self.generator.generate_rules_from_patterns(rule_type, max_rules)

        # 添加生成的规则
        for rule in rules:
            self.base_engine.add_rule(rule)

        return rules

    def learn_rules_from_relations(
        self, relation_type: RelationType, sample_size: int = 100
    ) -> List[Rule]:
        """
        从关系学习规则

        Args:
            relation_type: 关系类型
            sample_size: 样本大小

        Returns:
            学习到的规则列表
        """
        # 学习规则
        rules = self.generator.learn_rules_from_relations(relation_type, sample_size)

        # 添加生成的规则
        for rule in rules:
            self.base_engine.add_rule(rule)

        return rules

    def visualize_rules(self, rule_ids: List[str] = None) -> Dict[str, Any]:
        """
        可视化规则

        Args:
            rule_ids: 规则ID列表，为空则可视化所有规则

        Returns:
            可视化数据
        """
        # 获取规则
        if rule_ids:
            rules = [
                self.base_engine.get_rule(rule_id)
                for rule_id in rule_ids
                if self.base_engine.get_rule(rule_id)
            ]
        else:
            rules = self.base_engine.get_all_rules()

        # 创建规则图
        graph_data = self.visualizer.create_rule_graph(rules)

        # 生成摘要
        summary = self.visualizer.generate_rule_summary(rules)

        # 导出Mermaid图表
        mermaid_code = self.visualizer.export_rules_to_mermaid(rules)

        return {"graph_data": graph_data, "summary": summary, "mermaid_code": mermaid_code}

    def enhance_rule_engine(self) -> None:
        """
        增强规则引擎

        向基础规则引擎添加增强功能，扩展其能力。
        """
        # 添加方法
        self.base_engine.register_template = self.register_template
        self.base_engine.create_rule_from_template = self.create_rule_from_template
        self.base_engine.optimize_rules = self.optimize_rules
        self.base_engine.generate_rules_from_data = self.generate_rules_from_data
        self.base_engine.learn_rules_from_relations = self.learn_rules_from_relations
        self.base_engine.visualize_rules = self.visualize_rules

        # 添加属性
        self.base_engine.rule_templates = self.rule_templates
        self.base_engine.optimizer = self.optimizer
        self.base_engine.generator = self.generator
        self.base_engine.visualizer = self.visualizer

        logger.info("规则引擎增强完成，添加了模板、优化、自动生成和可视化功能。")


def enhance_rule_engine(
    engine: RuleEngine, relation_manager: RelationManager = None, graph_query: GraphQuery = None
) -> RuleEngine:
    """
    增强规则引擎

    创建增强型规则引擎，扩展基础引擎的功能。

    Args:
        engine: 基础规则引擎
        relation_manager: 关系管理器，默认使用engine中的
        graph_query: 图查询，默认使用engine中的

    Returns:
        增强后的规则引擎
    """
    enhancer = EnhancedRuleEngine(
        base_engine=engine, relation_manager=relation_manager, graph_query=graph_query
    )
    enhancer.enhance_rule_engine()
    return engine
