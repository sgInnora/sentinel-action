"""
规则引擎增强扩展模块

完善规则引擎的高级功能，提供规则冲突检测、规则依赖管理、规则序列执行、
规则分组管理、动态规则优先级和模板规则生成等功能。
"""

import copy
import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict, defaultdict, deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union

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
from .rule_engine_enhancement import (
    EnhancedRuleEngine,
    RuleGenerator,
    RuleOptimizer,
    RuleTemplate,
    RuleVisualizer,
)


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class RuleConflict:
    """
    规则冲突类

    表示两个规则之间的冲突，提供冲突分析和解决策略。
    """

    rule1: Rule  # 第一个规则
    rule2: Rule  # 第二个规则
    conflict_type: str  # 冲突类型
    conflict_details: Dict[str, Any]  # 冲突详情
    resolution_strategy: Optional[str] = None  # 解决策略
    resolved: bool = False  # 是否已解决

    def analyze_conflict(self) -> Dict[str, Any]:
        """
        分析冲突

        详细分析冲突的原因和影响。

        Returns:
            冲突分析结果
        """
        analysis = {
            "conflict_type": self.conflict_type,
            "rules_involved": [self.rule1.id, self.rule2.id],
            "details": self.conflict_details,
            "severity": self._calculate_severity(),
            "possible_resolutions": self._identify_resolutions(),
            "recommended_resolution": self._recommend_resolution(),
        }
        return analysis

    def resolve(self, strategy: Optional[str] = None) -> Dict[str, Any]:
        """
        解决冲突

        根据指定的策略解决冲突。

        Args:
            strategy: 解决策略，可选值包括 "priority", "merge", "disable_rule1",
                     "disable_rule2", "modify_rule1", "modify_rule2"

        Returns:
            解决结果
        """
        if strategy is None:
            strategy = self._recommend_resolution()

        self.resolution_strategy = strategy

        # 根据策略解决冲突
        if strategy == "priority":
            # 根据优先级保留一个规则
            if self.rule1.priority >= self.rule2.priority:
                result = {"action": "keep_rule1", "rule_id": self.rule1.id}
            else:
                result = {"action": "keep_rule2", "rule_id": self.rule2.id}

        elif strategy == "merge":
            # 合并两个规则
            merged_rule = self._merge_rules()
            result = {"action": "create_merged_rule", "rule": merged_rule}

        elif strategy == "disable_rule1":
            # 禁用规则1
            self.rule1.enabled = False
            result = {"action": "disabled", "rule_id": self.rule1.id}

        elif strategy == "disable_rule2":
            # 禁用规则2
            self.rule2.enabled = False
            result = {"action": "disabled", "rule_id": self.rule2.id}

        elif strategy == "modify_rule1" or strategy == "modify_rule2":
            # 修改规则需要更复杂的逻辑，这里仅提供建议
            result = {
                "action": "suggested_modification",
                "rule_id": self.rule1.id if strategy == "modify_rule1" else self.rule2.id,
                "suggestions": self._get_modification_suggestions(strategy),
            }

        else:
            # 未知策略
            result = {"action": "unknown_strategy", "error": f"未知的解决策略: {strategy}"}
            self.resolved = False
            return result

        self.resolved = True
        result["resolved"] = True
        return result

    def _calculate_severity(self) -> str:
        """计算冲突严重程度"""
        # 如果优先级都很高，则认为是高严重度
        if self.rule1.priority > 8 and self.rule2.priority > 8:
            return "high"

        # 如果冲突类型是矛盾操作，则认为是高严重度
        if self.conflict_type == "contradictory_actions":
            return "high"

        # 如果一个规则是另一个的子集，则是中等严重度
        if self.conflict_type == "redundant_rule":
            return "medium"

        # 默认为中等严重度
        return "medium"

    def _identify_resolutions(self) -> List[str]:
        """确定可能的解决策略"""
        resolutions = []

        # 根据冲突类型和规则特性确定解决策略
        if self.conflict_type == "contradictory_actions":
            # 矛盾操作冲突
            resolutions.extend(["priority", "modify_rule1", "modify_rule2"])

            # 如果规则优先级差距大，建议优先禁用低优先级规则
            if abs(self.rule1.priority - self.rule2.priority) > 3:
                if self.rule1.priority < self.rule2.priority:
                    resolutions.append("disable_rule1")
                else:
                    resolutions.append("disable_rule2")

        elif self.conflict_type == "redundant_rule":
            # 冗余规则冲突
            # 禁用冗余的规则
            if (
                "rule1_is_subset" in self.conflict_details
                and self.conflict_details["rule1_is_subset"]
            ):
                resolutions.append("disable_rule1")
            else:
                resolutions.append("disable_rule2")

        elif self.conflict_type == "overlapping_conditions":
            # 条件重叠冲突
            resolutions.extend(["merge", "priority", "modify_rule1", "modify_rule2"])

        else:
            # 未知冲突类型，提供所有可能的解决策略
            resolutions = [
                "priority",
                "merge",
                "disable_rule1",
                "disable_rule2",
                "modify_rule1",
                "modify_rule2",
            ]

        return resolutions

    def _recommend_resolution(self) -> str:
        """推荐解决策略"""
        possible_resolutions = self._identify_resolutions()

        if not possible_resolutions:
            return "priority"  # 默认使用优先级策略

        # 根据冲突类型和规则特性推荐最佳解决策略
        if self.conflict_type == "contradictory_actions":
            # 对于矛盾操作，优先使用优先级策略
            return "priority"

        if self.conflict_type == "redundant_rule":
            # 对于冗余规则，禁用冗余的规则
            if (
                "rule1_is_subset" in self.conflict_details
                and self.conflict_details["rule1_is_subset"]
            ):
                return "disable_rule1"
            return "disable_rule2"

        if self.conflict_type == "overlapping_conditions":
            # 对于条件重叠，尝试合并规则
            return "merge"

        # 默认使用优先级策略
        return "priority"

    def _merge_rules(self) -> Rule:
        """合并两个规则"""
        # 使用更高优先级的规则作为基础
        base_rule = self.rule1 if self.rule1.priority >= self.rule2.priority else self.rule2
        other_rule = self.rule2 if base_rule == self.rule1 else self.rule1

        # 创建合并规则的副本
        merged_rule = copy.deepcopy(base_rule)
        merged_rule.id = f"merged_{self.rule1.id}_{self.rule2.id}"
        merged_rule.name = f"合并: {self.rule1.name} + {self.rule2.name}"
        merged_rule.description = (
            f"由规则 {self.rule1.id} 和 {self.rule2.id} 合并而成。{base_rule.description}"
        )

        # 合并条件 - 添加不重复的条件
        existing_conditions = set()
        for cond in merged_rule.conditions:
            key = (cond.field, cond.operator.value, str(cond.value))
            existing_conditions.add(key)

        for cond in other_rule.conditions:
            key = (cond.field, cond.operator.value, str(cond.value))
            if key not in existing_conditions:
                merged_rule.conditions.append(copy.deepcopy(cond))
                existing_conditions.add(key)

        # 合并动作 - 使用更高优先级规则的动作
        # 这里假设更高优先级规则的动作优先

        # 设置更高的优先级
        merged_rule.priority = max(self.rule1.priority, self.rule2.priority) + 1

        # 更新时间戳
        merged_rule.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")

        return merged_rule

    def _get_modification_suggestions(self, strategy: str) -> List[Dict[str, Any]]:
        """获取规则修改建议"""
        rule = self.rule1 if strategy == "modify_rule1" else self.rule2
        other_rule = self.rule2 if strategy == "modify_rule1" else self.rule1

        suggestions = []

        if self.conflict_type == "contradictory_actions":
            # 建议修改冲突的动作
            for action in rule.actions:
                for other_action in other_rule.actions:
                    if self._are_actions_conflicting(action, other_action):
                        suggestions.append(
                            {
                                "type": "modify_action",
                                "action_type": action.action_type.value,
                                "suggestion": f"修改动作以避免与规则 {other_rule.id} 中类似动作的冲突",
                            }
                        )

        elif self.conflict_type == "overlapping_conditions":
            # 建议修改条件以减少重叠
            suggestions.append(
                {
                    "type": "modify_conditions",
                    "suggestion": f"修改条件以减少与规则 {other_rule.id} 的重叠",
                }
            )

        # 如果没有具体建议，添加一个通用建议
        if not suggestions:
            suggestions.append(
                {
                    "type": "general",
                    "suggestion": f"根据冲突分析，考虑修改规则以解决与规则 {other_rule.id} 的冲突",
                }
            )

        return suggestions

    def _are_actions_conflicting(self, act1: RuleAction, act2: RuleAction) -> bool:
        """判断两个动作是否冲突"""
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

        # 更新同一实体的相同字段但值不同
        if (
            act1.action_type == RuleActionType.UPDATE_ENTITY
            and act2.action_type == RuleActionType.UPDATE_ENTITY
        ):
            entity1 = act1.parameters.get("entity_id")
            entity2 = act2.parameters.get("entity_id")

            if entity1 == entity2:
                # 检查是否更新相同字段
                props1 = act1.parameters.get("properties", {})
                props2 = act2.parameters.get("properties", {})

                # 找出共同字段
                common_fields = set(props1.keys()) & set(props2.keys())

                # 检查共同字段的值是否不同
                for field in common_fields:
                    if props1[field] != props2[field]:
                        return True

        # 添加和删除相同标签
        if (
            act1.action_type == RuleActionType.ADD_TAG
            and act2.action_type == RuleActionType.REMOVE_TAG
        ):
            return act1.parameters.get("tag") == act2.parameters.get("tag")

        return False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "rule1_id": self.rule1.id,
            "rule2_id": self.rule2.id,
            "conflict_type": self.conflict_type,
            "conflict_details": self.conflict_details,
            "resolution_strategy": self.resolution_strategy,
            "resolved": self.resolved,
            "severity": self._calculate_severity(),
            "recommended_resolution": self._recommend_resolution(),
        }


@dataclass
class RuleDependency:
    """
    规则依赖类

    表示规则之间的依赖关系，管理规则的触发顺序和依赖冲突。
    """

    source_rule: Rule  # 源规则
    target_rule: Rule  # 目标规则
    dependency_type: str  # 依赖类型：trigger, condition, data
    optional: bool = False  # 是否是可选依赖
    description: str = ""  # 依赖描述
    created_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    def validate(self) -> Tuple[bool, Optional[str]]:
        """
        验证依赖

        检查依赖是否有效，如循环依赖等。

        Returns:
            (是否有效, 错误原因)
        """
        # 检查自依赖
        if self.source_rule.id == self.target_rule.id:
            return False, "规则不能依赖自身"

        # 其他验证逻辑
        return True, None

    def analyze_impact(self, rules: Dict[str, Rule]) -> Dict[str, Any]:
        """
        分析依赖影响

        分析依赖关系对规则执行的影响。

        Args:
            rules: 规则字典 (ID -> 规则)

        Returns:
            影响分析结果
        """
        # 构建规则依赖图
        G = nx.DiGraph()

        # 添加当前依赖
        G.add_edge(self.source_rule.id, self.target_rule.id)

        # 添加其他已知依赖
        for rule_id, rule in rules.items():
            for action in rule.actions:
                if action.action_type == RuleActionType.TRIGGER_RULE:
                    target_id = action.parameters.get("rule_id")
                    if target_id and target_id in rules:
                        G.add_edge(rule_id, target_id)

        # 检查是否形成环
        try:
            cycles = list(nx.simple_cycles(G))
            has_cycle = len(cycles) > 0
        except Exception:
            # 如果没有简单循环函数，使用替代方法
            has_cycle = not nx.is_directed_acyclic_graph(G)
            cycles = []

        # 分析执行路径
        execution_paths = []
        for node in G.nodes():
            if node != self.source_rule.id:
                continue

            # 找出从源规则可达的所有路径
            for target in G.nodes():
                if target != node:
                    try:
                        paths = list(nx.all_simple_paths(G, node, target))
                        for path in paths:
                            execution_paths.append(path)
                    except Exception:
                        pass

        # 计算关键指标
        affected_rules = set()
        for path in execution_paths:
            affected_rules.update(path)

        max_depth = max([len(path) for path in execution_paths]) if execution_paths else 0

        return {
            "has_cycle": has_cycle,
            "cycles": cycles,
            "execution_paths": execution_paths,
            "affected_rules_count": len(affected_rules),
            "max_depth": max_depth,
            "dependency_type": self.dependency_type,
            "optional": self.optional,
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "source_rule_id": self.source_rule.id,
            "target_rule_id": self.target_rule.id,
            "dependency_type": self.dependency_type,
            "optional": self.optional,
            "description": self.description,
            "created_at": self.created_at,
        }


class RuleExecutionOrder(Enum):
    """规则执行顺序"""

    SEQUENTIAL = "sequential"  # 顺序执行
    PARALLEL = "parallel"  # 并行执行
    CONDITIONAL = "conditional"  # 条件执行


@dataclass
class RuleSequence:
    """
    规则序列类

    定义规则的执行序列，支持顺序、并行和条件执行。
    """

    id: str  # 序列ID
    name: str  # 序列名称
    rules: List[str]  # 规则ID列表
    execution_order: RuleExecutionOrder = RuleExecutionOrder.SEQUENTIAL  # 执行顺序
    description: str = ""  # 序列描述
    condition: Optional[Dict[str, Any]] = None  # 条件执行的条件
    fallback_rule_id: Optional[str] = None  # 失败时的回退规则
    created_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    def execute(
        self, rule_engine: RuleEngine, entity_id: str, context: Dict[str, Any] = None
    ) -> List[InferenceResult]:
        """
        执行规则序列

        按照定义的顺序执行规则序列。

        Args:
            rule_engine: 规则引擎
            entity_id: 实体ID
            context: 上下文信息

        Returns:
            推理结果列表
        """
        all_results = []

        # 准备上下文
        if context is None:
            context = {}

        # 添加序列信息到上下文
        context["rule_sequence_id"] = self.id
        context["rule_sequence_name"] = self.name

        # 检查条件
        if self.execution_order == RuleExecutionOrder.CONDITIONAL:
            if self.condition and not self._evaluate_condition(self.condition, context):
                logger.info(f"规则序列 {self.id} 条件不满足，跳过执行")

                # 执行回退规则
                if self.fallback_rule_id:
                    logger.info(f"执行回退规则 {self.fallback_rule_id}")
                    fallback_results = rule_engine.apply_rule(
                        self.fallback_rule_id, entity_id, context
                    )
                    all_results.extend(fallback_results)

                return all_results

        # 根据执行顺序执行规则
        if self.execution_order == RuleExecutionOrder.SEQUENTIAL:
            # 顺序执行
            for rule_id in self.rules:
                rule_results = rule_engine.apply_rule(rule_id, entity_id, context)
                all_results.extend(rule_results)

                # 更新上下文
                if rule_results:
                    context[f"rule_{rule_id}_results"] = [r.to_dict() for r in rule_results]

        elif self.execution_order == RuleExecutionOrder.PARALLEL:
            # 并行执行
            # 实际实现中，这里可以使用线程池等并行机制
            # 简化实现，仍然按序执行
            parallel_results = []
            for rule_id in self.rules:
                rule_results = rule_engine.apply_rule(rule_id, entity_id, context.copy())
                parallel_results.append((rule_id, rule_results))

            # 收集所有结果
            for rule_id, results in parallel_results:
                all_results.extend(results)

        elif self.execution_order == RuleExecutionOrder.CONDITIONAL:
            # 条件执行 - 条件已经在上面检查过
            for rule_id in self.rules:
                rule_results = rule_engine.apply_rule(rule_id, entity_id, context)
                all_results.extend(rule_results)

                # 更新上下文
                if rule_results:
                    context[f"rule_{rule_id}_results"] = [r.to_dict() for r in rule_results]

        return all_results

    def _evaluate_condition(self, condition: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """评估条件"""
        field = condition.get("field")
        operator = condition.get("operator")
        value = condition.get("value")

        if not field or not operator:
            return False

        # 获取字段值
        field_value = context.get(field)

        # 根据操作符评估条件
        if operator == "equals":
            return field_value == value

        if operator == "not_equals":
            return field_value != value

        if operator == "greater_than":
            return field_value > value

        if operator == "less_than":
            return field_value < value

        if operator == "contains":
            if isinstance(field_value, str):
                return value in field_value
            if isinstance(field_value, (list, set, tuple)):
                return value in field_value
            if isinstance(field_value, dict):
                return value in field_value
            return False

        if operator == "not_contains":
            if isinstance(field_value, str):
                return value not in field_value
            if isinstance(field_value, (list, set, tuple)):
                return value not in field_value
            if isinstance(field_value, dict):
                return value not in field_value
            return True

        if operator == "exists":
            return field in context

        if operator == "not_exists":
            return field not in context

        return False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "name": self.name,
            "rules": self.rules,
            "execution_order": self.execution_order.value,
            "description": self.description,
            "condition": self.condition,
            "fallback_rule_id": self.fallback_rule_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleSequence":
        """从字典创建规则序列"""
        return cls(
            id=data["id"],
            name=data["name"],
            rules=data["rules"],
            execution_order=RuleExecutionOrder(data.get("execution_order", "sequential")),
            description=data.get("description", ""),
            condition=data.get("condition"),
            fallback_rule_id=data.get("fallback_rule_id"),
            created_at=data.get("created_at", time.strftime("%Y-%m-%d %H:%M:%S")),
            updated_at=data.get("updated_at", time.strftime("%Y-%m-%d %H:%M:%S")),
        )


@dataclass
class RuleGroup:
    """
    规则组类

    将相关规则组织为逻辑组，便于管理和执行。
    """

    id: str  # 组ID
    name: str  # 组名称
    rules: List[str]  # 规则ID列表
    description: str = ""  # 组描述
    enabled: bool = True  # 是否启用
    tags: List[str] = field(default_factory=list)  # 标签列表
    created_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    def add_rule(self, rule_id: str) -> None:
        """添加规则"""
        if rule_id not in self.rules:
            self.rules.append(rule_id)
            self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")

    def remove_rule(self, rule_id: str) -> bool:
        """移除规则"""
        if rule_id in self.rules:
            self.rules.remove(rule_id)
            self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")
            return True
        return False

    def enable(self) -> None:
        """启用规则组"""
        self.enabled = True
        self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")

    def disable(self) -> None:
        """禁用规则组"""
        self.enabled = False
        self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")

    def add_tag(self, tag: str) -> None:
        """添加标签"""
        if tag not in self.tags:
            self.tags.append(tag)
            self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")

    def remove_tag(self, tag: str) -> bool:
        """移除标签"""
        if tag in self.tags:
            self.tags.remove(tag)
            self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")
            return True
        return False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "name": self.name,
            "rules": self.rules,
            "description": self.description,
            "enabled": self.enabled,
            "tags": self.tags,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleGroup":
        """从字典创建规则组"""
        return cls(
            id=data["id"],
            name=data["name"],
            rules=data["rules"],
            description=data.get("description", ""),
            enabled=data.get("enabled", True),
            tags=data.get("tags", []),
            created_at=data.get("created_at", time.strftime("%Y-%m-%d %H:%M:%S")),
            updated_at=data.get("updated_at", time.strftime("%Y-%m-%d %H:%M:%S")),
        )


# 定义一个通用的LRU缓存
T = TypeVar("T")  # 键类型
V = TypeVar("V")  # 值类型


class LRUCache[T, V]:
    """线程安全的LRU缓存"""

    def __init__(self, capacity: int = 100) -> None:
        """
        初始化LRU缓存

        Args:
            capacity: 缓存容量
        """
        self.capacity = capacity
        self.cache = OrderedDict()  # 键 -> (值, 过期时间)
        self.lock = threading.RLock()

    def get(self, key: T) -> Optional[V]:
        """
        获取缓存值

        Args:
            key: 缓存键

        Returns:
            缓存值或None
        """
        with self.lock:
            if key not in self.cache:
                return None

            value, expire_time = self.cache[key]

            # 检查是否过期
            if expire_time is not None and time.time() > expire_time:
                del self.cache[key]
                return None

            # 刷新位置
            self.cache.move_to_end(key)

            return value

    def put(self, key: T, value: V, ttl: Optional[float] = None) -> None:
        """
        设置缓存

        Args:
            key: 缓存键
            value: 缓存值
            ttl: 生存时间（秒），None表示永不过期
        """
        with self.lock:
            # 计算过期时间
            expire_time = None
            if ttl is not None:
                expire_time = time.time() + ttl

            # 如果键已存在，刷新位置
            if key in self.cache:
                self.cache.move_to_end(key)

            self.cache[key] = (value, expire_time)

            # 如果超过容量，移除最久未使用的项
            if len(self.cache) > self.capacity:
                self.cache.popitem(last=False)

    def remove(self, key: T) -> bool:
        """
        移除缓存项

        Args:
            key: 缓存键

        Returns:
            是否成功移除
        """
        with self.lock:
            if key in self.cache:
                del self.cache[key]
                return True
            return False

    def clear(self) -> None:
        """清空缓存"""
        with self.lock:
            self.cache.clear()

    def __len__(self) -> int:
        """获取缓存大小"""
        with self.lock:
            return len(self.cache)


class DynamicRulePrioritizer:
    """
    动态规则优先级计算器

    基于上下文和规则特性动态计算规则优先级。
    """

    def __init__(self) -> None:
        """初始化优先级计算器"""
        self.base_weights = {
            "rule_type": {
                RuleType.SECURITY.value: 5,
                RuleType.VULNERABILITY.value: 4,
                RuleType.PERMISSION.value: 3,
                RuleType.DEPENDENCY.value: 2,
                RuleType.CODE.value: 1,
                RuleType.CUSTOM.value: 0,
            },
            "condition_count": 0.5,  # 每个条件增加的权重
            "action_count": 0.3,  # 每个动作增加的权重
            "confidence_factor": 2,  # 置信度因子的权重
            "past_success_rate": 3,  # 过去成功率的权重
            "historical_usage": 1,  # 历史使用频率的权重
        }

        # 缓存规则优先级
        self.priority_cache = LRUCache[str, float](1000)

        # 历史执行统计
        self.execution_stats = {}  # 规则ID -> {"success": 0, "total": 0, "last_execution": 0}

    def calculate_priority(self, rule: Rule, context: Dict[str, Any]) -> float:
        """
        计算规则优先级

        Args:
            rule: 规则
            context: 上下文

        Returns:
            计算的优先级
        """
        # 缓存键
        cache_key = f"{rule.id}_{self._context_hash(context)}"

        # 检查缓存
        cached_priority = self.priority_cache.get(cache_key)
        if cached_priority is not None:
            return cached_priority

        # 使用规则自身的优先级作为基础
        base_priority = float(rule.priority)

        # 应用规则类型权重
        type_weight = self.base_weights["rule_type"].get(rule.rule_type.value, 0)
        priority = base_priority + type_weight

        # 应用条件数量权重
        condition_weight = len(rule.conditions) * self.base_weights["condition_count"]
        priority += condition_weight

        # 应用动作数量权重
        action_weight = len(rule.actions) * self.base_weights["action_count"]
        priority += action_weight

        # 应用置信度权重
        confidence_weight = rule.confidence_factor * self.base_weights["confidence_factor"]
        priority += confidence_weight

        # 应用历史执行统计
        if rule.id in self.execution_stats:
            stats = self.execution_stats[rule.id]

            # 成功率
            if stats["total"] > 0:
                success_rate = stats["success"] / stats["total"]
                success_weight = success_rate * self.base_weights["past_success_rate"]
                priority += success_weight

            # 使用频率 - 使用衰减函数
            time_since_last = time.time() - stats.get("last_execution", 0)
            frequency_factor = 1.0 / (1.0 + 0.1 * time_since_last / 3600)  # 按小时衰减
            usage_weight = frequency_factor * self.base_weights["historical_usage"]
            priority += usage_weight

        # 应用上下文特定调整
        context_adjustment = self._calculate_context_adjustment(rule, context)
        priority += context_adjustment

        # 缓存结果
        self.priority_cache.put(cache_key, priority, ttl=60)  # 缓存1分钟

        return priority

    def update_execution_stats(self, rule_id: str, success: bool) -> None:
        """
        更新规则执行统计

        Args:
            rule_id: 规则ID
            success: 是否成功执行
        """
        # 初始化统计
        if rule_id not in self.execution_stats:
            self.execution_stats[rule_id] = {"success": 0, "total": 0, "last_execution": 0}

        # 更新统计
        stats = self.execution_stats[rule_id]
        if success:
            stats["success"] += 1
        stats["total"] += 1
        stats["last_execution"] = time.time()

    def _calculate_context_adjustment(self, rule: Rule, context: Dict[str, Any]) -> float:
        """
        计算上下文特定的优先级调整

        Args:
            rule: 规则
            context: 上下文

        Returns:
            优先级调整
        """
        adjustment = 0.0

        # 实体类型匹配
        entity_type = context.get("entity_type")
        if entity_type:
            for condition in rule.conditions:
                if (
                    condition.field == "entity_type"
                    and condition.operator == RuleConditionOperator.EQUALS
                ):
                    if condition.value == entity_type:
                        adjustment += 2.0

        # 规则序列上下文
        sequence_id = context.get("rule_sequence_id")
        if sequence_id:
            # 序列中的规则优先级略微提高
            adjustment += 0.5

        # 风险级别匹配
        risk_level = context.get("risk_level")
        if risk_level and rule.rule_type == RuleType.SECURITY:
            if risk_level == "high":
                adjustment += 3.0
            elif risk_level == "medium":
                adjustment += 1.5
            elif risk_level == "low":
                adjustment += 0.5

        return adjustment

    def _context_hash(self, context: Dict[str, Any]) -> str:
        """生成上下文哈希"""
        # 选择关键字段进行哈希
        key_fields = ["entity_type", "rule_sequence_id", "risk_level"]

        hash_parts = []
        for field in key_fields:
            if field in context:
                value = context[field]
                if isinstance(value, (dict, list, set, tuple)):
                    # 复杂类型，使用长度
                    hash_parts.append(f"{field}:{len(value)}")
                else:
                    # 简单类型，使用值
                    hash_parts.append(f"{field}:{value}")

        return "_".join(hash_parts)


class AdvancedRuleEngine:
    """
    高级规则引擎

    提供规则冲突检测、规则依赖管理、规则序列执行、动态优先级等高级功能。
    """

    def __init__(
        self,
        base_engine: RuleEngine,
        relation_manager: RelationManager = None,
        graph_query: GraphQuery = None,
    ):
        """
        初始化高级规则引擎

        Args:
            base_engine: 基础规则引擎
            relation_manager: 关系管理器
            graph_query: 图查询
        """
        self.base_engine = base_engine
        self.relation_manager = relation_manager or base_engine.relation_manager
        self.graph_query = graph_query or base_engine.graph_query

        # 冲突检测器
        self.conflict_detector = RuleOptimizer()

        # 规则依赖图
        self.dependency_graph = nx.DiGraph()

        # 规则序列
        self.rule_sequences = {}  # ID -> RuleSequence

        # 规则组
        self.rule_groups = {}  # ID -> RuleGroup

        # 动态优先级计算器
        self.prioritizer = DynamicRulePrioritizer()

        # 规则缓存
        self.rule_cache = LRUCache[str, Dict[str, Any]](500)  # rule_id -> 结果

        # 初始化依赖图
        self._init_dependency_graph()

        logger.info("高级规则引擎初始化完成")

    def _init_dependency_graph(self) -> None:
        """初始化依赖图"""
        # 获取所有规则
        rules = self.base_engine.get_all_rules()

        # 构建依赖图
        for rule in rules:
            # 添加规则节点
            self.dependency_graph.add_node(
                rule.id,
                rule_type=rule.rule_type.value,
                priority=rule.priority,
                enabled=rule.enabled,
            )

            # 添加依赖边
            for action in rule.actions:
                if action.action_type == RuleActionType.TRIGGER_RULE:
                    target_id = action.parameters.get("rule_id")
                    if target_id:
                        self.dependency_graph.add_edge(
                            rule.id, target_id, dependency_type="trigger", optional=False
                        )

    def detect_conflicts(self, rule: Rule) -> List[RuleConflict]:
        """
        检测规则冲突

        检测新规则与现有规则的冲突。

        Args:
            rule: 要检查的规则

        Returns:
            冲突列表
        """
        conflicts = []

        # 获取所有规则
        existing_rules = [r for r in self.base_engine.get_all_rules() if r.id != rule.id]

        # 使用冲突检测器检测冲突
        for existing_rule in existing_rules:
            # 检查条件是否相似
            if self._are_conditions_similar(rule.conditions, existing_rule.conditions):
                # 检查动作是否冲突
                action_conflicts = self._detect_action_conflicts(
                    rule.actions, existing_rule.actions
                )

                if action_conflicts:
                    conflict = RuleConflict(
                        rule1=rule,
                        rule2=existing_rule,
                        conflict_type="contradictory_actions",
                        conflict_details={"action_conflicts": action_conflicts},
                    )
                    conflicts.append(conflict)

            # 检查是否是冗余规则
            if self._is_rule_subset(rule, existing_rule):
                conflict = RuleConflict(
                    rule1=rule,
                    rule2=existing_rule,
                    conflict_type="redundant_rule",
                    conflict_details={"rule1_is_subset": True},
                )
                conflicts.append(conflict)

            elif self._is_rule_subset(existing_rule, rule):
                conflict = RuleConflict(
                    rule1=existing_rule,
                    rule2=rule,
                    conflict_type="redundant_rule",
                    conflict_details={"rule1_is_subset": True},
                )
                conflicts.append(conflict)

        return conflicts

    def add_rule_with_conflict_check(self, rule: Rule) -> Tuple[bool, List[RuleConflict]]:
        """
        添加规则并检查冲突

        检测冲突并在没有冲突时添加规则。

        Args:
            rule: 要添加的规则

        Returns:
            (是否成功添加, 冲突列表)
        """
        # 检测冲突
        conflicts = self.detect_conflicts(rule)

        # 如果没有冲突，添加规则
        if not conflicts:
            self.base_engine.add_rule(rule)

            # 更新依赖图
            self.dependency_graph.add_node(
                rule.id,
                rule_type=rule.rule_type.value,
                priority=rule.priority,
                enabled=rule.enabled,
            )

            for action in rule.actions:
                if action.action_type == RuleActionType.TRIGGER_RULE:
                    target_id = action.parameters.get("rule_id")
                    if target_id:
                        self.dependency_graph.add_edge(
                            rule.id, target_id, dependency_type="trigger", optional=False
                        )

            return True, []

        return False, conflicts

    def create_rule_dependency(
        self,
        source_rule_id: str,
        target_rule_id: str,
        dependency_type: str = "trigger",
        optional: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """
        创建规则依赖

        创建源规则到目标规则的依赖关系。

        Args:
            source_rule_id: 源规则ID
            target_rule_id: 目标规则ID
            dependency_type: 依赖类型
            optional: 是否可选

        Returns:
            (是否成功, 错误消息)
        """
        # 检查规则是否存在
        source_rule = self.base_engine.get_rule(source_rule_id)
        target_rule = self.base_engine.get_rule(target_rule_id)

        if not source_rule:
            return False, f"源规则 {source_rule_id} 不存在"

        if not target_rule:
            return False, f"目标规则 {target_rule_id} 不存在"

        # 创建依赖
        dependency = RuleDependency(
            source_rule=source_rule,
            target_rule=target_rule,
            dependency_type=dependency_type,
            optional=optional,
        )

        # 验证依赖
        valid, error = dependency.validate()
        if not valid:
            return False, error

        # 检查是否会形成循环依赖
        if self.dependency_graph.has_edge(source_rule_id, target_rule_id):
            return False, f"依赖 {source_rule_id} -> {target_rule_id} 已存在"

        self.dependency_graph.add_edge(
            source_rule_id, target_rule_id, dependency_type=dependency_type, optional=optional
        )

        # 检查是否有环
        try:
            cycles = list(nx.simple_cycles(self.dependency_graph))
            if cycles:
                # 移除添加的边
                self.dependency_graph.remove_edge(source_rule_id, target_rule_id)
                return False, f"添加依赖会形成循环: {cycles[0]}"
        except Exception:
            # 如果没有simple_cycles函数，使用替代方法
            if not nx.is_directed_acyclic_graph(self.dependency_graph):
                # 移除添加的边
                self.dependency_graph.remove_edge(source_rule_id, target_rule_id)
                return False, "添加依赖会形成循环"

        # 如果是触发类型依赖，添加触发动作
        if dependency_type == "trigger" and not self._has_trigger_action(
            source_rule, target_rule_id
        ):
            # 创建触发动作
            trigger_action = RuleAction(
                action_type=RuleActionType.TRIGGER_RULE,
                parameters={"rule_id": target_rule_id},
                description=f"触发规则 {target_rule.name}",
            )

            # 添加动作到源规则
            new_actions = source_rule.actions.copy()
            new_actions.append(trigger_action)

            # 更新规则
            updated_rule = copy.deepcopy(source_rule)
            updated_rule.actions = new_actions
            updated_rule.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")

            self.base_engine.update_rule(updated_rule)

        return True, None

    def add_rule_sequence(self, sequence: RuleSequence) -> Tuple[bool, Optional[str]]:
        """
        添加规则序列

        添加新的规则序列到引擎。

        Args:
            sequence: 规则序列

        Returns:
            (是否成功, 错误消息)
        """
        # 检查序列ID是否已存在
        if sequence.id in self.rule_sequences:
            return False, f"序列ID {sequence.id} 已存在"

        # 验证规则是否存在
        for rule_id in sequence.rules:
            if not self.base_engine.get_rule(rule_id):
                return False, f"规则 {rule_id} 不存在"

        # 检查回退规则
        if sequence.fallback_rule_id and not self.base_engine.get_rule(sequence.fallback_rule_id):
            return False, f"回退规则 {sequence.fallback_rule_id} 不存在"

        # 添加序列
        self.rule_sequences[sequence.id] = sequence
        return True, None

    def execute_rule_sequence(
        self, sequence_id: str, entity_id: str, context: Dict[str, Any] = None
    ) -> List[InferenceResult]:
        """
        执行规则序列

        执行指定的规则序列。

        Args:
            sequence_id: 序列ID
            entity_id: 实体ID
            context: 上下文信息

        Returns:
            推理结果列表
        """
        # 检查序列是否存在
        if sequence_id not in self.rule_sequences:
            logger.warning(f"规则序列 {sequence_id} 不存在")
            return []

        # 获取序列
        sequence = self.rule_sequences[sequence_id]

        # 执行序列
        return sequence.execute(self.base_engine, entity_id, context)

    def add_rule_group(self, group: RuleGroup) -> Tuple[bool, Optional[str]]:
        """
        添加规则组

        添加新的规则组到引擎。

        Args:
            group: 规则组

        Returns:
            (是否成功, 错误消息)
        """
        # 检查组ID是否已存在
        if group.id in self.rule_groups:
            return False, f"组ID {group.id} 已存在"

        # 验证规则是否存在
        for rule_id in group.rules:
            if not self.base_engine.get_rule(rule_id):
                return False, f"规则 {rule_id} 不存在"

        # 添加组
        self.rule_groups[group.id] = group
        return True, None

    def get_rule_group(self, group_id: str) -> Optional[RuleGroup]:
        """
        获取规则组

        Args:
            group_id: 组ID

        Returns:
            规则组或None
        """
        return self.rule_groups.get(group_id)

    def apply_rules_with_dynamic_priority(
        self, entity_id: str, rule_types: Optional[List[str]] = None, context: Dict[str, Any] = None
    ) -> List[InferenceResult]:
        """
        应用规则并使用动态优先级

        使用动态优先级确定规则执行顺序。

        Args:
            entity_id: 实体ID
            rule_types: 规则类型列表
            context: 上下文信息

        Returns:
            推理结果列表
        """
        # 准备上下文
        if context is None:
            context = {}

        # 获取适用的规则
        if rule_types:
            rules = []
            for rule_type in rule_types:
                rules.extend(self.base_engine.get_rules_by_type(rule_type))
        else:
            rules = self.base_engine.get_all_rules()

        # 计算动态优先级
        rules_with_priority = []
        for rule in rules:
            if rule.enabled:
                dynamic_priority = self.prioritizer.calculate_priority(rule, context)
                rules_with_priority.append((rule, dynamic_priority))

        # 按优先级排序（降序）
        rules_with_priority.sort(key=lambda x: x[1], reverse=True)

        # 按优先级应用规则
        all_results = []
        for rule, priority in rules_with_priority:
            # 检查缓存
            cache_key = f"{entity_id}_{rule.id}_{self._context_hash(context)}"
            cached_result = self.rule_cache.get(cache_key)

            if cached_result:
                # 使用缓存结果
                logger.debug(f"使用缓存的规则执行结果: {cache_key}")
                all_results.extend(cached_result)
                continue

            # 执行规则
            rule_results = []
            try:
                if rule.matches(context):
                    # 执行动作
                    result = self.base_engine._execute_rule_actions(rule, entity_id, context)
                    if result:
                        rule_results.append(result)

                        # 更新优先级计算器统计
                        self.prioritizer.update_execution_stats(rule.id, True)
                    else:
                        # 更新优先级计算器统计
                        self.prioritizer.update_execution_stats(rule.id, False)
            except Exception as e:
                logger.error(f"执行规则 {rule.id} 时出错: {e}")
                # 更新优先级计算器统计
                self.prioritizer.update_execution_stats(rule.id, False)

            # 缓存结果
            if rule_results:
                self.rule_cache.put(cache_key, rule_results, ttl=300)  # 缓存5分钟
                all_results.extend(rule_results)

        return all_results

    def create_rule_from_template_with_conflict_check(
        self, template_id: str, rule_id: str, parameters: Dict[str, Any]
    ) -> Tuple[Optional[Rule], List[RuleConflict]]:
        """
        从模板创建规则并检查冲突

        从模板创建规则，并检查与现有规则的冲突。

        Args:
            template_id: 模板ID
            rule_id: 规则ID
            parameters: 参数

        Returns:
            (创建的规则或None, 冲突列表)
        """
        # 检查模板
        if (
            not hasattr(self.base_engine, "rule_templates")
            or template_id not in self.base_engine.rule_templates
        ):
            logger.warning(f"模板 {template_id} 不存在")
            return None, []

        # 获取模板
        template = self.base_engine.rule_templates[template_id]

        # 创建规则
        try:
            rule = template.instantiate_rule(rule_id, parameters)
        except Exception as e:
            logger.error(f"从模板创建规则时出错: {e}")
            return None, []

        # 检测冲突
        conflicts = self.detect_conflicts(rule)

        # 如果没有冲突，添加规则
        if not conflicts:
            self.base_engine.add_rule(rule)

            # 更新依赖图
            self.dependency_graph.add_node(
                rule.id,
                rule_type=rule.rule_type.value,
                priority=rule.priority,
                enabled=rule.enabled,
            )

            for action in rule.actions:
                if action.action_type == RuleActionType.TRIGGER_RULE:
                    target_id = action.parameters.get("rule_id")
                    if target_id:
                        self.dependency_graph.add_edge(
                            rule.id, target_id, dependency_type="trigger", optional=False
                        )

        return rule, conflicts

    # 辅助方法

    def _has_trigger_action(self, rule: Rule, target_rule_id: str) -> bool:
        """检查规则是否有触发特定规则的动作"""
        for action in rule.actions:
            if (
                action.action_type == RuleActionType.TRIGGER_RULE
                and action.parameters.get("rule_id") == target_rule_id
            ):
                return True
        return False

    def _is_rule_subset(self, rule1: Rule, rule2: Rule) -> bool:
        """检查rule1是否是rule2的子集"""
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

        return True

    def _are_conditions_equivalent(self, cond1: RuleCondition, cond2: RuleCondition) -> bool:
        """检查两个条件是否等效"""
        return (
            cond1.field == cond2.field
            and cond1.operator == cond2.operator
            and cond1.value == cond2.value
        )

    def _are_actions_equivalent(self, act1: RuleAction, act2: RuleAction) -> bool:
        """检查两个动作是否等效"""
        return act1.action_type == act2.action_type and act1.parameters == act2.parameters

    def _are_conditions_similar(
        self, conditions1: List[RuleCondition], conditions2: List[RuleCondition]
    ) -> bool:
        """检查两组条件是否相似"""
        # 提取字段和操作符
        fields1 = {(cond.field, cond.operator) for cond in conditions1}
        fields2 = {(cond.field, cond.operator) for cond in conditions2}

        # 如果有至少一半的字段和操作符相同，认为相似
        common_fields = fields1.intersection(fields2)
        similarity = len(common_fields) / max(1, min(len(fields1), len(fields2)))

        return similarity >= 0.5

    def _detect_action_conflicts(
        self, actions1: List[RuleAction], actions2: List[RuleAction]
    ) -> List[Dict[str, Any]]:
        """检测动作冲突"""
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
        """判断两个动作是否冲突"""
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

        # 更新同一实体的相同字段但值不同
        if (
            act1.action_type == RuleActionType.UPDATE_ENTITY
            and act2.action_type == RuleActionType.UPDATE_ENTITY
        ):
            entity1 = act1.parameters.get("entity_id")
            entity2 = act2.parameters.get("entity_id")

            if entity1 == entity2:
                # 检查是否更新相同字段
                props1 = act1.parameters.get("properties", {})
                props2 = act2.parameters.get("properties", {})

                # 找出共同字段
                common_fields = set(props1.keys()) & set(props2.keys())

                # 检查共同字段的值是否不同
                for field in common_fields:
                    if props1[field] != props2[field]:
                        return True

        return False

    def _context_hash(self, context: Dict[str, Any]) -> str:
        """生成上下文哈希"""
        # 使用关键字段
        key_fields = ["entity_id", "entity_type", "rule_sequence_id", "risk_level"]
        hash_parts = []

        for field in key_fields:
            if field in context:
                value = context[field]
                if isinstance(value, (dict, list, set, tuple)):
                    hash_parts.append(f"{field}:{len(value)}")
                else:
                    hash_parts.append(f"{field}:{value}")

        return "_".join(hash_parts)


def enhance_rule_engine_with_advanced_features(
    engine: RuleEngine, relation_manager: RelationManager = None, graph_query: GraphQuery = None
) -> AdvancedRuleEngine:
    """
    增强规则引擎，添加高级功能

    Args:
        engine: 基础规则引擎
        relation_manager: 关系管理器
        graph_query: 图查询

    Returns:
        高级规则引擎
    """
    # 创建高级规则引擎
    advanced_engine = AdvancedRuleEngine(
        base_engine=engine, relation_manager=relation_manager, graph_query=graph_query
    )

    # 将高级引擎方法添加到基础引擎
    engine.detect_conflicts = advanced_engine.detect_conflicts
    engine.add_rule_with_conflict_check = advanced_engine.add_rule_with_conflict_check
    engine.create_rule_dependency = advanced_engine.create_rule_dependency
    engine.add_rule_sequence = advanced_engine.add_rule_sequence
    engine.execute_rule_sequence = advanced_engine.execute_rule_sequence
    engine.add_rule_group = advanced_engine.add_rule_group
    engine.get_rule_group = advanced_engine.get_rule_group
    engine.apply_rules_with_dynamic_priority = advanced_engine.apply_rules_with_dynamic_priority
    engine.create_rule_from_template_with_conflict_check = (
        advanced_engine.create_rule_from_template_with_conflict_check
    )

    # 添加引用到高级引擎
    engine.advanced_engine = advanced_engine

    logger.info("规则引擎已增强，添加了冲突检测、依赖管理、规则序列和动态优先级等高级功能")

    return advanced_engine


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器和图查询
    relation_manager = RelationManager()
    graph_query = GraphQuery(relation_manager=relation_manager)

    # 创建规则引擎
    engine = RuleEngine(relation_manager=relation_manager, graph_query=graph_query)

    # 增强规则引擎
    enhanced_engine = EnhancedRuleEngine(
        base_engine=engine, relation_manager=relation_manager, graph_query=graph_query
    )
    enhanced_engine.enhance_rule_engine()

    # 进一步增强规则引擎
    advanced_engine = enhance_rule_engine_with_advanced_features(
        engine=engine, relation_manager=relation_manager, graph_query=graph_query
    )

    # 添加规则
    rule1 = Rule(
        id="test_rule_1",
        name="测试规则1",
        rule_type=RuleType.CUSTOM,
        conditions=[
            RuleCondition(
                field="entity_type", operator=RuleConditionOperator.EQUALS, value="entity1"
            )
        ],
        actions=[
            RuleAction(action_type=RuleActionType.NOTIFY, parameters={"message": "测试规则1被触发"})
        ],
    )

    rule2 = Rule(
        id="test_rule_2",
        name="测试规则2",
        rule_type=RuleType.CUSTOM,
        conditions=[
            RuleCondition(
                field="entity_type", operator=RuleConditionOperator.EQUALS, value="entity1"
            )
        ],
        actions=[
            RuleAction(
                action_type=RuleActionType.TRIGGER_RULE, parameters={"rule_id": "test_rule_1"}
            )
        ],
    )

    # 使用冲突检测添加规则
    success, conflicts = engine.add_rule_with_conflict_check(rule1)
    print(f"添加规则1: {success}, 冲突: {len(conflicts)}")

    success, conflicts = engine.add_rule_with_conflict_check(rule2)
    print(f"添加规则2: {success}, 冲突: {len(conflicts)}")

    # 创建规则序列
    sequence = RuleSequence(
        id="test_sequence",
        name="测试序列",
        rules=["test_rule_2", "test_rule_1"],
        execution_order=RuleExecutionOrder.SEQUENTIAL,
    )

    success, error = engine.add_rule_sequence(sequence)
    print(f"添加序列: {success}, 错误: {error}")

    # 创建规则组
    group = RuleGroup(id="test_group", name="测试组", rules=["test_rule_1", "test_rule_2"])

    success, error = engine.add_rule_group(group)
    print(f"添加组: {success}, 错误: {error}")

    # 执行规则序列
    results = engine.execute_rule_sequence("test_sequence", "entity1")
    print(f"规则序列执行结果: {len(results)} 个")

    # 应用动态优先级规则
    results = engine.apply_rules_with_dynamic_priority("entity1")
    print(f"动态优先级规则执行结果: {len(results)} 个")
