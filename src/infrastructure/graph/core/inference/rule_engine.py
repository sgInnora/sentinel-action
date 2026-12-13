"""
规则引擎模块

提供基于规则的推理功能，支持定义和执行复杂规则，实现基于知识图谱的推理。
规则可以是预定义的或从配置文件加载的，支持条件判断、动作执行和规则链。
"""

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入相关模块
from ..entity_model import EntityModel, EntityType
from ..graph_query import GraphQuery
from ..relation_manager import RelationManager, RelationQuery
from ..relation_model import RelationModel, RelationType

# 导入基础推理结果（从模型模块导入以避免循环导入）
from .models import InferenceResult


# 配置日志
logger = logging.getLogger(__name__)


class RuleType(Enum):
    """规则类型"""

    SECURITY = "security"  # 安全规则
    CODE = "code"  # 代码分析规则
    VULNERABILITY = "vulnerability"  # 漏洞分析规则
    DEPENDENCY = "dependency"  # 依赖分析规则
    PERMISSION = "permission"  # 权限分析规则
    CUSTOM = "custom"  # 自定义规则


class RuleConditionOperator(Enum):
    """规则条件操作符"""

    EQUALS = "equals"  # 等于
    NOT_EQUALS = "not_equals"  # 不等于
    GREATER_THAN = "greater_than"  # 大于
    LESS_THAN = "less_than"  # 小于
    CONTAINS = "contains"  # 包含
    NOT_CONTAINS = "not_contains"  # 不包含
    STARTS_WITH = "starts_with"  # 开头是
    ENDS_WITH = "ends_with"  # 结尾是
    EXISTS = "exists"  # 存在
    NOT_EXISTS = "not_exists"  # 不存在
    REGEX_MATCH = "regex_match"  # 正则匹配


@dataclass
class RuleCondition:
    """规则条件"""

    field: str  # 字段名
    operator: RuleConditionOperator  # 操作符
    value: Any  # 比较值
    description: str = ""  # 条件描述

    def evaluate(self, data: Dict[str, Any]) -> bool:
        """
        评估条件

        Args:
            data: 输入数据

        Returns:
            条件是否满足
        """
        # 检查字段是否存在
        if self.field not in data and self.operator not in [
            RuleConditionOperator.EXISTS,
            RuleConditionOperator.NOT_EXISTS,
        ]:
            return False

        field_value = data.get(self.field)

        # 根据操作符评估条件
        if self.operator == RuleConditionOperator.EQUALS:
            return field_value == self.value

        if self.operator == RuleConditionOperator.NOT_EQUALS:
            return field_value != self.value

        if self.operator == RuleConditionOperator.GREATER_THAN:
            return field_value > self.value

        if self.operator == RuleConditionOperator.LESS_THAN:
            return field_value < self.value

        if self.operator == RuleConditionOperator.CONTAINS:
            if isinstance(field_value, str):
                return self.value in field_value
            if isinstance(field_value, (list, set, tuple)):
                return self.value in field_value
            if isinstance(field_value, dict):
                return self.value in field_value
            return False

        if self.operator == RuleConditionOperator.NOT_CONTAINS:
            if isinstance(field_value, str):
                return self.value not in field_value
            if isinstance(field_value, (list, set, tuple)):
                return self.value not in field_value
            if isinstance(field_value, dict):
                return self.value not in field_value
            return True

        if self.operator == RuleConditionOperator.STARTS_WITH:
            return isinstance(field_value, str) and field_value.startswith(self.value)

        if self.operator == RuleConditionOperator.ENDS_WITH:
            return isinstance(field_value, str) and field_value.endswith(self.value)

        if self.operator == RuleConditionOperator.EXISTS:
            return self.field in data

        if self.operator == RuleConditionOperator.NOT_EXISTS:
            return self.field not in data

        if self.operator == RuleConditionOperator.REGEX_MATCH:
            import re

            return isinstance(field_value, str) and bool(re.match(self.value, field_value))

        return False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "field": self.field,
            "operator": self.operator.value,
            "value": self.value,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleCondition":
        """从字典创建条件"""
        return cls(
            field=data["field"],
            operator=RuleConditionOperator(data["operator"]),
            value=data["value"],
            description=data.get("description", ""),
        )


class RuleActionType(Enum):
    """规则动作类型"""

    CREATE_RELATION = "create_relation"  # 创建关系
    DELETE_RELATION = "delete_relation"  # 删除关系
    UPDATE_ENTITY = "update_entity"  # 更新实体
    ADD_TAG = "add_tag"  # 添加标签
    TRIGGER_RULE = "trigger_rule"  # 触发其他规则
    NOTIFY = "notify"  # 发送通知
    CUSTOM = "custom"  # 自定义动作


@dataclass
class RuleAction:
    """规则动作"""

    action_type: RuleActionType  # 动作类型
    parameters: Dict[str, Any]  # 动作参数
    description: str = ""  # 动作描述

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "action_type": self.action_type.value,
            "parameters": self.parameters,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleAction":
        """从字典创建动作"""
        return cls(
            action_type=RuleActionType(data["action_type"]),
            parameters=data["parameters"],
            description=data.get("description", ""),
        )


@dataclass
class Rule:
    """规则定义"""

    id: str  # 规则ID
    name: str  # 规则名称
    rule_type: RuleType  # 规则类型
    conditions: List[RuleCondition]  # 条件列表
    actions: List[RuleAction]  # 动作列表
    description: str = ""  # 规则描述
    priority: int = 0  # 优先级
    enabled: bool = True  # 是否启用
    confidence_factor: float = 0.9  # 置信度因子
    created_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    def matches(self, data: Dict[str, Any]) -> bool:
        """
        检查数据是否匹配规则条件

        Args:
            data: 输入数据

        Returns:
            是否匹配所有条件
        """
        if not self.enabled:
            return False

        # 如果没有条件，默认匹配
        if not self.conditions:
            return True

        # 检查所有条件
        for condition in self.conditions:
            if not condition.evaluate(data):
                return False

        return True

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "id": self.id,
            "name": self.name,
            "rule_type": self.rule_type.value,
            "conditions": [c.to_dict() for c in self.conditions],
            "actions": [a.to_dict() for a in self.actions],
            "description": self.description,
            "priority": self.priority,
            "enabled": self.enabled,
            "confidence_factor": self.confidence_factor,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Rule":
        """从字典创建规则"""
        return cls(
            id=data["id"],
            name=data["name"],
            rule_type=RuleType(data["rule_type"]),
            conditions=[RuleCondition.from_dict(c) for c in data.get("conditions", [])],
            actions=[RuleAction.from_dict(a) for a in data.get("actions", [])],
            description=data.get("description", ""),
            priority=data.get("priority", 0),
            enabled=data.get("enabled", True),
            confidence_factor=data.get("confidence_factor", 0.9),
            created_at=data.get("created_at", time.strftime("%Y-%m-%d %H:%M:%S")),
            updated_at=data.get("updated_at", time.strftime("%Y-%m-%d %H:%M:%S")),
        )


class RuleEngine:
    """
    规则引擎

    提供基于规则的推理功能，支持定义和执行复杂规则，实现基于知识图谱的推理。
    """

    def __init__(
        self,
        relation_manager: RelationManager,
        graph_query: GraphQuery,
        config: Dict[str, Any] = None,
    ):
        """
        初始化规则引擎

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            config: 配置参数
        """
        self.relation_manager = relation_manager
        self.graph_query = graph_query
        self.config = config or {}

        # 规则集合
        self.rules = {}  # 规则ID -> 规则

        # 规则类型索引
        self.rule_type_index = {}  # 规则类型 -> 规则ID集合

        # 结果缓存
        self.result_cache = {}  # 实体ID -> 规则ID -> 结果

        # 统计信息
        self.stats = {
            "total_executions": 0,
            "successful_executions": 0,
            "execution_by_type": {},
            "start_time": time.time(),
        }

        # 初始化规则
        self._init_rules()

        logger.info(f"规则引擎初始化完成，加载了 {len(self.rules)} 条规则")

    def _init_rules(self) -> None:
        """初始化规则"""
        # 从配置加载规则
        rules_config = self.config.get("rules", [])
        if rules_config:
            for rule_config in rules_config:
                try:
                    rule = Rule.from_dict(rule_config)
                    self.add_rule(rule)
                except Exception as e:
                    logger.error(f"加载规则时出错: {e}")

        # 添加默认规则
        if not self.rules:
            default_rules = self._get_default_rules()
            for rule in default_rules:
                self.add_rule(rule)

    def _get_default_rules(self) -> List[Rule]:
        """获取默认规则"""
        default_rules = []

        # 漏洞利用检测规则
        vulnerability_rule = Rule(
            id="rule_vulnerability_exploit_detection",
            name="漏洞利用检测",
            rule_type=RuleType.VULNERABILITY,
            conditions=[
                RuleCondition(
                    field="entity_type",
                    operator=RuleConditionOperator.EQUALS,
                    value="vulnerability",
                    description="实体类型为漏洞",
                ),
                RuleCondition(
                    field="cvss_score",
                    operator=RuleConditionOperator.GREATER_THAN,
                    value=7.0,
                    description="CVSS评分大于7.0",
                ),
            ],
            actions=[
                RuleAction(
                    action_type=RuleActionType.ADD_TAG,
                    parameters={"tag": "high_risk"},
                    description="添加高风险标签",
                ),
                RuleAction(
                    action_type=RuleActionType.NOTIFY,
                    parameters={"message": "发现高风险漏洞"},
                    description="发送通知",
                ),
            ],
            description="检测高风险漏洞并标记",
            priority=10,
        )
        default_rules.append(vulnerability_rule)

        # 权限滥用检测规则
        permission_rule = Rule(
            id="rule_permission_abuse_detection",
            name="权限滥用检测",
            rule_type=RuleType.PERMISSION,
            conditions=[
                RuleCondition(
                    field="entity_type",
                    operator=RuleConditionOperator.EQUALS,
                    value="app_component",
                    description="实体类型为应用组件",
                ),
                RuleCondition(
                    field="permissions",
                    operator=RuleConditionOperator.CONTAINS,
                    value="android.permission.ACCESS_FINE_LOCATION",
                    description="包含精确位置权限",
                ),
            ],
            actions=[
                RuleAction(
                    action_type=RuleActionType.CREATE_RELATION,
                    parameters={
                        "relation_type": "requires",
                        "target_type": "permission",
                        "target_name": "GPS_PERMISSION",
                    },
                    description="创建需要GPS权限关系",
                )
            ],
            description="检测位置权限使用并创建关系",
            priority=5,
        )
        default_rules.append(permission_rule)

        # 依赖版本检测规则
        dependency_rule = Rule(
            id="rule_outdated_dependency_detection",
            name="过时依赖检测",
            rule_type=RuleType.DEPENDENCY,
            conditions=[
                RuleCondition(
                    field="entity_type",
                    operator=RuleConditionOperator.EQUALS,
                    value="dependency",
                    description="实体类型为依赖",
                ),
                RuleCondition(
                    field="version",
                    operator=RuleConditionOperator.LESS_THAN,
                    value="2.0.0",
                    description="版本低于2.0.0",
                ),
            ],
            actions=[
                RuleAction(
                    action_type=RuleActionType.ADD_TAG,
                    parameters={"tag": "outdated"},
                    description="添加过时标签",
                ),
                RuleAction(
                    action_type=RuleActionType.CREATE_RELATION,
                    parameters={
                        "relation_type": "requires",
                        "target_type": "action",
                        "target_name": "UPDATE_DEPENDENCY",
                    },
                    description="创建需要更新关系",
                ),
            ],
            description="检测过时依赖并标记",
            priority=3,
        )
        default_rules.append(dependency_rule)

        return default_rules

    def add_rule(self, rule: Rule) -> None:
        """
        添加规则

        Args:
            rule: 规则对象
        """
        # 添加到规则集合
        self.rules[rule.id] = rule

        # 添加到类型索引
        rule_type = rule.rule_type.value
        if rule_type not in self.rule_type_index:
            self.rule_type_index[rule_type] = set()
        self.rule_type_index[rule_type].add(rule.id)

        logger.info(f"添加规则: {rule.name} [{rule.id}]")

    def remove_rule(self, rule_id: str) -> bool:
        """
        删除规则

        Args:
            rule_id: 规则ID

        Returns:
            是否成功删除
        """
        if rule_id not in self.rules:
            logger.warning(f"规则 {rule_id} 不存在，无法删除")
            return False

        # 获取规则
        rule = self.rules[rule_id]

        # 从规则集合中删除
        del self.rules[rule_id]

        # 从类型索引中删除
        rule_type = rule.rule_type.value
        if rule_type in self.rule_type_index:
            self.rule_type_index[rule_type].discard(rule_id)
            if not self.rule_type_index[rule_type]:
                del self.rule_type_index[rule_type]

        logger.info(f"删除规则: {rule.name} [{rule_id}]")
        return True

    def get_rule(self, rule_id: str) -> Optional[Rule]:
        """
        获取规则

        Args:
            rule_id: 规则ID

        Returns:
            规则对象或None
        """
        return self.rules.get(rule_id)

    def update_rule(self, rule: Rule) -> bool:
        """
        更新规则

        Args:
            rule: 更新后的规则对象

        Returns:
            是否成功更新
        """
        if rule.id not in self.rules:
            logger.warning(f"规则 {rule.id} 不存在，无法更新")
            return False

        # 获取旧规则
        old_rule = self.rules[rule.id]

        # 检查类型是否变化
        if old_rule.rule_type != rule.rule_type:
            # 从旧类型索引中删除
            old_type = old_rule.rule_type.value
            if old_type in self.rule_type_index:
                self.rule_type_index[old_type].discard(rule.id)
                if not self.rule_type_index[old_type]:
                    del self.rule_type_index[old_type]

            # 添加到新类型索引
            new_type = rule.rule_type.value
            if new_type not in self.rule_type_index:
                self.rule_type_index[new_type] = set()
            self.rule_type_index[new_type].add(rule.id)

        # 更新规则
        rule.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")
        self.rules[rule.id] = rule

        logger.info(f"更新规则: {rule.name} [{rule.id}]")
        return True

    def get_rules_by_type(self, rule_type: Union[RuleType, str]) -> List[Rule]:
        """
        获取指定类型的规则

        Args:
            rule_type: 规则类型

        Returns:
            规则列表
        """
        # 转换类型
        if isinstance(rule_type, str):
            try:
                rule_type = RuleType(rule_type)
            except ValueError:
                logger.warning(f"无效的规则类型: {rule_type}")
                return []

        # 获取规则ID集合
        rule_ids = self.rule_type_index.get(rule_type.value, set())

        # 获取规则对象
        rules = []
        for rule_id in rule_ids:
            rule = self.rules.get(rule_id)
            if rule and rule.enabled:
                rules.append(rule)

        # 按优先级排序
        rules.sort(key=lambda r: r.priority, reverse=True)

        return rules

    def apply_rules(
        self, entity_id: str, rule_types: Optional[List[str]] = None, context: Dict[str, Any] = None
    ) -> List[InferenceResult]:
        """
        应用规则进行推理

        Args:
            entity_id: 实体ID
            rule_types: 规则类型列表
            context: 上下文信息

        Returns:
            推理结果列表
        """
        # 检查缓存
        cache_key = f"{entity_id}_{'-'.join(rule_types or ['all'])}"
        if cache_key in self.result_cache:
            logger.debug(f"使用缓存的规则执行结果: {cache_key}")
            return self.result_cache[cache_key]

        # 准备上下文
        if context is None:
            context = {}

        # 添加实体信息到上下文
        entity_context = self._get_entity_context(entity_id)
        context.update(entity_context)

        # 确定要应用的规则类型
        applicable_types = []
        if rule_types:
            for type_str in rule_types:
                try:
                    applicable_types.append(RuleType(type_str))
                except ValueError:
                    logger.warning(f"无效的规则类型: {type_str}")
        else:
            applicable_types = list(RuleType)

        # 收集适用的规则
        applicable_rules = []
        for rule_type in applicable_types:
            rules = self.get_rules_by_type(rule_type)
            applicable_rules.extend(rules)

        # 按优先级排序
        applicable_rules.sort(key=lambda r: r.priority, reverse=True)

        # 应用规则
        results = []
        for rule in applicable_rules:
            # 检查实体是否匹配规则条件
            if rule.matches(context):
                # 执行规则动作
                try:
                    result = self._execute_rule_actions(rule, entity_id, context)
                    if result:
                        results.append(result)

                        # 更新统计信息
                        self.stats["successful_executions"] += 1

                        rule_type = rule.rule_type.value
                        if rule_type not in self.stats["execution_by_type"]:
                            self.stats["execution_by_type"][rule_type] = 0
                        self.stats["execution_by_type"][rule_type] += 1

                except Exception as e:
                    logger.error(f"执行规则 {rule.id} 时出错: {e}")

        # 更新统计信息
        self.stats["total_executions"] += len(applicable_rules)

        # 缓存结果
        self.result_cache[cache_key] = results

        logger.info(
            f"对实体 {entity_id} 应用了 {len(applicable_rules)} 条规则，产生 {len(results)} 个结果"
        )
        return results

    def _get_entity_context(self, entity_id: str) -> Dict[str, Any]:
        """获取实体上下文信息"""
        context = {"entity_id": entity_id}

        # 获取实体信息
        # 这里应该实现获取实体信息的逻辑
        # 例如从实体管理器获取实体对象

        # 获取实体的关系
        outgoing_relations = self.relation_manager.get_entity_relations(
            entity_id=entity_id, direction="outgoing"
        )

        incoming_relations = self.relation_manager.get_entity_relations(
            entity_id=entity_id, direction="incoming"
        )

        # 添加关系信息到上下文
        context["outgoing_relations"] = [r.to_dict() for r in outgoing_relations]
        context["incoming_relations"] = [r.to_dict() for r in incoming_relations]
        context["relation_count"] = len(outgoing_relations) + len(incoming_relations)

        # 提取关系类型
        relation_types = set()
        for relation in outgoing_relations + incoming_relations:
            relation_types.add(relation.relation_type.value)

        context["relation_types"] = list(relation_types)

        return context

    def _execute_rule_actions(
        self, rule: Rule, entity_id: str, context: Dict[str, Any]
    ) -> Optional[InferenceResult]:
        """
        执行规则动作

        Args:
            rule: 规则对象
            entity_id: 实体ID
            context: 上下文信息

        Returns:
            推理结果或None
        """
        if not rule.actions:
            return None

        # 执行所有动作
        action_results = []
        evidence = []

        for action in rule.actions:
            try:
                # 根据动作类型执行不同操作
                if action.action_type == RuleActionType.CREATE_RELATION:
                    result = self._execute_create_relation(action, entity_id, context)
                    if result:
                        action_results.append(result)
                        evidence.append({"action": action.to_dict(), "result": result})

                elif action.action_type == RuleActionType.DELETE_RELATION:
                    result = self._execute_delete_relation(action, entity_id, context)
                    action_results.append(result)
                    evidence.append({"action": action.to_dict(), "result": result})

                elif action.action_type == RuleActionType.UPDATE_ENTITY:
                    result = self._execute_update_entity(action, entity_id, context)
                    action_results.append(result)
                    evidence.append({"action": action.to_dict(), "result": result})

                elif action.action_type == RuleActionType.ADD_TAG:
                    result = self._execute_add_tag(action, entity_id, context)
                    action_results.append(result)
                    evidence.append({"action": action.to_dict(), "result": result})

                elif action.action_type == RuleActionType.NOTIFY:
                    result = self._execute_notify(action, entity_id, context)
                    action_results.append(result)
                    evidence.append({"action": action.to_dict(), "result": result})

                elif action.action_type == RuleActionType.TRIGGER_RULE:
                    result = self._execute_trigger_rule(action, entity_id, context)
                    if result:
                        action_results.append(result)
                        evidence.append({"action": action.to_dict(), "result": result})

                elif action.action_type == RuleActionType.CUSTOM:
                    result = self._execute_custom_action(action, entity_id, context)
                    action_results.append(result)
                    evidence.append({"action": action.to_dict(), "result": result})

            except Exception as e:
                logger.error(f"执行动作 {action.action_type.value} 时出错: {e}")

        # 如果没有成功的动作结果，返回None
        if not any(action_results):
            return None

        # 创建推理结果
        inference_result = InferenceResult(
            conclusion={
                "rule_id": rule.id,
                "rule_name": rule.name,
                "entity_id": entity_id,
                "actions": [a.action_type.value for a in rule.actions],
                "results": action_results,
            },
            confidence=rule.confidence_factor,
            evidence=evidence,
            explanation=f"基于规则 '{rule.name}' 对实体 {entity_id} 执行了 {len(rule.actions)} 个动作。",
            inference_type=f"rule:{rule.rule_type.value}",
        )

        return inference_result

    def _execute_create_relation(
        self, action: RuleAction, entity_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行创建关系动作"""
        parameters = action.parameters

        # 获取必要参数
        relation_type_str = parameters.get("relation_type")
        target_type = parameters.get("target_type")
        target_id = parameters.get("target_id")
        target_name = parameters.get("target_name")

        if not relation_type_str:
            return {"success": False, "error": "缺少关系类型参数"}

        try:
            relation_type = RelationType(relation_type_str)
        except ValueError:
            return {"success": False, "error": f"无效的关系类型: {relation_type_str}"}

        # 确定目标实体ID
        if not target_id:
            # 如果没有指定目标ID，尝试查找或创建目标实体
            if not target_type or not target_name:
                return {"success": False, "error": "缺少目标类型或名称参数"}

            # 这里应该实现查找或创建目标实体的逻辑
            # 简化处理，使用类型和名称组合作为ID
            target_id = f"{target_type}_{target_name}"

        # 检查关系是否已存在
        query = RelationQuery(
            source_id=entity_id, target_id=target_id, relation_types=[relation_type]
        )

        existing = self.relation_manager.query_relations(query)
        if existing:
            return {
                "success": True,
                "action": "none",
                "message": "关系已存在",
                "relation": existing[0].to_dict(),
            }

        # 创建新关系
        new_relation = RelationModel.create(
            relation_type=relation_type,
            source_id=entity_id,
            target_id=target_id,
            description=parameters.get("description", ""),
            confidence=parameters.get("confidence", 1.0),
            provenance="rule_engine",
        )

        # 添加关系到关系管理器
        relation_id = self.relation_manager.add_relation(new_relation)

        return {
            "success": True,
            "action": "create",
            "message": "创建了新关系",
            "relation_id": relation_id,
            "relation": new_relation.to_dict(),
        }

    def _execute_delete_relation(
        self, action: RuleAction, entity_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行删除关系动作"""
        parameters = action.parameters

        # 获取参数
        relation_id = parameters.get("relation_id")
        target_id = parameters.get("target_id")
        relation_type_str = parameters.get("relation_type")

        # 如果指定了关系ID
        if relation_id:
            # 删除关系
            success = self.relation_manager.delete_relation(relation_id)
            return {
                "success": success,
                "action": "delete",
                "message": "删除关系" if success else "关系不存在",
                "relation_id": relation_id,
            }

        # 如果指定了目标ID和关系类型
        if target_id and relation_type_str:
            try:
                relation_type = RelationType(relation_type_str)
            except ValueError:
                return {"success": False, "error": f"无效的关系类型: {relation_type_str}"}

            # 查询关系
            query = RelationQuery(
                source_id=entity_id, target_id=target_id, relation_types=[relation_type]
            )

            relations = self.relation_manager.query_relations(query)

            if not relations:
                return {"success": False, "error": "未找到匹配的关系"}

            # 删除所有匹配的关系
            deleted_ids = []
            for relation in relations:
                success = self.relation_manager.delete_relation(relation.id)
                if success:
                    deleted_ids.append(relation.id)

            return {
                "success": len(deleted_ids) > 0,
                "action": "delete",
                "message": f"删除了 {len(deleted_ids)} 个关系",
                "deleted_ids": deleted_ids,
            }

        return {"success": False, "error": "缺少必要参数"}

    def _execute_update_entity(
        self, action: RuleAction, entity_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行更新实体动作"""
        parameters = action.parameters

        # 获取更新字段
        updates = parameters.get("updates", {})
        if not updates:
            return {"success": False, "error": "缺少更新字段"}

        # 这里应该实现更新实体的逻辑
        # 简化处理，仅返回成功信息
        return {
            "success": True,
            "action": "update",
            "message": "更新了实体属性",
            "entity_id": entity_id,
            "updates": updates,
        }

    def _execute_add_tag(
        self, action: RuleAction, entity_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行添加标签动作"""
        parameters = action.parameters

        # 获取标签
        tag = parameters.get("tag")
        if not tag:
            return {"success": False, "error": "缺少标签参数"}

        # 这里应该实现添加标签的逻辑
        # 简化处理，仅返回成功信息
        return {
            "success": True,
            "action": "add_tag",
            "message": f"添加了标签 '{tag}'",
            "entity_id": entity_id,
            "tag": tag,
        }

    def _execute_notify(
        self, action: RuleAction, entity_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行通知动作"""
        parameters = action.parameters

        # 获取消息
        message = parameters.get("message", "规则触发通知")

        # 获取通知级别
        level = parameters.get("level", "info")

        # 获取通知目标
        target = parameters.get("target", "system")

        # 这里应该实现发送通知的逻辑
        if level == "info":
            logger.info(f"通知 [{target}]: {message}")
        elif level == "warning":
            logger.warning(f"通知 [{target}]: {message}")
        elif level == "error":
            logger.error(f"通知 [{target}]: {message}")

        return {
            "success": True,
            "action": "notify",
            "message": message,
            "level": level,
            "target": target,
        }

    def _execute_trigger_rule(
        self, action: RuleAction, entity_id: str, context: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """执行触发规则动作"""
        parameters = action.parameters

        # 获取要触发的规则ID
        rule_id = parameters.get("rule_id")
        if not rule_id:
            return {"success": False, "error": "缺少规则ID参数"}

        # 获取规则
        rule = self.get_rule(rule_id)
        if not rule:
            return {"success": False, "error": f"规则 {rule_id} 不存在"}

        # 创建新的上下文
        new_context = context.copy()
        new_context.update(parameters.get("additional_context", {}))

        # 执行规则
        try:
            result = self._execute_rule_actions(rule, entity_id, new_context)

            if result:
                return {
                    "success": True,
                    "action": "trigger_rule",
                    "message": f"触发了规则 {rule.name}",
                    "rule_id": rule_id,
                    "result": result.to_dict(),
                }
            return {
                "success": False,
                "action": "trigger_rule",
                "message": f"规则 {rule.name} 未产生结果",
                "rule_id": rule_id,
            }

        except Exception as e:
            return {
                "success": False,
                "action": "trigger_rule",
                "message": f"执行规则 {rule.name} 时出错: {e!s}",
                "rule_id": rule_id,
                "error": str(e),
            }

    def _execute_custom_action(
        self, action: RuleAction, entity_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行自定义动作"""
        parameters = action.parameters

        # 获取动作处理器
        handler_name = parameters.get("handler")
        if not handler_name:
            return {"success": False, "error": "缺少处理器名称参数"}

        # 这里应该实现自定义动作的逻辑
        # 简化处理，仅返回成功信息
        return {
            "success": True,
            "action": "custom",
            "message": f"执行了自定义动作 '{handler_name}'",
            "entity_id": entity_id,
            "handler": handler_name,
            "parameters": parameters,
        }

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return self.stats

    def clear_cache(self) -> None:
        """清除结果缓存"""
        self.result_cache.clear()
        logger.info("已清除规则引擎结果缓存")

    def close(self) -> None:
        """关闭规则引擎"""
        # 清除缓存
        self.clear_cache()

        logger.info("规则引擎已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器和图查询
    relation_manager = RelationManager()
    graph_query = GraphQuery(relation_manager=relation_manager)

    # 创建规则引擎
    engine = RuleEngine(relation_manager=relation_manager, graph_query=graph_query)

    # 添加规则
    rule = Rule(
        id="test_rule_1",
        name="测试规则",
        rule_type=RuleType.CUSTOM,
        conditions=[
            RuleCondition(field="entity_id", operator=RuleConditionOperator.EQUALS, value="entity1")
        ],
        actions=[
            RuleAction(action_type=RuleActionType.NOTIFY, parameters={"message": "测试规则被触发"})
        ],
    )

    engine.add_rule(rule)

    # 应用规则
    results = engine.apply_rules("entity1")
    print(f"规则执行结果: {len(results)} 个")

    # 关闭引擎
    engine.close()
