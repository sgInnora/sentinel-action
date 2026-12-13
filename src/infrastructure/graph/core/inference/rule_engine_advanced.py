"""
高级规则引擎扩展模块

进一步扩展规则引擎的能力，提供复杂规则集管理、规则集版本控制、
规则执行监控、分布式规则评估和机器学习增强的规则推荐。
"""

import concurrent.futures
import hashlib
import json
import logging
import multiprocessing
import os
import re
import threading
import time
import uuid
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import numpy as np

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


class RuleSetStatus(Enum):
    """规则集状态"""

    DRAFT = auto()  # 草稿
    ACTIVE = auto()  # 活跃
    ARCHIVED = auto()  # 归档
    DEPRECATED = auto()  # 已弃用
    PENDING_REVIEW = auto()  # 待审核
    APPROVED = auto()  # 已审核通过
    REJECTED = auto()  # 已拒绝


@dataclass
class RuleSetVersion:
    """规则集版本"""

    version: str
    rules: List[Rule]
    status: RuleSetStatus = RuleSetStatus.DRAFT
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    created_by: str = "system"
    description: str = ""
    performance_metrics: Dict[str, Any] = field(default_factory=dict)

    @property
    def rule_count(self) -> int:
        """规则数量"""
        return len(self.rules)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "version": self.version,
            "status": self.status.name,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "description": self.description,
            "rule_count": self.rule_count,
            "performance_metrics": self.performance_metrics,
        }


class RuleSet:
    """
    规则集

    管理一组相关的规则，支持版本控制、活动状态和性能跟踪。
    """

    def __init__(self, rule_set_id: str, name: str, description: str = "") -> None:
        """
        初始化规则集

        Args:
            rule_set_id: 规则集ID
            name: 规则集名称
            description: 规则集描述
        """
        self.rule_set_id = rule_set_id
        self.name = name
        self.description = description
        self.created_at = datetime.now().isoformat()
        self.versions: Dict[str, RuleSetVersion] = {}
        self.active_version: Optional[str] = None
        self.tags: List[str] = []
        self.metadata: Dict[str, Any] = {}

    def create_version(
        self,
        rules: List[Rule],
        version: Optional[str] = None,
        description: str = "",
        created_by: str = "system",
    ) -> str:
        """
        创建新版本

        Args:
            rules: 规则列表
            version: 版本号，如果未指定则自动生成
            description: 版本描述
            created_by: 创建者

        Returns:
            版本号
        """
        # 生成版本号
        if not version:
            version = f"v{len(self.versions) + 1}"

        # 创建版本
        new_version = RuleSetVersion(
            version=version,
            rules=rules.copy(),
            status=RuleSetStatus.DRAFT,
            created_at=datetime.now().isoformat(),
            created_by=created_by,
            description=description,
        )

        # 添加版本
        self.versions[version] = new_version

        # 如果没有活动版本，设置为活动版本
        if not self.active_version:
            self.active_version = version

        return version

    def activate_version(self, version: str) -> bool:
        """
        激活版本

        Args:
            version: 版本号

        Returns:
            是否成功
        """
        if version not in self.versions:
            logger.warning(f"版本不存在: {version}")
            return False

        # 检查状态
        version_obj = self.versions[version]
        if version_obj.status not in [RuleSetStatus.DRAFT, RuleSetStatus.APPROVED]:
            logger.warning(f"无法激活状态为 {version_obj.status.name} 的版本")
            return False

        # 更新状态
        self.active_version = version
        version_obj.status = RuleSetStatus.ACTIVE

        # 将其他活动版本设置为已弃用
        for ver, ver_obj in self.versions.items():
            if ver != version and ver_obj.status == RuleSetStatus.ACTIVE:
                ver_obj.status = RuleSetStatus.DEPRECATED

        return True

    def get_rules(self, version: Optional[str] = None) -> List[Rule]:
        """
        获取规则

        Args:
            version: 版本号，如果未指定则使用活动版本

        Returns:
            规则列表
        """
        # 使用指定版本或活动版本
        target_version = version or self.active_version

        if not target_version or target_version not in self.versions:
            return []

        return self.versions[target_version].rules

    def update_version_status(self, version: str, status: RuleSetStatus) -> bool:
        """
        更新版本状态

        Args:
            version: 版本号
            status: 新状态

        Returns:
            是否成功
        """
        if version not in self.versions:
            logger.warning(f"版本不存在: {version}")
            return False

        # 更新状态
        self.versions[version].status = status

        # 如果归档或弃用活动版本，清除活动版本
        if (
            status in [RuleSetStatus.ARCHIVED, RuleSetStatus.DEPRECATED]
            and version == self.active_version
        ):
            self.active_version = None

        return True

    def add_performance_metrics(self, version: str, metrics: Dict[str, Any]) -> bool:
        """
        添加性能指标

        Args:
            version: 版本号
            metrics: 性能指标

        Returns:
            是否成功
        """
        if version not in self.versions:
            logger.warning(f"版本不存在: {version}")
            return False

        # 更新性能指标
        self.versions[version].performance_metrics.update(metrics)
        return True

    def compare_versions(self, version1: str, version2: str) -> Dict[str, Any]:
        """
        比较版本

        Args:
            version1: 版本1
            version2: 版本2

        Returns:
            比较结果
        """
        if version1 not in self.versions or version2 not in self.versions:
            return {"error": "版本不存在"}

        ver1 = self.versions[version1]
        ver2 = self.versions[version2]

        # 比较规则
        rules1 = {rule.id: rule for rule in ver1.rules}
        rules2 = {rule.id: rule for rule in ver2.rules}

        # 获取规则ID集合
        rule_ids1 = set(rules1.keys())
        rule_ids2 = set(rules2.keys())

        # 查找相同、添加和删除的规则
        common_rules = rule_ids1.intersection(rule_ids2)
        added_rules = rule_ids2 - rule_ids1
        removed_rules = rule_ids1 - rule_ids2

        # 查找修改的规则
        modified_rules = []
        for rule_id in common_rules:
            if self._is_rule_modified(rules1[rule_id], rules2[rule_id]):
                modified_rules.append(rule_id)

        return {
            "version1": version1,
            "version2": version2,
            "common_rule_count": len(common_rules),
            "added_rules": list(added_rules),
            "removed_rules": list(removed_rules),
            "modified_rules": modified_rules,
            "version1_metrics": ver1.performance_metrics,
            "version2_metrics": ver2.performance_metrics,
        }

    def _is_rule_modified(self, rule1: Rule, rule2: Rule) -> bool:
        """
        检查规则是否被修改

        Args:
            rule1: 规则1
            rule2: 规则2

        Returns:
            是否被修改
        """
        # 比较规则属性
        if (
            rule1.name != rule2.name
            or rule1.rule_type != rule2.rule_type
            or rule1.description != rule2.description
            or rule1.priority != rule2.priority
            or rule1.enabled != rule2.enabled
            or rule1.confidence_factor != rule2.confidence_factor
        ):
            return True

        # 比较条件数量
        if len(rule1.conditions) != len(rule2.conditions):
            return True

        # 比较动作数量
        if len(rule1.actions) != len(rule2.actions):
            return True

        # 比较每个条件
        for i, cond1 in enumerate(rule1.conditions):
            cond2 = rule2.conditions[i]
            if (
                cond1.field != cond2.field
                or cond1.operator != cond2.operator
                or cond1.value != cond2.value
            ):
                return True

        # 比较每个动作
        for i, act1 in enumerate(rule1.actions):
            act2 = rule2.actions[i]
            if act1.action_type != act2.action_type or act1.parameters != act2.parameters:
                return True

        return False

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        return {
            "rule_set_id": self.rule_set_id,
            "name": self.name,
            "description": self.description,
            "created_at": self.created_at,
            "active_version": self.active_version,
            "versions": {ver: version.to_dict() for ver, version in self.versions.items()},
            "tags": self.tags,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleSet":
        """
        从字典创建规则集

        Args:
            data: 字典数据

        Returns:
            规则集
        """
        rule_set = cls(
            rule_set_id=data["rule_set_id"],
            name=data["name"],
            description=data.get("description", ""),
        )

        rule_set.created_at = data.get("created_at", datetime.now().isoformat())
        rule_set.active_version = data.get("active_version")
        rule_set.tags = data.get("tags", [])
        rule_set.metadata = data.get("metadata", {})

        # 由于规则对象的序列化和反序列化比较复杂，这里跳过实际规则的加载
        # 在实际应用中，需要实现Rule的序列化和反序列化逻辑

        return rule_set


@dataclass
class RuleExecutionEvent:
    """规则执行事件"""

    rule_id: str
    entity_id: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    execution_time: float = 0.0
    matched: bool = False
    actions_executed: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    context: Dict[str, Any] = field(default_factory=dict)


class RuleExecutionMonitor:
    """
    规则执行监控器

    监控规则执行情况，收集性能指标和执行历史。
    """

    def __init__(self, max_history: int = 1000) -> None:
        """
        初始化规则执行监控器

        Args:
            max_history: 最大历史记录数
        """
        self.execution_history = deque(maxlen=max_history)
        self.rule_stats = defaultdict(
            lambda: {
                "execution_count": 0,
                "match_count": 0,
                "error_count": 0,
                "total_execution_time": 0.0,
                "avg_execution_time": 0.0,
                "last_execution": None,
            }
        )
        self.entity_stats = defaultdict(
            lambda: {
                "rule_executions": Counter(),
                "rule_matches": Counter(),
                "last_execution": None,
            }
        )
        self._lock = threading.RLock()

    def record_execution(self, event: RuleExecutionEvent) -> None:
        """
        记录执行事件

        Args:
            event: 执行事件
        """
        with self._lock:
            # 添加到历史记录
            self.execution_history.append(event)

            # 更新规则统计
            rule_stat = self.rule_stats[event.rule_id]
            rule_stat["execution_count"] += 1
            if event.matched:
                rule_stat["match_count"] += 1
            if event.error:
                rule_stat["error_count"] += 1

            rule_stat["total_execution_time"] += event.execution_time
            rule_stat["avg_execution_time"] = (
                rule_stat["total_execution_time"] / rule_stat["execution_count"]
            )
            rule_stat["last_execution"] = event.timestamp

            # 更新实体统计
            entity_stat = self.entity_stats[event.entity_id]
            entity_stat["rule_executions"][event.rule_id] += 1
            if event.matched:
                entity_stat["rule_matches"][event.rule_id] += 1
            entity_stat["last_execution"] = event.timestamp

    def get_rule_stats(self, rule_id: Optional[str] = None) -> Dict[str, Any]:
        """
        获取规则统计信息

        Args:
            rule_id: 规则ID，如果未指定则返回所有规则的统计

        Returns:
            规则统计信息
        """
        with self._lock:
            if rule_id:
                return dict(self.rule_stats.get(rule_id, {}))

            return {rule_id: dict(stats) for rule_id, stats in self.rule_stats.items()}

    def get_entity_stats(self, entity_id: Optional[str] = None) -> Dict[str, Any]:
        """
        获取实体统计信息

        Args:
            entity_id: 实体ID，如果未指定则返回所有实体的统计

        Returns:
            实体统计信息
        """
        with self._lock:
            if entity_id:
                stat = self.entity_stats.get(entity_id, {})
                return {
                    "rule_executions": dict(stat.get("rule_executions", Counter())),
                    "rule_matches": dict(stat.get("rule_matches", Counter())),
                    "last_execution": stat.get("last_execution"),
                }

            return {
                entity_id: {
                    "rule_executions": dict(stat.get("rule_executions", Counter())),
                    "rule_matches": dict(stat.get("rule_matches", Counter())),
                    "last_execution": stat.get("last_execution"),
                }
                for entity_id, stat in self.entity_stats.items()
            }

    def get_recent_executions(
        self, limit: int = 100, rule_id: Optional[str] = None, entity_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        获取最近的执行记录

        Args:
            limit: 记录数量限制
            rule_id: 过滤特定规则的执行
            entity_id: 过滤特定实体的执行

        Returns:
            执行记录列表
        """
        with self._lock:
            # 过滤记录
            filtered_events = []

            for event in reversed(self.execution_history):
                if rule_id and event.rule_id != rule_id:
                    continue

                if entity_id and event.entity_id != entity_id:
                    continue

                filtered_events.append(
                    {
                        "rule_id": event.rule_id,
                        "entity_id": event.entity_id,
                        "timestamp": event.timestamp,
                        "execution_time": event.execution_time,
                        "matched": event.matched,
                        "actions_executed": event.actions_executed,
                        "error": event.error,
                    }
                )

                if len(filtered_events) >= limit:
                    break

            return filtered_events

    def get_performance_summary(self) -> Dict[str, Any]:
        """
        获取性能摘要

        Returns:
            性能摘要
        """
        with self._lock:
            total_executions = sum(stat["execution_count"] for stat in self.rule_stats.values())
            total_matches = sum(stat["match_count"] for stat in self.rule_stats.values())
            total_errors = sum(stat["error_count"] for stat in self.rule_stats.values())

            # 计算平均执行时间
            if total_executions > 0:
                total_time = sum(stat["total_execution_time"] for stat in self.rule_stats.values())
                avg_time = total_time / total_executions
            else:
                avg_time = 0.0

            # 获取最慢的规则
            slow_rules = sorted(
                [
                    (rule_id, stat["avg_execution_time"])
                    for rule_id, stat in self.rule_stats.items()
                    if stat["execution_count"] >= 5
                ],
                key=lambda x: x[1],
                reverse=True,
            )[:5]

            # 获取最常被触发的规则
            frequent_rules = sorted(
                [(rule_id, stat["execution_count"]) for rule_id, stat in self.rule_stats.items()],
                key=lambda x: x[1],
                reverse=True,
            )[:5]

            # 获取匹配率最高的规则
            high_match_rules = sorted(
                [
                    (rule_id, stat["match_count"] / max(1, stat["execution_count"]))
                    for rule_id, stat in self.rule_stats.items()
                    if stat["execution_count"] >= 5
                ],
                key=lambda x: x[1],
                reverse=True,
            )[:5]

            return {
                "total_executions": total_executions,
                "total_matches": total_matches,
                "total_errors": total_errors,
                "match_rate": total_matches / max(1, total_executions),
                "error_rate": total_errors / max(1, total_executions),
                "avg_execution_time": avg_time,
                "unique_rules_executed": len(self.rule_stats),
                "unique_entities_processed": len(self.entity_stats),
                "slow_rules": slow_rules,
                "frequent_rules": frequent_rules,
                "high_match_rules": high_match_rules,
                "recent_errors": [
                    {"rule_id": event.rule_id, "entity_id": event.entity_id, "error": event.error}
                    for event in reversed(self.execution_history)
                    if event.error
                ][:5],
            }

    def reset_stats(self) -> None:
        """重置统计信息"""
        with self._lock:
            self.execution_history.clear()
            self.rule_stats.clear()
            self.entity_stats.clear()


class DistributedRuleEvaluator:
    """
    分布式规则评估器

    支持并行和分布式规则评估，提高性能和可扩展性。
    """

    def __init__(
        self,
        rule_engine: RuleEngine,
        monitor: Optional[RuleExecutionMonitor] = None,
        max_workers: int = None,
    ):
        """
        初始化分布式规则评估器

        Args:
            rule_engine: 规则引擎
            monitor: 规则执行监控器
            max_workers: 最大工作线程数，默认为CPU核心数
        """
        self.rule_engine = rule_engine
        self.monitor = monitor or RuleExecutionMonitor()
        self.max_workers = max_workers or multiprocessing.cpu_count()
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers)

    def evaluate_rules_parallel(
        self, entity_id: str, rule_ids: Optional[List[str]] = None, context: Dict[str, Any] = None
    ) -> List[InferenceResult]:
        """
        并行评估规则

        Args:
            entity_id: 实体ID
            rule_ids: 规则ID列表，如果未指定则评估所有规则
            context: 上下文信息

        Returns:
            推理结果列表
        """
        # 获取规则
        if rule_ids:
            rules = [
                self.rule_engine.get_rule(rule_id)
                for rule_id in rule_ids
                if self.rule_engine.get_rule(rule_id)
            ]
        else:
            rules = self.rule_engine.get_all_rules()

        # 过滤出启用的规则
        enabled_rules = [rule for rule in rules if rule.enabled]

        if not enabled_rules:
            return []

        # 创建上下文
        ctx = context or {}

        # 提交并行任务
        futures = {}
        for rule in enabled_rules:
            future = self.executor.submit(self._evaluate_single_rule, rule, entity_id, ctx)
            futures[future] = rule

        # 收集结果
        results = []

        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
                if result:
                    results.extend(result)
            except Exception as e:
                rule = futures[future]
                logger.error(f"并行评估规则时出错 ({rule.id}): {e}")

                # 记录错误事件
                error_event = RuleExecutionEvent(
                    rule_id=rule.id, entity_id=entity_id, matched=False, error=str(e), context=ctx
                )
                self.monitor.record_execution(error_event)

        return results

    def evaluate_rules_in_batches(
        self,
        entity_ids: List[str],
        rule_ids: Optional[List[str]] = None,
        context: Dict[str, Any] = None,
        batch_size: int = 100,
    ) -> Dict[str, List[InferenceResult]]:
        """
        批量评估规则

        Args:
            entity_ids: 实体ID列表
            rule_ids: 规则ID列表，如果未指定则评估所有规则
            context: 上下文信息
            batch_size: 批次大小

        Returns:
            实体ID到结果列表的映射
        """
        # 创建上下文
        ctx = context or {}

        # 分批处理
        batches = [entity_ids[i : i + batch_size] for i in range(0, len(entity_ids), batch_size)]

        # 存储结果
        all_results = {}

        # 处理每个批次
        for batch in batches:
            # 提交并行任务
            futures = {}
            for entity_id in batch:
                future = self.executor.submit(
                    self.evaluate_rules_parallel, entity_id, rule_ids, ctx
                )
                futures[future] = entity_id

            # 收集结果
            for future in concurrent.futures.as_completed(futures):
                try:
                    entity_id = futures[future]
                    results = future.result()
                    all_results[entity_id] = results
                except Exception as e:
                    entity_id = futures[future]
                    logger.error(f"批量评估实体规则时出错 ({entity_id}): {e}")
                    all_results[entity_id] = []

        return all_results

    def _evaluate_single_rule(
        self, rule: Rule, entity_id: str, context: Dict[str, Any]
    ) -> List[InferenceResult]:
        """
        评估单个规则

        Args:
            rule: 规则
            entity_id: 实体ID
            context: 上下文信息

        Returns:
            推理结果列表
        """
        start_time = time.time()
        matched = False
        actions_executed = []
        error = None
        results = []

        try:
            # 评估规则
            rule_results = self.rule_engine.apply_rule(rule.id, entity_id, context)

            # 检查是否匹配
            matched = len(rule_results) > 0

            # 记录执行的动作
            if matched:
                for result in rule_results:
                    if isinstance(result.conclusion, dict) and "action" in result.conclusion:
                        actions_executed.append(result.conclusion["action"])

                results.extend(rule_results)

        except Exception as e:
            error = str(e)
            logger.error(f"评估规则时出错 ({rule.id}, {entity_id}): {e}")

        # 计算执行时间
        execution_time = time.time() - start_time

        # 创建执行事件
        event = RuleExecutionEvent(
            rule_id=rule.id,
            entity_id=entity_id,
            execution_time=execution_time,
            matched=matched,
            actions_executed=actions_executed,
            error=error,
            context=context,
        )

        # 记录事件
        self.monitor.record_execution(event)

        return results

    def close(self) -> None:
        """关闭评估器"""
        self.executor.shutdown(wait=True)


class RulePatternLearner:
    """
    规则模式学习器

    使用机器学习技术学习规则模式和建议新规则。
    """

    def __init__(
        self,
        rule_engine: RuleEngine,
        monitor: RuleExecutionMonitor,
        min_confidence: float = 0.7,
        min_support: int = 10,
    ):
        """
        初始化规则模式学习器

        Args:
            rule_engine: 规则引擎
            monitor: 规则执行监控器
            min_confidence: 最小置信度
            min_support: 最小支持度
        """
        self.rule_engine = rule_engine
        self.monitor = monitor
        self.min_confidence = min_confidence
        self.min_support = min_support

        # 特征缓存
        self.entity_features = {}
        self.rule_features = {}
        self.last_update = datetime.now()
        self.update_interval = timedelta(hours=1)

    def extract_entity_features(self, entity_id: str) -> Dict[str, Any]:
        """
        提取实体特征

        Args:
            entity_id: 实体ID

        Returns:
            实体特征
        """
        # 检查缓存
        if entity_id in self.entity_features:
            return self.entity_features[entity_id]

        # 获取实体
        entity = None
        try:
            # 这里假设规则引擎有一个graph_query组件
            entity = self.rule_engine.graph_query.get_entity(entity_id)
        except Exception as e:
            logger.error(f"获取实体时出错 ({entity_id}): {e}")
            return {}

        if not entity:
            return {}

        # 提取特征
        features = {}

        # 实体类型
        features["entity_type"] = getattr(entity, "entity_type", "unknown").value

        # 实体属性
        if hasattr(entity, "properties"):
            for key, value in entity.properties.items():
                # 处理不同类型的属性
                if isinstance(value, (int, float, bool)):
                    features[f"property_{key}"] = value
                elif isinstance(value, str):
                    features[f"property_{key}_len"] = len(value)
                    # 尝试转换为数值
                    try:
                        features[f"property_{key}_num"] = float(value)
                    except (ValueError, TypeError):
                        pass

        # 实体关系统计
        if hasattr(self.rule_engine, "relation_manager"):
            try:
                # 获取关系
                in_relations = self.rule_engine.relation_manager.get_incoming_relations(entity_id)
                out_relations = self.rule_engine.relation_manager.get_outgoing_relations(entity_id)

                # 统计
                in_rel_types = Counter(r.relationship_type.value for r in in_relations)
                out_rel_types = Counter(r.relationship_type.value for r in out_relations)

                features["in_relation_count"] = len(in_relations)
                features["out_relation_count"] = len(out_relations)
                features["total_relation_count"] = len(in_relations) + len(out_relations)

                # 添加关系类型计数
                for rel_type, count in in_rel_types.items():
                    features[f"in_relation_{rel_type}_count"] = count

                for rel_type, count in out_rel_types.items():
                    features[f"out_relation_{rel_type}_count"] = count

            except Exception as e:
                logger.error(f"获取实体关系时出错 ({entity_id}): {e}")

        # 实体标签
        if hasattr(entity, "labels") and isinstance(entity.labels, (list, set)):
            features["label_count"] = len(entity.labels)
            for label in entity.labels:
                features[f"has_label_{label}"] = 1

        # 缓存特征
        self.entity_features[entity_id] = features

        return features

    def extract_rule_features(self, rule: Rule) -> Dict[str, Any]:
        """
        提取规则特征

        Args:
            rule: 规则

        Returns:
            规则特征
        """
        # 检查缓存
        if rule.id in self.rule_features:
            return self.rule_features[rule.id]

        # 提取特征
        features = {}

        # 基本信息
        features["rule_type"] = rule.rule_type.value
        features["priority"] = rule.priority
        features["confidence_factor"] = rule.confidence_factor
        features["condition_count"] = len(rule.conditions)
        features["action_count"] = len(rule.actions)

        # 条件类型统计
        condition_operators = Counter(cond.operator.value for cond in rule.conditions)
        for operator, count in condition_operators.items():
            features[f"condition_operator_{operator}_count"] = count

        # 条件字段
        condition_fields = set(cond.field for cond in rule.conditions)
        for field in condition_fields:
            features[f"has_condition_field_{field}"] = 1

        # 动作类型统计
        action_types = Counter(act.action_type.value for act in rule.actions)
        for action_type, count in action_types.items():
            features[f"action_type_{action_type}_count"] = count

        # 缓存特征
        self.rule_features[rule.id] = features

        return features

    def generate_rule_recommendations(
        self, entity_id: str, max_recommendations: int = 5
    ) -> List[Dict[str, Any]]:
        """
        生成规则建议

        Args:
            entity_id: 实体ID
            max_recommendations: 最大建议数量

        Returns:
            规则建议列表
        """
        # 检查是否需要更新特征缓存
        current_time = datetime.now()
        if current_time - self.last_update > self.update_interval:
            self.entity_features = {}
            self.rule_features = {}
            self.last_update = current_time

        # 获取实体特征
        entity_features = self.extract_entity_features(entity_id)

        if not entity_features:
            return []

        # 获取实体的规则执行历史
        entity_stats = self.monitor.get_entity_stats(entity_id)

        # 获取相似实体
        similar_entities = self._find_similar_entities(entity_id, entity_features)

        # 分析相似实体的规则匹配模式
        recommendations = self._analyze_similar_entity_patterns(entity_id, similar_entities)

        # 对建议进行排序
        sorted_recommendations = sorted(
            recommendations, key=lambda r: r["confidence"], reverse=True
        )

        # 限制数量
        return sorted_recommendations[:max_recommendations]

    def _find_similar_entities(
        self, entity_id: str, entity_features: Dict[str, Any]
    ) -> List[Tuple[str, float]]:
        """
        查找相似实体

        Args:
            entity_id: 实体ID
            entity_features: 实体特征

        Returns:
            相似实体ID及相似度列表
        """
        if not entity_features:
            return []

        # 获取所有实体统计
        all_entity_stats = self.monitor.get_entity_stats()

        # 计算相似度
        similarities = []

        for other_id, _ in all_entity_stats.items():
            if other_id == entity_id:
                continue

            # 获取其他实体的特征
            other_features = self.extract_entity_features(other_id)

            if not other_features:
                continue

            # 计算特征相似度
            similarity = self._calculate_similarity(entity_features, other_features)

            if similarity > 0.5:  # 相似度阈值
                similarities.append((other_id, similarity))

        # 排序并返回相似度最高的实体
        return sorted(similarities, key=lambda x: x[1], reverse=True)[:10]

    def _calculate_similarity(self, features1: Dict[str, Any], features2: Dict[str, Any]) -> float:
        """
        计算特征相似度

        Args:
            features1: 特征1
            features2: 特征2

        Returns:
            相似度
        """
        # 获取所有特征键
        all_keys = set(features1.keys()) | set(features2.keys())

        if not all_keys:
            return 0.0

        # 计算共同特征数
        common_keys = set(features1.keys()) & set(features2.keys())

        # Jaccard相似度
        key_similarity = len(common_keys) / len(all_keys)

        # 计算数值特征的相似度
        numeric_similarity = 0.0
        numeric_count = 0

        for key in common_keys:
            val1 = features1[key]
            val2 = features2[key]

            if isinstance(val1, (int, float)) and isinstance(val2, (int, float)):
                # 避免除以零
                max_val = max(abs(val1), abs(val2), 1.0)
                feature_sim = 1.0 - min(abs(val1 - val2) / max_val, 1.0)
                numeric_similarity += feature_sim
                numeric_count += 1

        # 计算最终相似度
        if numeric_count > 0:
            return 0.6 * key_similarity + 0.4 * (numeric_similarity / numeric_count)
        return key_similarity

    def _analyze_similar_entity_patterns(
        self, entity_id: str, similar_entities: List[Tuple[str, float]]
    ) -> List[Dict[str, Any]]:
        """
        分析相似实体的规则匹配模式

        Args:
            entity_id: 实体ID
            similar_entities: 相似实体ID及相似度列表

        Returns:
            规则建议列表
        """
        if not similar_entities:
            return []

        # 获取实体的规则匹配历史
        entity_stats = self.monitor.get_entity_stats(entity_id)
        entity_matched_rules = set(entity_stats.get("rule_matches", {}).keys())

        # 收集相似实体匹配的规则
        similar_entity_rules = {}

        for similar_id, similarity in similar_entities:
            # 获取相似实体的规则匹配
            similar_stats = self.monitor.get_entity_stats(similar_id)
            similar_matched_rules = similar_stats.get("rule_matches", {})

            # 收集规则
            for rule_id, match_count in similar_matched_rules.items():
                if rule_id in entity_matched_rules:
                    # 已经匹配过的规则跳过
                    continue

                if rule_id not in similar_entity_rules:
                    similar_entity_rules[rule_id] = {
                        "matches": 0,
                        "total_similarity": 0.0,
                        "entities": [],
                    }

                similar_entity_rules[rule_id]["matches"] += match_count
                similar_entity_rules[rule_id]["total_similarity"] += similarity
                similar_entity_rules[rule_id]["entities"].append(similar_id)

        # 筛选可能的规则建议
        recommendations = []

        for rule_id, stats in similar_entity_rules.items():
            # 检查支持度
            if stats["matches"] < self.min_support:
                continue

            # 获取规则
            rule = self.rule_engine.get_rule(rule_id)

            if not rule:
                continue

            # 计算置信度
            confidence = stats["total_similarity"] / len(stats["entities"])

            if confidence < self.min_confidence:
                continue

            # 检查规则是否适用于实体
            applicable, reason = self._check_rule_applicability(rule, entity_id)

            if not applicable:
                continue

            # 创建建议
            recommendation = {
                "rule_id": rule_id,
                "rule_name": rule.name,
                "rule_type": rule.rule_type.value,
                "confidence": confidence,
                "support": stats["matches"],
                "similar_entities": stats["entities"],
                "explanation": f"此规则适用于 {len(stats['entities'])} 个与当前实体相似的实体，匹配次数为 {stats['matches']}，置信度为 {confidence:.2f}",
            }

            recommendations.append(recommendation)

        return recommendations

    def _check_rule_applicability(self, rule: Rule, entity_id: str) -> Tuple[bool, str]:
        """
        检查规则是否适用于实体

        Args:
            rule: 规则
            entity_id: 实体ID

        Returns:
            是否适用及原因
        """
        # 这里简化实现，实际应用中可能需要更复杂的逻辑

        # 获取实体
        entity = None
        try:
            entity = self.rule_engine.graph_query.get_entity(entity_id)
        except Exception as e:
            return False, f"获取实体失败: {e}"

        if not entity:
            return False, "实体不存在"

        # 检查条件
        for condition in rule.conditions:
            # 检查字段是否存在
            if hasattr(entity, "properties") and condition.field in entity.properties:
                # 此处简化检查，实际应用中需要根据操作符进行完整检查
                continue
            else:
                # 如果字段不存在于属性中，可能是其他字段如entity_type等
                if condition.field == "entity_type" and hasattr(entity, "entity_type"):
                    continue
                return False, f"实体缺少条件字段: {condition.field}"

        return True, "规则适用于实体"

    def learn_from_execution_history(self) -> List[Dict[str, Any]]:
        """
        从执行历史学习规则模式

        Returns:
            学习到的模式列表
        """
        # 获取执行历史和统计
        executions = list(self.monitor.execution_history)

        if len(executions) < self.min_support * 2:
            return []

        # 统计规则执行的实体特征
        rule_entity_features = defaultdict(list)

        for event in executions:
            if not event.matched:
                continue

            # 获取实体特征
            entity_features = self.extract_entity_features(event.entity_id)

            if not entity_features:
                continue

            # 添加到规则的实体特征列表
            rule_entity_features[event.rule_id].append((event.entity_id, entity_features))

        # 学习规则的特征模式
        learned_patterns = []

        for rule_id, feature_list in rule_entity_features.items():
            if len(feature_list) < self.min_support:
                continue

            # 获取规则
            rule = self.rule_engine.get_rule(rule_id)

            if not rule:
                continue

            # 提取规则特征
            rule_features = self.extract_rule_features(rule)

            # 分析实体特征
            feature_patterns = self._extract_feature_patterns(feature_list)

            if not feature_patterns:
                continue

            # 创建学习到的模式
            pattern = {
                "rule_id": rule_id,
                "rule_name": rule.name,
                "rule_type": rule.rule_type.value,
                "entity_count": len(feature_list),
                "feature_patterns": feature_patterns,
                "confidence": sum(p["confidence"] for p in feature_patterns)
                / len(feature_patterns),
            }

            learned_patterns.append(pattern)

        return learned_patterns

    def _extract_feature_patterns(
        self, feature_list: List[Tuple[str, Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        """
        提取特征模式

        Args:
            feature_list: 实体ID和特征列表

        Returns:
            特征模式列表
        """
        if not feature_list:
            return []

        # 统计特征值分布
        feature_stats = {}

        for _, features in feature_list:
            for key, value in features.items():
                if key not in feature_stats:
                    feature_stats[key] = defaultdict(int)

                # 对于数值特征，简化为区间
                if isinstance(value, (int, float)):
                    # 简化为区间
                    if value < 0:
                        bucket = "negative"
                    elif value == 0:
                        bucket = "zero"
                    elif value < 10:
                        bucket = "small"
                    elif value < 100:
                        bucket = "medium"
                    else:
                        bucket = "large"

                    feature_stats[key][bucket] += 1
                else:
                    # 对于非数值特征，使用值本身
                    feature_stats[key][str(value)] += 1

        # 提取高置信度的特征模式
        patterns = []

        for key, value_stats in feature_stats.items():
            # 计算总数
            total = sum(value_stats.values())

            # 查找主要值
            for value, count in value_stats.items():
                confidence = count / total

                if confidence >= self.min_confidence:
                    patterns.append(
                        {
                            "feature": key,
                            "value": value,
                            "count": count,
                            "total": total,
                            "confidence": confidence,
                        }
                    )

        # 排序
        patterns.sort(key=lambda p: p["confidence"], reverse=True)

        return patterns


class AdvancedRuleEngine:
    """
    高级规则引擎

    扩展增强型规则引擎，提供规则集管理、执行监控、分布式评估和
    机器学习增强的能力。
    """

    def __init__(
        self,
        base_engine: EnhancedRuleEngine,
        relation_manager: RelationManager = None,
        graph_query: GraphQuery = None,
    ):
        """
        初始化高级规则引擎

        Args:
            base_engine: 增强型规则引擎
            relation_manager: 关系管理器
            graph_query: 图查询
        """
        self.base_engine = base_engine
        self.relation_manager = relation_manager or base_engine.relation_manager
        self.graph_query = graph_query or base_engine.graph_query

        # 创建组件
        self.rule_sets = {}  # ID -> 规则集
        self.monitor = RuleExecutionMonitor()
        self.evaluator = DistributedRuleEvaluator(base_engine.base_engine, self.monitor)
        self.learner = RulePatternLearner(base_engine.base_engine, self.monitor)

    def create_rule_set(self, rule_set_id: str, name: str, description: str = "") -> RuleSet:
        """
        创建规则集

        Args:
            rule_set_id: 规则集ID
            name: 规则集名称
            description: 规则集描述

        Returns:
            规则集
        """
        if rule_set_id in self.rule_sets:
            raise ValueError(f"规则集已存在: {rule_set_id}")

        # 创建规则集
        rule_set = RuleSet(rule_set_id, name, description)
        self.rule_sets[rule_set_id] = rule_set

        return rule_set

    def get_rule_set(self, rule_set_id: str) -> Optional[RuleSet]:
        """
        获取规则集

        Args:
            rule_set_id: 规则集ID

        Returns:
            规则集
        """
        return self.rule_sets.get(rule_set_id)

    def delete_rule_set(self, rule_set_id: str) -> bool:
        """
        删除规则集

        Args:
            rule_set_id: 规则集ID

        Returns:
            是否成功
        """
        if rule_set_id in self.rule_sets:
            del self.rule_sets[rule_set_id]
            return True
        return False

    def list_rule_sets(self) -> List[Dict[str, Any]]:
        """
        列出所有规则集

        Returns:
            规则集信息列表
        """
        return [
            {
                "rule_set_id": rule_set.rule_set_id,
                "name": rule_set.name,
                "description": rule_set.description,
                "active_version": rule_set.active_version,
                "version_count": len(rule_set.versions),
                "created_at": rule_set.created_at,
                "tags": rule_set.tags,
            }
            for rule_set in self.rule_sets.values()
        ]

    def apply_rule_set(
        self,
        rule_set_id: str,
        entity_id: str,
        version: Optional[str] = None,
        context: Dict[str, Any] = None,
    ) -> List[InferenceResult]:
        """
        应用规则集

        Args:
            rule_set_id: 规则集ID
            entity_id: 实体ID
            version: 版本号，如果未指定则使用活动版本
            context: 上下文信息

        Returns:
            推理结果列表
        """
        # 获取规则集
        rule_set = self.get_rule_set(rule_set_id)

        if not rule_set:
            logger.warning(f"规则集不存在: {rule_set_id}")
            return []

        # 获取规则
        rules = rule_set.get_rules(version)

        if not rules:
            logger.warning(f"规则集没有规则: {rule_set_id}")
            return []

        # 获取规则ID列表
        rule_ids = [rule.id for rule in rules]

        # 应用规则
        return self.evaluator.evaluate_rules_parallel(entity_id, rule_ids, context)

    def get_execution_stats(
        self, rule_id: Optional[str] = None, entity_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        获取执行统计信息

        Args:
            rule_id: 规则ID
            entity_id: 实体ID

        Returns:
            统计信息
        """
        if rule_id:
            return self.monitor.get_rule_stats(rule_id)

        if entity_id:
            return self.monitor.get_entity_stats(entity_id)

        return self.monitor.get_performance_summary()

    def get_rule_recommendations(
        self, entity_id: str, max_recommendations: int = 5
    ) -> List[Dict[str, Any]]:
        """
        获取规则建议

        Args:
            entity_id: 实体ID
            max_recommendations: 最大建议数量

        Returns:
            规则建议列表
        """
        return self.learner.generate_rule_recommendations(entity_id, max_recommendations)

    def discover_rule_patterns(self) -> List[Dict[str, Any]]:
        """
        发现规则模式

        从执行历史学习规则模式。

        Returns:
            规则模式列表
        """
        return self.learner.learn_from_execution_history()

    def evaluate_entity_batch(
        self,
        entity_ids: List[str],
        rule_ids: Optional[List[str]] = None,
        context: Dict[str, Any] = None,
    ) -> Dict[str, List[InferenceResult]]:
        """
        批量评估实体

        Args:
            entity_ids: 实体ID列表
            rule_ids: 规则ID列表
            context: 上下文信息

        Returns:
            实体ID到结果列表的映射
        """
        return self.evaluator.evaluate_rules_in_batches(entity_ids, rule_ids, context)

    def save_rule_sets(self, directory: str) -> int:
        """
        保存规则集

        Args:
            directory: 目录路径

        Returns:
            保存的规则集数量
        """
        # 确保目录存在
        os.makedirs(directory, exist_ok=True)

        # 保存规则集
        saved_count = 0

        for rule_set_id, rule_set in self.rule_sets.items():
            try:
                # 创建文件路径
                file_path = os.path.join(directory, f"{rule_set_id}.json")

                # 保存规则集元数据
                with open(file_path, "w", encoding="utf-8") as f:
                    json.dump(rule_set.to_dict(), f, ensure_ascii=False, indent=2)

                saved_count += 1

                # 为每个版本保存规则
                versions_dir = os.path.join(directory, rule_set_id)
                os.makedirs(versions_dir, exist_ok=True)

                for version, version_obj in rule_set.versions.items():
                    # 保存规则
                    rules_path = os.path.join(versions_dir, f"{version}.json")

                    # 将规则转换为可序列化格式
                    rules_data = [self._rule_to_dict(rule) for rule in version_obj.rules]

                    with open(rules_path, "w", encoding="utf-8") as f:
                        json.dump(rules_data, f, ensure_ascii=False, indent=2)

            except Exception as e:
                logger.error(f"保存规则集时出错 ({rule_set_id}): {e}")

        return saved_count

    def load_rule_sets(self, directory: str) -> int:
        """
        加载规则集

        Args:
            directory: 目录路径

        Returns:
            加载的规则集数量
        """
        if not os.path.isdir(directory):
            logger.warning(f"目录不存在: {directory}")
            return 0

        # 清除现有规则集
        self.rule_sets = {}

        # 加载规则集
        loaded_count = 0

        for filename in os.listdir(directory):
            if not filename.endswith(".json"):
                continue

            rule_set_id = filename[:-5]  # 移除 .json
            file_path = os.path.join(directory, filename)

            try:
                # 加载规则集元数据
                with open(file_path, encoding="utf-8") as f:
                    rule_set_data = json.load(f)

                # 创建规则集
                rule_set = RuleSet(
                    rule_set_id=rule_set_data["rule_set_id"],
                    name=rule_set_data["name"],
                    description=rule_set_data.get("description", ""),
                )

                rule_set.created_at = rule_set_data.get("created_at", datetime.now().isoformat())
                rule_set.active_version = rule_set_data.get("active_version")
                rule_set.tags = rule_set_data.get("tags", [])
                rule_set.metadata = rule_set_data.get("metadata", {})

                # 加载版本规则
                versions_dir = os.path.join(directory, rule_set_id)
                if os.path.isdir(versions_dir):
                    for version_filename in os.listdir(versions_dir):
                        if not version_filename.endswith(".json"):
                            continue

                        version = version_filename[:-5]  # 移除 .json
                        version_path = os.path.join(versions_dir, version_filename)

                        try:
                            # 加载规则
                            with open(version_path, encoding="utf-8") as f:
                                rules_data = json.load(f)

                            # 将规则数据转换为Rule对象
                            rules = [self._dict_to_rule(rule_data) for rule_data in rules_data]

                            # 获取版本信息
                            version_info = rule_set_data.get("versions", {}).get(version, {})

                            # 创建版本
                            rule_set.create_version(
                                rules=rules,
                                version=version,
                                description=version_info.get("description", ""),
                                created_by=version_info.get("created_by", "system"),
                            )

                            # 设置版本状态
                            if "status" in version_info:
                                rule_set.update_version_status(
                                    version=version, status=RuleSetStatus[version_info["status"]]
                                )

                            # 设置性能指标
                            if "performance_metrics" in version_info:
                                rule_set.add_performance_metrics(
                                    version=version, metrics=version_info["performance_metrics"]
                                )

                        except Exception as e:
                            logger.error(f"加载规则集版本时出错 ({rule_set_id}, {version}): {e}")

                # 添加规则集
                self.rule_sets[rule_set_id] = rule_set
                loaded_count += 1

            except Exception as e:
                logger.error(f"加载规则集时出错 ({rule_set_id}): {e}")

        return loaded_count

    def _rule_to_dict(self, rule: Rule) -> Dict[str, Any]:
        """
        将规则转换为字典

        Args:
            rule: 规则

        Returns:
            字典表示
        """
        # 转换条件
        conditions = []
        for cond in rule.conditions:
            conditions.append(
                {
                    "field": cond.field,
                    "operator": cond.operator.value,
                    "value": cond.value,
                    "description": cond.description,
                }
            )

        # 转换动作
        actions = []
        for act in rule.actions:
            actions.append(
                {
                    "action_type": act.action_type.value,
                    "parameters": act.parameters,
                    "description": act.description,
                }
            )

        # 转换规则
        return {
            "id": rule.id,
            "name": rule.name,
            "rule_type": rule.rule_type.value,
            "conditions": conditions,
            "actions": actions,
            "description": rule.description,
            "priority": rule.priority,
            "enabled": rule.enabled,
            "confidence_factor": rule.confidence_factor,
        }

    def _dict_to_rule(self, data: Dict[str, Any]) -> Rule:
        """
        将字典转换为规则

        Args:
            data: 字典数据

        Returns:
            规则
        """
        # 转换条件
        conditions = []
        for cond_data in data.get("conditions", []):
            conditions.append(
                RuleCondition(
                    field=cond_data["field"],
                    operator=RuleConditionOperator(cond_data["operator"]),
                    value=cond_data["value"],
                    description=cond_data.get("description", ""),
                )
            )

        # 转换动作
        actions = []
        for act_data in data.get("actions", []):
            actions.append(
                RuleAction(
                    action_type=RuleActionType(act_data["action_type"]),
                    parameters=act_data.get("parameters", {}),
                    description=act_data.get("description", ""),
                )
            )

        # 创建规则
        return Rule(
            id=data["id"],
            name=data["name"],
            rule_type=RuleType(data["rule_type"]),
            conditions=conditions,
            actions=actions,
            description=data.get("description", ""),
            priority=data.get("priority", 0),
            enabled=data.get("enabled", True),
            confidence_factor=data.get("confidence_factor", 0.9),
        )

    def enhance_rule_engine(self) -> None:
        """
        增强规则引擎

        向基础规则引擎添加高级功能，扩展其能力。
        """
        # 添加方法
        self.base_engine.create_rule_set = self.create_rule_set
        self.base_engine.get_rule_set = self.get_rule_set
        self.base_engine.delete_rule_set = self.delete_rule_set
        self.base_engine.list_rule_sets = self.list_rule_sets
        self.base_engine.apply_rule_set = self.apply_rule_set
        self.base_engine.get_execution_stats = self.get_execution_stats
        self.base_engine.get_rule_recommendations = self.get_rule_recommendations
        self.base_engine.discover_rule_patterns = self.discover_rule_patterns
        self.base_engine.evaluate_entity_batch = self.evaluate_entity_batch
        self.base_engine.save_rule_sets = self.save_rule_sets
        self.base_engine.load_rule_sets = self.load_rule_sets

        # 添加属性
        self.base_engine.rule_sets = self.rule_sets
        self.base_engine.monitor = self.monitor
        self.base_engine.evaluator = self.evaluator
        self.base_engine.learner = self.learner

        logger.info(
            "规则引擎高级增强完成，添加了规则集管理、执行监控、分布式评估和机器学习增强功能。"
        )

    def close(self) -> None:
        """关闭资源"""
        # 关闭评估器
        if hasattr(self, "evaluator"):
            self.evaluator.close()


def further_enhance_rule_engine(engine: EnhancedRuleEngine) -> EnhancedRuleEngine:
    """
    进一步增强规则引擎

    将高级功能添加到增强型规则引擎中。

    Args:
        engine: 增强型规则引擎

    Returns:
        进一步增强的规则引擎
    """
    # 创建高级规则引擎
    advanced_engine = AdvancedRuleEngine(engine)

    # 应用增强
    advanced_engine.enhance_rule_engine()

    return engine
