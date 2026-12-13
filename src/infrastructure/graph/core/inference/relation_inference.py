"""
关系推理引擎模块

为知识图谱提供高级的关系推理能力，支持传递关系推理、对称关系推理、反向关系推理等。
可以基于现有的关系图谱推断出潜在的新关系，丰富知识图谱的连接性。
"""

import json
import logging
import time
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..entity_model import Entity, EntityType
from ..graph_query import GraphQuery
from ..relation_manager import RelationManager, RelationQuery
from ..relation_model import Relationship, RelationType
from ..vector_storage import VectorStorageManager
from .models import (
    InferenceResult,  # canonical source, not the inference_engine re-export (breaks cycle, H2)
)


# 配置日志
logger = logging.getLogger(__name__)


class RelationRule:
    """关系规则类"""

    def __init__(
        self,
        name: str,
        description: str,
        pattern: List[Dict[str, Any]],
        outcome: Dict[str, Any],
        confidence: float = 0.8,
    ):
        """
        初始化关系规则

        Args:
            name: 规则名称
            description: 规则描述
            pattern: 关系模式
            outcome: 推导结果
            confidence: 规则置信度
        """
        self.name = name
        self.description = description
        self.pattern = pattern
        self.outcome = outcome
        self.confidence = confidence

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        return {
            "name": self.name,
            "description": self.description,
            "pattern": self.pattern,
            "outcome": self.outcome,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RelationRule":
        """
        从字典创建关系规则

        Args:
            data: 字典数据

        Returns:
            关系规则
        """
        return cls(
            name=data.get("name", ""),
            description=data.get("description", ""),
            pattern=data.get("pattern", []),
            outcome=data.get("outcome", {}),
            confidence=data.get("confidence", 0.8),
        )


class RelationInferenceEngine:
    """
    关系推理引擎

    基于已有关系推断新的关系，支持传递关系、对称关系、逆关系等多种推理模式。
    """

    def __init__(
        self,
        relation_manager: Optional[RelationManager] = None,
        graph_query: Optional[GraphQuery] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化关系推理引擎

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            config: 配置参数
        """
        # 初始化组件
        self.relation_manager = relation_manager or RelationManager()
        self.graph_query = graph_query
        self.config = config or {}

        # 初始化规则库
        self.rules = self._init_default_rules()

        # 初始化统计信息
        self.stats = {
            "inferences_count": 0,
            "successful_inferences": 0,
            "unsuccessful_inferences": 0,
            "avg_confidence": 0.0,
            "rule_usage": {},
            "total_processing_time": 0.0,
        }

        logger.info("关系推理引擎初始化完成")

    def _init_default_rules(self) -> Dict[str, RelationRule]:
        """
        初始化默认规则

        Returns:
            规则字典
        """
        # 创建默认规则
        rules = {}

        # 传递规则
        transitive_rule = RelationRule(
            name="transitive_relation",
            description="如果A与B有关系R，B与C有关系R，则A与C有关系R（关系的传递性）",
            pattern=[
                {"source": "A", "relation": "R", "target": "B"},
                {"source": "B", "relation": "R", "target": "C"},
            ],
            outcome={"source": "A", "relation": "R", "target": "C"},
            confidence=0.7,
        )
        rules[transitive_rule.name] = transitive_rule

        # 对称规则
        symmetric_rule = RelationRule(
            name="symmetric_relation",
            description="如果A与B有关系R，则B与A有关系R（关系的对称性）",
            pattern=[{"source": "A", "relation": "R", "target": "B"}],
            outcome={"source": "B", "relation": "R", "target": "A"},
            confidence=0.9,
        )
        rules[symmetric_rule.name] = symmetric_rule

        # 复合规则
        composition_rule = RelationRule(
            name="relation_composition",
            description="如果A与B有关系R1，B与C有关系R2，则A与C有关系R3（关系的组合）",
            pattern=[
                {"source": "A", "relation": "R1", "target": "B"},
                {"source": "B", "relation": "R2", "target": "C"},
            ],
            outcome={"source": "A", "relation": "R3", "target": "C"},
            confidence=0.6,
        )
        rules[composition_rule.name] = composition_rule

        # 反向规则
        inverse_rule = RelationRule(
            name="inverse_relation",
            description="如果A与B有关系R1，则B与A有关系R2（关系的逆关系）",
            pattern=[{"source": "A", "relation": "R1", "target": "B"}],
            outcome={"source": "B", "relation": "R2", "target": "A"},
            confidence=0.95,
        )
        rules[inverse_rule.name] = inverse_rule

        # 子关系规则
        subrelation_rule = RelationRule(
            name="subrelation_rule",
            description="如果A与B有关系R1，并且R1是R2的子关系，则A与B有关系R2（关系的子关系）",
            pattern=[{"source": "A", "relation": "R1", "target": "B"}],
            outcome={"source": "A", "relation": "R2", "target": "B"},
            confidence=0.85,
        )
        rules[subrelation_rule.name] = subrelation_rule

        return rules

    def add_rule(self, rule: RelationRule) -> bool:
        """
        添加规则

        Args:
            rule: 关系规则

        Returns:
            是否成功添加
        """
        if rule.name in self.rules:
            logger.warning(f"规则 '{rule.name}' 已存在，将被覆盖")

        self.rules[rule.name] = rule
        logger.info(f"已添加规则: {rule.name}")
        return True

    def remove_rule(self, rule_name: str) -> bool:
        """
        删除规则

        Args:
            rule_name: 规则名称

        Returns:
            是否成功删除
        """
        if rule_name in self.rules:
            del self.rules[rule_name]
            logger.info(f"已删除规则: {rule_name}")
            return True
        logger.warning(f"规则 '{rule_name}' 不存在")
        return False

    def get_rules(self) -> Dict[str, RelationRule]:
        """
        获取所有规则

        Returns:
            规则字典
        """
        return self.rules

    def infer_new_relations(
        self,
        source_id: Optional[str] = None,
        max_depth: int = 2,
        min_confidence: float = 0.6,
        use_cache: bool = True,
        max_iterations: int = 3,
        enable_extended_inference: bool = False,
    ) -> List[InferenceResult]:
        """
        推理新的关系

        基于现有知识图谱推断可能存在的新关系。

        Args:
            source_id: 源实体ID，为None时对所有实体进行推理
            max_depth: 最大推理深度
            min_confidence: 最小置信度
            use_cache: 是否使用缓存结果
            max_iterations: 最大迭代次数，用于控制递归推理深度
            enable_extended_inference: 是否启用扩展推理（包括更复杂的推理模式）

        Returns:
            推理结果列表
        """
        start_time = time.time()
        results = []

        # 生成缓存键
        cache_key = None
        if source_id and use_cache:
            # 扩展缓存键以包含附加参数
            cache_key = (
                f"relation_inference_{source_id}_{max_depth}_{min_confidence}"
                f"_{max_iterations}_{enable_extended_inference}"
            )

            # 检查缓存
            if hasattr(self, "_result_cache") and cache_key in self._result_cache:
                cache_hit_time = time.time() - start_time
                logger.info(f"缓存命中: {cache_key}，获取时间: {cache_hit_time:.4f}秒")
                return self._result_cache[cache_key]

        try:
            # 性能指标收集
            entity_count = 0
            relation_count = 0
            inference_time = 0

            # 如果指定了源实体，只对该实体进行推理
            if source_id:
                # 获取实体邻域，使用性能优化的方法
                neighborhood = None
                subgraph_start_time = time.time()

                if self.graph_query:
                    # 使用图查询，通常比直接查询更高效
                    neighborhood = self.graph_query.explore_subgraph(
                        source_id,
                        max_depth,
                        relationship_types=self.config.get("relevant_relation_types", None),
                    )

                subgraph_time = time.time() - subgraph_start_time
                logger.debug(f"获取子图耗时: {subgraph_time:.4f}秒")

                # 如果无法获取邻域，使用关系管理器直接查询
                if not neighborhood:
                    direct_query_start = time.time()

                    # 获取与实体相关的关系
                    relations = self.relation_manager.get_entity_relations(
                        source_id, direction="both"
                    )

                    # 获取相关实体ID
                    entity_ids = {source_id}
                    for relation in relations:
                        entity_ids.add(relation.source_id)
                        entity_ids.add(relation.target_id)

                    # 如果深度大于1，继续展开
                    current_depth = 1
                    current_entities = entity_ids.copy()

                    # 使用广度优先搜索展开图
                    while current_depth < max_depth:
                        next_entities = set()

                        # 批量获取关系以提高性能
                        batch_size = 100
                        for i in range(0, len(current_entities), batch_size):
                            batch = list(current_entities)[i : i + batch_size]
                            for entity_id in batch:
                                rel = self.relation_manager.get_entity_relations(
                                    entity_id, direction="both"
                                )
                                for r in rel:
                                    entity_ids.add(r.source_id)
                                    entity_ids.add(r.target_id)
                                    next_entities.add(r.source_id)
                                    next_entities.add(r.target_id)

                        # 过滤掉已处理的实体
                        current_entities = next_entities - entity_ids
                        entity_ids.update(next_entities)
                        current_depth += 1

                        # 如果没有更多实体或超过实体数量限制，退出循环
                        if not current_entities or len(entity_ids) > self.config.get(
                            "max_entities", 1000
                        ):
                            break

                    # 获取所有相关关系，使用批处理提高性能
                    all_relations = []

                    # 优化：分批次获取关系以提高性能
                    entity_list = list(entity_ids)
                    for i in range(0, len(entity_list), batch_size):
                        batch = entity_list[i : i + batch_size]
                        for entity_id in batch:
                            rels = self.relation_manager.get_entity_relations(
                                entity_id, direction="both"
                            )
                            all_relations.extend(rels)

                    # 去重，使用字典提高性能
                    relation_dict = {rel.id: rel for rel in all_relations}
                    relations = list(relation_dict.values())

                    entity_count = len(entity_ids)
                    relation_count = len(relations)
                    direct_query_time = time.time() - direct_query_start

                    logger.debug(
                        f"直接查询获取到 {entity_count} 个实体和 {relation_count} 个关系，耗时: {direct_query_time:.4f}秒"
                    )

                else:
                    # 使用图查询返回的邻域
                    relations = []

                    # 使用列表推导式和异常处理提高代码健壮性和性能
                    try:
                        relations = [
                            Relationship(
                                id=edge.get("id", ""),
                                source_id=edge.get("source", ""),
                                target_id=edge.get("target", ""),
                                relationship_type=RelationType.from_string(
                                    edge.get("type", "unknown")
                                ),
                                properties=edge.get("properties", {}),
                            )
                            for edge in neighborhood.get("edges", [])
                            if all(key in edge for key in ["id", "source", "target", "type"])
                        ]
                    except Exception as edge_error:
                        logger.error(f"处理邻域边时出错: {edge_error}")

                    entity_count = len(neighborhood.get("nodes", []))
                    relation_count = len(relations)

                    logger.debug(
                        f"图查询获取到邻域，包含 {entity_count} 个节点和 {relation_count} 个关系"
                    )

                # 索引关系以提高查找效率
                relation_index = self._build_relation_index(relations)

                # 应用推理规则
                inference_start = time.time()
                inference_results = self._apply_rules_to_relations(
                    relations, min_confidence, relation_index=relation_index
                )
                results.extend(inference_results)

                # 多级递归推理 (基于刚推理出的关系继续推理)
                if enable_extended_inference and max_iterations > 1:
                    accumulated_results = inference_results.copy()
                    current_iteration = 1

                    # 多级推理循环
                    while current_iteration < max_iterations and accumulated_results:
                        # 从最近推理结果创建新关系对象
                        new_relations = self._create_relationships_from_results(accumulated_results)

                        if not new_relations:
                            break

                        # 合并已有关系和新推理的关系
                        combined_relations = relations + new_relations

                        # 更新关系索引
                        combined_index = self._build_relation_index(combined_relations)

                        # 应用递归级别的置信度衰减
                        iteration_min_confidence = min_confidence * self.config.get(
                            f"iteration_{current_iteration}_confidence_decay",
                            0.9**current_iteration,  # 默认每级衰减为0.9的幂
                        )

                        # 进行下一级推理
                        next_results = self._apply_rules_to_relations(
                            combined_relations,
                            iteration_min_confidence,
                            second_order=True,
                            iteration_level=current_iteration + 1,
                            relation_index=combined_index,
                        )

                        # 过滤掉重复结果
                        existing_conclusions = {
                            self._get_conclusion_key(r.conclusion) for r in results
                        }
                        unique_new_results = [
                            r
                            for r in next_results
                            if self._get_conclusion_key(r.conclusion) not in existing_conclusions
                        ]

                        # 添加唯一结果到最终结果集
                        results.extend(unique_new_results)

                        # 更新下一轮迭代的种子结果集
                        accumulated_results = unique_new_results

                        logger.debug(
                            f"第 {current_iteration + 1} 级推理产生了 {len(unique_new_results)} 个额外结果"
                        )
                        current_iteration += 1

                # 简单二阶推理 (保持向后兼容性)
                elif self.config.get("enable_second_order_inference", False) and results:
                    # 从新推理的结果中获取关系
                    new_relations = self._create_relationships_from_results(results)

                    # 结合已有关系和新推理的关系
                    if new_relations:
                        combined_relations = relations + new_relations

                        # 更新关系索引以提高性能
                        combined_index = self._build_relation_index(combined_relations)

                        # 进行二阶推理
                        second_order_results = self._apply_rules_to_relations(
                            combined_relations,
                            min_confidence * self.config.get("second_order_confidence_decay", 0.9),
                            second_order=True,
                            relation_index=combined_index,
                        )

                        # 过滤掉重复结果
                        existing_conclusions = {
                            self._get_conclusion_key(r.conclusion) for r in results
                        }
                        unique_second_order = [
                            r
                            for r in second_order_results
                            if self._get_conclusion_key(r.conclusion) not in existing_conclusions
                        ]

                        results.extend(unique_second_order)
                        logger.debug(f"二阶推理产生了 {len(unique_second_order)} 个额外结果")

                inference_time = time.time() - inference_start
                logger.debug(f"推理执行耗时: {inference_time:.4f}秒")

            else:
                # 对所有实体进行推理（分批处理以避免内存问题）
                entity_batches = self._get_entity_batches(
                    batch_size=self.config.get("batch_size", 100)
                )

                total_entities = sum(len(batch) for batch in entity_batches)
                logger.info(
                    f"开始为 {total_entities} 个实体进行推理，分为 {len(entity_batches)} 批"
                )

                # 对于大量实体，使用更高效的批处理策略
                for batch_idx, batch in enumerate(entity_batches):
                    batch_start_time = time.time()
                    batch_results = []

                    # 根据配置选择并行或顺序处理
                    if self.config.get("enable_parallel_processing", False) and len(batch) > 1:
                        # 并行处理（在实际环境中实现）
                        # 这里仅为注释，实际实现需要根据环境支持
                        # batch_results = run_parallel(
                        #     self.infer_new_relations,
                        #     [(entity_id, max_depth, min_confidence, use_cache) for entity_id in batch]
                        # )
                        # 顺序处理，直到并行能力完成实现
                        for entity_id in batch:
                            entity_results = self.infer_new_relations(
                                source_id=entity_id,
                                max_depth=max_depth,
                                min_confidence=min_confidence,
                                use_cache=use_cache,
                                max_iterations=max_iterations,
                                enable_extended_inference=enable_extended_inference,
                            )
                            batch_results.extend(entity_results)
                    else:
                        # 顺序处理
                        for entity_id in batch:
                            entity_results = self.infer_new_relations(
                                source_id=entity_id,
                                max_depth=max_depth,
                                min_confidence=min_confidence,
                                use_cache=use_cache,
                                max_iterations=max_iterations,
                                enable_extended_inference=enable_extended_inference,
                            )
                            batch_results.extend(entity_results)

                    results.extend(batch_results)
                    batch_time = time.time() - batch_start_time
                    logger.info(
                        f"批次 {batch_idx + 1}/{len(entity_batches)} 完成，生成了 {len(batch_results)} 个结果，耗时 {batch_time:.2f} 秒"
                    )

            # 结果排序和去重 - 确保最高置信度的结果排在前面
            if len(results) > 1:
                # 首先创建唯一键索引
                unique_conclusions = {}
                for result in results:
                    key = self._get_conclusion_key(result.conclusion)
                    # 如果是新结果或者置信度更高，则更新
                    if (
                        key not in unique_conclusions
                        or result.confidence > unique_conclusions[key].confidence
                    ):
                        unique_conclusions[key] = result

                # 转换回列表并按置信度排序
                results = list(unique_conclusions.values())
                results.sort(key=lambda r: r.confidence, reverse=True)

            # 更新统计信息
            self.stats["inferences_count"] += len(results)
            self.stats["successful_inferences"] += len(
                [r for r in results if r.confidence >= min_confidence]
            )
            self.stats["unsuccessful_inferences"] += len(
                [r for r in results if r.confidence < min_confidence]
            )

            # 计算平均置信度
            if results:
                avg_confidence = sum(r.confidence for r in results) / len(results)
                self.stats["avg_confidence"] = (
                    self.stats["avg_confidence"] * (self.stats["inferences_count"] - len(results))
                    + avg_confidence * len(results)
                ) / self.stats["inferences_count"]

            # 添加详细性能统计
            if source_id:
                # 仅在单实体推理时更新性能统计
                if "performance_metrics" not in self.stats:
                    self.stats["performance_metrics"] = {}

                perf_metrics = self.stats["performance_metrics"]
                if "entity_relation_ratio" not in perf_metrics:
                    perf_metrics["entity_relation_ratio"] = []
                if "inference_efficiency" not in perf_metrics:
                    perf_metrics["inference_efficiency"] = []
                if "result_confidence_distribution" not in perf_metrics:
                    perf_metrics["result_confidence_distribution"] = {
                        "high": 0,  # >0.8
                        "medium": 0,  # 0.6-0.8
                        "low": 0,  # <0.6
                    }

                # 更新性能指标
                if entity_count > 0:
                    perf_metrics["entity_relation_ratio"].append(relation_count / entity_count)

                if relation_count > 0 and inference_time > 0:
                    perf_metrics["inference_efficiency"].append(relation_count / inference_time)

                # 更新置信度分布
                for result in results:
                    if result.confidence > 0.8:
                        perf_metrics["result_confidence_distribution"]["high"] += 1
                    elif result.confidence >= 0.6:
                        perf_metrics["result_confidence_distribution"]["medium"] += 1
                    else:
                        perf_metrics["result_confidence_distribution"]["low"] += 1

            # 更新处理时间
            processing_time = time.time() - start_time
            self.stats["total_processing_time"] += processing_time

            # 缓存结果
            if cache_key:
                if not hasattr(self, "_result_cache"):
                    self._result_cache = {}

                # 缓存大小限制与管理
                if hasattr(self, "_cache_size_limit") and self._cache_size_limit > 0:
                    if len(self._result_cache) >= self._cache_size_limit:
                        # 使用LRU策略，删除最老的条目
                        if not hasattr(self, "_cache_access_times"):
                            self._cache_access_times = {}

                        oldest_key = min(self._cache_access_times.items(), key=lambda x: x[1])[0]
                        del self._result_cache[oldest_key]
                        del self._cache_access_times[oldest_key]

                # 缓存结果并记录访问时间
                self._result_cache[cache_key] = results
                if hasattr(self, "_cache_access_times"):
                    self._cache_access_times[cache_key] = time.time()

            # 计算性能指标
            result_count = len(results)
            if relation_count > 0:
                inference_ratio = result_count / relation_count
            else:
                inference_ratio = 0

            logger.info(
                f"推理完成: {result_count} 个结果, "
                f"基于 {relation_count} 个关系, "
                f"推理比率: {inference_ratio:.2f}, "
                f"耗时: {processing_time:.2f}秒"
            )

            return results

        except Exception as e:
            logger.error(f"推理新关系时出错: {e!s}")
            import traceback

            logger.debug(f"详细错误: {traceback.format_exc()}")

            # 更新处理时间
            processing_time = time.time() - start_time
            self.stats["total_processing_time"] += processing_time

            return results

    def _create_relationships_from_results(
        self, results: List[InferenceResult]
    ) -> List[Relationship]:
        """从推理结果创建关系对象列表"""
        new_relations = []
        for result in results:
            if isinstance(result.conclusion, dict):
                try:
                    # 创建新关系
                    new_relation = Relationship(
                        id=str(uuid.uuid4()),
                        source_id=result.conclusion.get("source_id", ""),
                        target_id=result.conclusion.get("target_id", ""),
                        relationship_type=RelationType.from_string(
                            result.conclusion.get("relationship_type", "unknown")
                        ),
                        properties={
                            "inferred": True,
                            "confidence": result.confidence,
                            "inference_type": result.inference_type,
                            "explanation": result.explanation[:200] if result.explanation else "",
                        },
                    )
                    # 验证关系数据有效性
                    if (
                        new_relation.source_id
                        and new_relation.target_id
                        and new_relation.source_id != new_relation.target_id
                    ):
                        new_relations.append(new_relation)
                except Exception as e:
                    logger.warning(f"从推理结果创建关系时出错: {e}")
        return new_relations

    def _build_relation_index(self, relations: List[Relationship]) -> Dict[str, List[Relationship]]:
        """构建关系类型索引，以提高查找效率"""
        index = {}
        for rel in relations:
            rel_type = rel.relationship_type.value
            if rel_type not in index:
                index[rel_type] = []
            index[rel_type].append(rel)
        return index

    def _get_conclusion_key(self, conclusion: Any) -> Any:
        """生成结论的唯一键，用于去重"""
        if isinstance(conclusion, dict):
            source_id = conclusion.get("source_id", "")
            target_id = conclusion.get("target_id", "")
            rel_type = conclusion.get("relationship_type", "")
            return f"{source_id}|{rel_type}|{target_id}"
        return str(conclusion)

    def _get_entity_batches(self, batch_size: int = 100) -> List[List[str]]:
        """
        获取实体批次

        Args:
            batch_size: 批次大小

        Returns:
            实体ID批次列表
        """
        # 获取所有实体ID
        entity_ids = set()

        # 从关系管理器获取所有实体ID
        for source_id in self.relation_manager.source_index:
            entity_ids.add(source_id)

        for target_id in self.relation_manager.target_index:
            entity_ids.add(target_id)

        # 分批
        entity_list = list(entity_ids)
        batches = []

        for i in range(0, len(entity_list), batch_size):
            batch = entity_list[i : i + batch_size]
            batches.append(batch)

        return batches

    def _apply_rules_to_relations(
        self,
        relationships: List[Relationship],
        min_confidence: float,
        second_order: bool = False,
        iteration_level: int = 1,
        relation_index: Dict[str, List[Relationship]] = None,
    ) -> List[InferenceResult]:
        """
        应用规则到关系

        Args:
            relationships: 关系列表
            min_confidence: 最小置信度
            second_order: 是否为二阶推理
            iteration_level: 推理迭代级别，用于多级递归推理
            relation_index: 已经构建好的关系索引，用于提高性能

        Returns:
            推理结果列表
        """
        results = []
        start_time = time.time()

        # 按关系类型索引关系，如果没有提供现成的索引
        relation_type_index = relation_index or self._build_relation_index(relationships)

        # 获取启用的规则类型
        enabled_rules = self.config.get(
            "enabled_rules", ["transitive", "symmetric", "composition", "inverse", "subrelation"]
        )

        # 应用各种规则
        rule_timings = {}
        rule_counts = {}

        # 记录规则应用前的结果数量，用于统计
        initial_result_count = len(results)

        # 应用传递规则
        if "transitive" in enabled_rules:
            rule_start = time.time()
            transitive_results = self._apply_transitive_rule(
                relation_type_index, min_confidence, second_order, iteration_level
            )
            results.extend(transitive_results)
            rule_timings["transitive"] = time.time() - rule_start
            rule_counts["transitive"] = len(transitive_results)

        # 应用对称规则
        if "symmetric" in enabled_rules:
            rule_start = time.time()
            symmetric_results = self._apply_symmetric_rule(
                relation_type_index, min_confidence, second_order, iteration_level
            )
            results.extend(symmetric_results)
            rule_timings["symmetric"] = time.time() - rule_start
            rule_counts["symmetric"] = len(symmetric_results)

        # 应用复合规则
        if "composition" in enabled_rules:
            rule_start = time.time()
            composition_results = self._apply_composition_rule(
                relation_type_index, min_confidence, second_order, iteration_level
            )
            results.extend(composition_results)
            rule_timings["composition"] = time.time() - rule_start
            rule_counts["composition"] = len(composition_results)

        # 应用反向规则
        if "inverse" in enabled_rules:
            rule_start = time.time()
            inverse_results = self._apply_inverse_rule(
                relation_type_index, min_confidence, second_order, iteration_level
            )
            results.extend(inverse_results)
            rule_timings["inverse"] = time.time() - rule_start
            rule_counts["inverse"] = len(inverse_results)

        # 应用子关系规则
        if "subrelation" in enabled_rules:
            rule_start = time.time()
            subrelation_results = self._apply_subrelation_rule(
                relation_type_index, min_confidence, second_order, iteration_level
            )
            results.extend(subrelation_results)
            rule_timings["subrelation"] = time.time() - rule_start
            rule_counts["subrelation"] = len(subrelation_results)

        # 应用推理后处理
        post_process_start = time.time()

        # 去重处理
        if len(results) > 0:
            # 使用字典进行去重，保留置信度最高的结果
            unique_results = {}
            for result in results:
                key = self._get_conclusion_key(result.conclusion)
                if key not in unique_results or result.confidence > unique_results[key].confidence:
                    unique_results[key] = result

            # 重新构建结果列表
            results = list(unique_results.values())

            # 按置信度排序
            results.sort(key=lambda r: r.confidence, reverse=True)

        # 如果配置了使用不确定性处理，处理每个结果的不确定性
        if self.config.get("use_uncertainty_handling", False):
            self._process_uncertainty(results)

        post_process_time = time.time() - post_process_start
        total_time = time.time() - start_time

        # 记录本轮规则应用产生的结果数量和性能指标
        generated_results = len(results)
        rules_applied = len([rule for rule in rule_counts.values() if rule > 0])

        # 添加规则执行统计
        if "rule_execution_stats" not in self.stats:
            self.stats["rule_execution_stats"] = {
                "rule_timings": {},
                "rule_counts": {},
                "executions": 0,
                "total_processing_time": 0,
                "avg_results_per_execution": 0,
            }

        rule_stats = self.stats["rule_execution_stats"]

        # 更新规则执行统计
        for rule in rule_timings:
            if rule not in rule_stats["rule_timings"]:
                rule_stats["rule_timings"][rule] = []
                rule_stats["rule_counts"][rule] = []

            rule_stats["rule_timings"][rule].append(rule_timings[rule])
            rule_stats["rule_counts"][rule].append(rule_counts.get(rule, 0))

        rule_stats["executions"] += 1
        rule_stats["total_processing_time"] += total_time

        total_results = sum(rule_counts.values())
        rule_stats["avg_results_per_execution"] = (
            rule_stats["avg_results_per_execution"] * (rule_stats["executions"] - 1) + total_results
        ) / rule_stats["executions"]

        # 创建性能日志信息
        log_msg = f"{'二阶' if second_order else '一阶'}推理(迭代{iteration_level}): 应用了{rules_applied}种规则, 生成{generated_results}个结果, 耗时{total_time:.3f}秒"
        if generated_results > 0:
            # 添加各规则性能细节
            log_msg += " ["
            for rule, count in sorted(rule_counts.items(), key=lambda x: x[1], reverse=True):
                if count > 0:
                    log_msg += f"{rule}:{count}个({rule_timings[rule]:.3f}秒), "
            log_msg = log_msg.rstrip(", ") + "]"

        # 根据迭代级别和结果数量决定日志级别
        if second_order or iteration_level > 1:
            logger.debug(log_msg)
        else:
            logger.info(log_msg)

        return results

    def _apply_transitive_rule(
        self,
        relation_type_index: Dict[str, List[Relationship]],
        min_confidence: float,
        second_order: bool = False,
        iteration_level: int = 1,
    ) -> List[InferenceResult]:
        """
        应用传递规则

        如果A与B有关系R，B与C有关系R，则A与C有关系R。
        例如：如果A包含B，B包含C，则A包含C。

        Args:
            relation_type_index: 按关系类型索引的关系字典
            min_confidence: 最小置信度
            second_order: 是否为二阶推理
            iteration_level: 推理迭代级别

        Returns:
            推理结果列表
        """
        results = []
        start_rule_time = time.time()

        # 获取传递规则
        transitive_rule = self.rules.get("transitive_relation")
        if not transitive_rule:
            return results

        # 更新规则使用次数
        self.stats["rule_usage"][transitive_rule.name] = (
            self.stats["rule_usage"].get(transitive_rule.name, 0) + 1
        )

        # 需要允许传递推理的关系类型
        transitive_relation_types = self.config.get("transitive_relation_types", [])

        # 传递规则的可配置置信度衰减因子
        base_confidence_decay = self.config.get("transitive_confidence_decay", 0.9)

        # 根据迭代级别和二阶推理状态调整置信度
        confidence_decay = base_confidence_decay
        if second_order:
            confidence_decay *= self.config.get("second_order_decay", 0.8)
        if iteration_level > 1:
            # 每级迭代应用额外衰减
            confidence_decay *= self.config.get(
                f"iteration_{iteration_level}_decay", 0.9 ** (iteration_level - 1)
            )

        # 处理的关系计数
        processed_relations = 0
        result_count = 0

        # 对每个关系类型应用传递规则
        for rel_type in relation_type_index:
            # 检查是否允许传递推理
            if transitive_relation_types and rel_type not in transitive_relation_types:
                continue

            relations = relation_type_index[rel_type]
            processed_relations += len(relations)

            # 建立高效索引结构
            # 源实体到目标实体的映射
            source_to_targets = {}
            # 目标实体到源实体的映射（用于快速反向查找）
            target_to_sources = {}
            # 已存在关系的集合，用于快速查找
            existing_relations = set()

            # 构建索引
            for rel in relations:
                # 记录直接关系
                existing_relations.add((rel.source_id, rel.target_id))

                # 构建正向索引
                if rel.source_id not in source_to_targets:
                    source_to_targets[rel.source_id] = {}
                source_to_targets[rel.source_id][rel.target_id] = rel

                # 构建反向索引
                if rel.target_id not in target_to_sources:
                    target_to_sources[rel.target_id] = {}
                target_to_sources[rel.target_id][rel.source_id] = rel

            # 采用批量处理和优化的实现
            batch_start = time.time()
            batch_results = []

            # 应用传递规则: A→B, B→C ⟹ A→C
            for source_id, targets_dict in source_to_targets.items():
                for middle_id, rel1 in targets_dict.items():
                    # 检查中间节点是否有其他关系
                    if middle_id in source_to_targets:
                        for target_id, rel2 in source_to_targets[middle_id].items():
                            # 排除已存在的关系和自引用
                            if (
                                source_id,
                                target_id,
                            ) in existing_relations or source_id == target_id:
                                continue

                            # 创建新关系
                            new_relation = {
                                "source_id": source_id,
                                "target_id": target_id,
                                "relationship_type": rel_type,
                            }

                            # 计算置信度，应用衰减因子
                            base_confidence = transitive_rule.confidence
                            rel1_confidence = (
                                rel1.properties.get("confidence", 1.0)
                                if hasattr(rel1, "properties")
                                else 1.0
                            )
                            rel2_confidence = (
                                rel2.properties.get("confidence", 1.0)
                                if hasattr(rel2, "properties")
                                else 1.0
                            )

                            # 应用重要的置信度调整逻辑：
                            # 1. 使用最小值作为基准，确保链式推理的可靠性
                            # 2. 应用衰减因子，避免长链传递中置信度虚高
                            # 3. 根据推理阶段调整置信度
                            confidence_base = min(rel1_confidence, rel2_confidence)

                            # 针对路径长度的衰减调整
                            path_decay = self.config.get("path_length_decay", 0.95)

                            # 最终置信度计算
                            adjusted_confidence = (
                                base_confidence * confidence_decay * confidence_base * path_decay
                            )

                            # 创建证据列表
                            evidence = [
                                {
                                    "id": rel1.id,
                                    "type": "relation",
                                    "source_id": rel1.source_id,
                                    "target_id": rel1.target_id,
                                    "relationship_type": rel1.relationship_type.value,
                                },
                                {
                                    "id": rel2.id,
                                    "type": "relation",
                                    "source_id": rel2.source_id,
                                    "target_id": rel2.target_id,
                                    "relationship_type": rel2.relationship_type.value,
                                },
                            ]

                            # 添加详细解释
                            details = (
                                f"实体 {source_id} 通过{rel_type}关系连接到 {middle_id}，"
                                f"实体 {middle_id} 通过{rel_type}关系连接到 {target_id}，"
                                f"因此可以推断 {source_id} 通过{rel_type}关系连接到 {target_id}。"
                                f"置信度计算: 基础({base_confidence:.2f}) × "
                                f"衰减({confidence_decay:.2f}) × "
                                f"关系置信度({confidence_base:.2f}) × "
                                f"路径衰减({path_decay:.2f}) = {adjusted_confidence:.2f}"
                            )

                            result = InferenceResult(
                                conclusion=new_relation,
                                confidence=adjusted_confidence,
                                evidence=evidence,
                                explanation=f"根据传递规则，如果A与B有关系'{rel_type}'，且B与C有关系'{rel_type}'，则A与C有关系'{rel_type}'。{details}",
                                inference_type="transitive_relation",
                            )

                            # 检查置信度是否满足最低要求
                            if result.confidence >= min_confidence:
                                batch_results.append(result)
                                # 更新已存在关系集合，避免后续重复推理
                                existing_relations.add((source_id, target_id))

            results.extend(batch_results)
            result_count += len(batch_results)

            if len(batch_results) > 0:
                batch_time = time.time() - batch_start
                logger.debug(
                    f"传递规则: 在类型 {rel_type} 上生成了 {len(batch_results)} 个结果, 耗时: {batch_time:.3f}秒"
                )

        rule_time = time.time() - start_rule_time
        if results:
            rule_efficiency = processed_relations / (rule_time + 0.001)  # 避免除零
            logger.debug(
                f"传递规则效率: {rule_efficiency:.1f} 关系/秒, 处理了 {processed_relations} 个关系, 生成了 {result_count} 个结果"
            )

        return results

    def _apply_symmetric_rule(
        self,
        relation_type_index: Dict[str, List[Relationship]],
        min_confidence: float,
        second_order: bool = False,
        iteration_level: int = 1,
    ) -> List[InferenceResult]:
        """
        应用对称规则

        如果A与B有关系R，则B与A有关系R。
        例如：如果A相似于B，则B相似于A。

        Args:
            relation_type_index: 按关系类型索引的关系字典
            min_confidence: 最小置信度
            second_order: 是否为二阶推理
            iteration_level: 推理迭代级别

        Returns:
            推理结果列表
        """
        results = []
        start_rule_time = time.time()

        # 获取对称规则
        symmetric_rule = self.rules.get("symmetric_relation")
        if not symmetric_rule:
            return results

        # 更新规则使用次数
        self.stats["rule_usage"][symmetric_rule.name] = (
            self.stats["rule_usage"].get(symmetric_rule.name, 0) + 1
        )

        # 需要应用对称规则的关系类型
        symmetric_relation_types = self.config.get("symmetric_relation_types", [])

        # 配置置信度调整因子
        base_confidence_factor = 1.0
        if second_order:
            base_confidence_factor *= self.config.get("second_order_decay", 0.8)
        if iteration_level > 1:
            base_confidence_factor *= self.config.get(
                f"iteration_{iteration_level}_decay", 0.9 ** (iteration_level - 1)
            )

        # 对称规则特定衰减因子
        symmetric_confidence_factor = self.config.get("symmetric_confidence_factor", 0.95)
        confidence_factor = base_confidence_factor * symmetric_confidence_factor

        # 处理的关系计数
        processed_relations = 0
        result_count = 0

        # 对每个关系类型应用对称规则
        for rel_type in relation_type_index:
            # 检查是否应用对称规则
            if symmetric_relation_types and rel_type not in symmetric_relation_types:
                continue

            relations = relation_type_index[rel_type]
            processed_relations += len(relations)

            # 构建索引，加速检查是否存在反向关系
            relation_pairs = set()
            for rel in relations:
                relation_pairs.add((rel.source_id, rel.target_id))

            # 批量处理对称关系生成
            batch_start = time.time()
            batch_results = []

            for rel in relations:
                # 避免自引用和已存在反向关系的情况
                if (
                    rel.source_id == rel.target_id
                    or (rel.target_id, rel.source_id) in relation_pairs
                ):
                    continue

                # 创建新关系
                new_relation = {
                    "source_id": rel.target_id,
                    "target_id": rel.source_id,
                    "relationship_type": rel_type,
                }

                # 创建推理结果
                evidence = [
                    {
                        "id": rel.id,
                        "type": "relation",
                        "source_id": rel.source_id,
                        "target_id": rel.target_id,
                        "relationship_type": rel.relationship_type.value,
                    }
                ]

                # 计算置信度
                rel_confidence = (
                    rel.properties.get("confidence", 1.0) if hasattr(rel, "properties") else 1.0
                )
                adjusted_confidence = symmetric_rule.confidence * confidence_factor * rel_confidence

                # 添加详细解释
                details = (
                    f"实体 {rel.source_id} 与 {rel.target_id} 之间存在 {rel_type} 关系，"
                    f"由于该关系具有对称性，可以推断 {rel.target_id} 与 {rel.source_id} 之间也存在相同关系。"
                    f"置信度计算: 基础({symmetric_rule.confidence:.2f}) × "
                    f"调整因子({confidence_factor:.2f}) × "
                    f"关系置信度({rel_confidence:.2f}) = {adjusted_confidence:.2f}"
                )

                result = InferenceResult(
                    conclusion=new_relation,
                    confidence=adjusted_confidence,
                    evidence=evidence,
                    explanation=f"根据对称规则，如果A与B有关系'{rel_type}'，则B与A也有关系'{rel_type}'。{details}",
                    inference_type="symmetric_relation",
                )

                # 检查置信度是否满足最低要求
                if result.confidence >= min_confidence:
                    batch_results.append(result)
                    # 更新关系对集合，避免重复推理
                    relation_pairs.add((rel.target_id, rel.source_id))

            results.extend(batch_results)
            result_count += len(batch_results)

            if len(batch_results) > 0:
                batch_time = time.time() - batch_start
                logger.debug(
                    f"对称规则: 在类型 {rel_type} 上生成了 {len(batch_results)} 个结果, 耗时: {batch_time:.3f}秒"
                )

        rule_time = time.time() - start_rule_time
        if results:
            rule_efficiency = processed_relations / (rule_time + 0.001)  # 避免除零
            logger.debug(
                f"对称规则效率: {rule_efficiency:.1f} 关系/秒, 处理了 {processed_relations} 个关系, 生成了 {result_count} 个结果"
            )

        return results

    def _apply_composition_rule(
        self,
        relation_type_index: Dict[str, List[Relationship]],
        min_confidence: float,
        second_order: bool = False,
        iteration_level: int = 1,
    ) -> List[InferenceResult]:
        """
        应用复合规则

        如果A与B有关系R1，B与C有关系R2，则A与C有关系R3。
        例如：如果A是B的父类，B是C的父类，则A是C的祖父类。

        Args:
            relation_type_index: 按关系类型索引的关系字典
            min_confidence: 最小置信度
            second_order: 是否为二阶推理
            iteration_level: 推理迭代级别

        Returns:
            推理结果列表
        """
        results = []
        start_rule_time = time.time()

        # 获取复合规则
        composition_rule = self.rules.get("relation_composition")
        if not composition_rule:
            return results

        # 更新规则使用次数
        self.stats["rule_usage"][composition_rule.name] = (
            self.stats["rule_usage"].get(composition_rule.name, 0) + 1
        )

        # 获取规则配置
        relation_compositions = self.config.get("relation_compositions", [])
        if not relation_compositions:
            return results

        # 配置置信度调整因子
        base_confidence_factor = 1.0
        if second_order:
            base_confidence_factor *= self.config.get("second_order_decay", 0.8)
        if iteration_level > 1:
            base_confidence_factor *= self.config.get(
                f"iteration_{iteration_level}_decay", 0.9 ** (iteration_level - 1)
            )

        # 复合规则特定衰减因子
        composition_confidence_factor = self.config.get("composition_confidence_factor", 0.85)
        confidence_factor = base_confidence_factor * composition_confidence_factor

        # 处理的关系计数
        processed_relations = 0
        result_count = 0

        # 优化：预处理复合规则配置，验证关系类型是否存在
        valid_compositions = []
        for composition in relation_compositions:
            if len(composition) == 3:
                r1_type, r2_type, r3_type = composition
                if r1_type in relation_type_index and r2_type in relation_type_index:
                    valid_compositions.append((r1_type, r2_type, r3_type))
                    processed_relations += len(relation_type_index[r1_type]) + len(
                        relation_type_index[r2_type]
                    )

        # 对每个复合规则配置进行处理
        for r1_type, r2_type, r3_type in valid_compositions:
            r1_relations = relation_type_index[r1_type]
            r2_relations = relation_type_index[r2_type]

            # 构建高效索引，提高查找效率
            r1_index = {}  # 源ID -> {目标ID: 关系}
            for rel in r1_relations:
                if rel.source_id not in r1_index:
                    r1_index[rel.source_id] = {}
                r1_index[rel.source_id][rel.target_id] = rel

            r2_index = {}  # 源ID -> {目标ID: 关系}
            for rel in r2_relations:
                if rel.source_id not in r2_index:
                    r2_index[rel.source_id] = {}
                r2_index[rel.source_id][rel.target_id] = rel

            # 已存在R3关系的快速查找集合
            existing_r3 = set()
            if r3_type in relation_type_index:
                for rel in relation_type_index[r3_type]:
                    existing_r3.add((rel.source_id, rel.target_id))

            # 批量处理复合关系生成
            batch_start = time.time()
            batch_results = []

            # 应用复合规则: A-[R1]->B, B-[R2]->C => A-[R3]->C
            for source_id, targets in r1_index.items():
                for middle_id, r1 in targets.items():
                    if middle_id in r2_index:
                        for target_id, r2 in r2_index[middle_id].items():
                            # 跳过自引用和已存在关系
                            if source_id == target_id or (source_id, target_id) in existing_r3:
                                continue

                            # 创建新关系
                            new_relation = {
                                "source_id": source_id,
                                "target_id": target_id,
                                "relationship_type": r3_type,
                            }

                            # 创建推理结果
                            evidence = [
                                {
                                    "id": r1.id,
                                    "type": "relation",
                                    "source_id": r1.source_id,
                                    "target_id": r1.target_id,
                                    "relationship_type": r1.relationship_type.value,
                                },
                                {
                                    "id": r2.id,
                                    "type": "relation",
                                    "source_id": r2.source_id,
                                    "target_id": r2.target_id,
                                    "relationship_type": r2.relationship_type.value,
                                },
                            ]

                            # 高级置信度计算
                            r1_confidence = (
                                r1.properties.get("confidence", 1.0)
                                if hasattr(r1, "properties")
                                else 1.0
                            )
                            r2_confidence = (
                                r2.properties.get("confidence", 1.0)
                                if hasattr(r2, "properties")
                                else 1.0
                            )

                            # 配置置信度计算策略
                            confidence_strategy = self.config.get(
                                "composition_confidence_strategy", "product"
                            )

                            if confidence_strategy == "product":
                                # 乘积策略: 乘以所有置信度
                                rel_confidence = r1_confidence * r2_confidence
                            elif confidence_strategy == "min":
                                # 最小值策略: 取最小置信度
                                rel_confidence = min(r1_confidence, r2_confidence)
                            elif confidence_strategy == "harmonic_mean":
                                # 调和平均值策略: 平衡不同置信度
                                rel_confidence = (
                                    2
                                    * r1_confidence
                                    * r2_confidence
                                    / (r1_confidence + r2_confidence)
                                    if (r1_confidence + r2_confidence) > 0
                                    else 0
                                )
                            else:
                                # 默认为加权平均
                                rel_confidence = r1_confidence * 0.6 + r2_confidence * 0.4

                            # 应用规则置信度和衰减因子
                            adjusted_confidence = (
                                composition_rule.confidence * confidence_factor * rel_confidence
                            )

                            # 添加详细解释
                            details = (
                                f"实体 {source_id} 通过 '{r1_type}' 关系连接到中间实体 {middle_id}，"
                                f"实体 {middle_id} 通过 '{r2_type}' 关系连接到 {target_id}，"
                                f"根据复合规则，可以推断 {source_id} 通过 '{r3_type}' 关系连接到 {target_id}。"
                                f"置信度计算: 基础({composition_rule.confidence:.2f}) × "
                                f"调整因子({confidence_factor:.2f}) × "
                                f"关系置信度({rel_confidence:.2f}) = {adjusted_confidence:.2f}"
                            )

                            result = InferenceResult(
                                conclusion=new_relation,
                                confidence=adjusted_confidence,
                                evidence=evidence,
                                explanation=f"根据复合规则，如果A与B有关系'{r1_type}'，且B与C有关系'{r2_type}'，则A与C有关系'{r3_type}'。{details}",
                                inference_type="relation_composition",
                            )

                            # 检查置信度是否满足最低要求
                            if result.confidence >= min_confidence:
                                batch_results.append(result)
                                # 更新已存在关系集合，避免重复推理
                                existing_r3.add((source_id, target_id))

            # 添加批处理结果
            results.extend(batch_results)
            result_count += len(batch_results)

            if len(batch_results) > 0:
                batch_time = time.time() - batch_start
                logger.debug(
                    f"复合规则: 规则{r1_type}+{r2_type}->{r3_type}生成了{len(batch_results)}个结果, "
                    f"耗时: {batch_time:.3f}秒"
                )

        rule_time = time.time() - start_rule_time
        if results:
            rule_efficiency = processed_relations / (rule_time + 0.001)  # 避免除零
            logger.debug(
                f"复合规则效率: {rule_efficiency:.1f} 关系/秒, 处理了 {processed_relations} 个关系, 生成了 {result_count} 个结果"
            )

        return results

    def _apply_inverse_rule(
        self,
        relation_type_index: Dict[str, List[Relationship]],
        min_confidence: float,
        second_order: bool = False,
        iteration_level: int = 1,
    ) -> List[InferenceResult]:
        """
        应用反向规则

        如果A与B有关系R1，则B与A有关系R2。
        例如：如果A是B的父亲，则B是A的孩子。

        Args:
            relation_type_index: 按关系类型索引的关系字典
            min_confidence: 最小置信度
            second_order: 是否为二阶推理
            iteration_level: 推理迭代级别

        Returns:
            推理结果列表
        """
        results = []
        start_rule_time = time.time()

        # 获取反向规则
        inverse_rule = self.rules.get("inverse_relation")
        if not inverse_rule:
            return results

        # 更新规则使用次数
        self.stats["rule_usage"][inverse_rule.name] = (
            self.stats["rule_usage"].get(inverse_rule.name, 0) + 1
        )

        # 获取反向关系映射
        inverse_relations = self.config.get("inverse_relations", {})
        if not inverse_relations:
            return results

        # 配置置信度调整因子
        base_confidence_factor = 1.0
        if second_order:
            base_confidence_factor *= self.config.get("second_order_decay", 0.8)
        if iteration_level > 1:
            base_confidence_factor *= self.config.get(
                f"iteration_{iteration_level}_decay", 0.9 ** (iteration_level - 1)
            )

        # 反向规则特定置信度因子
        inverse_confidence_factor = self.config.get("inverse_confidence_factor", 0.98)
        confidence_factor = base_confidence_factor * inverse_confidence_factor

        # 处理的关系计数
        processed_relations = 0
        result_count = 0

        # 优化：预构建已存在关系的索引，提高查找效率
        existing_relations = {}  # 关系类型 -> {(源ID, 目标ID)}集合
        for rel_type, relations in relation_type_index.items():
            if rel_type not in existing_relations:
                existing_relations[rel_type] = set()
            for rel in relations:
                existing_relations[rel_type].add((rel.source_id, rel.target_id))
                processed_relations += 1

        # 应用反向规则
        for rel_type, inverse_type in inverse_relations.items():
            if rel_type not in relation_type_index:
                continue

            relations = relation_type_index[rel_type]

            # 获取已存在的反向关系集合
            inverse_exists = set()
            if inverse_type in existing_relations:
                inverse_exists = existing_relations[inverse_type]

            # 批量处理反向关系生成
            batch_start = time.time()
            batch_results = []

            for rel in relations:
                # 检查是否已存在反向关系
                if (rel.target_id, rel.source_id) in inverse_exists:
                    continue

                # 创建新关系
                new_relation = {
                    "source_id": rel.target_id,
                    "target_id": rel.source_id,
                    "relationship_type": inverse_type,
                }

                # 创建推理结果
                evidence = [
                    {
                        "id": rel.id,
                        "type": "relation",
                        "source_id": rel.source_id,
                        "target_id": rel.target_id,
                        "relationship_type": rel.relationship_type.value,
                    }
                ]

                # 计算置信度
                rel_confidence = (
                    rel.properties.get("confidence", 1.0) if hasattr(rel, "properties") else 1.0
                )
                adjusted_confidence = inverse_rule.confidence * confidence_factor * rel_confidence

                # 添加详细解释
                details = (
                    f"实体 {rel.source_id} 通过 '{rel_type}' 关系连接到 {rel.target_id}，"
                    f"根据反向关系规则，'{rel_type}' 的反向关系是 '{inverse_type}'，"
                    f"因此可以推断 {rel.target_id} 通过 '{inverse_type}' 关系连接到 {rel.source_id}。"
                    f"置信度计算: 基础({inverse_rule.confidence:.2f}) × "
                    f"调整因子({confidence_factor:.2f}) × "
                    f"关系置信度({rel_confidence:.2f}) = {adjusted_confidence:.2f}"
                )

                result = InferenceResult(
                    conclusion=new_relation,
                    confidence=adjusted_confidence,
                    evidence=evidence,
                    explanation=f"根据反向规则，如果A与B有关系'{rel_type}'，则B与A有关系'{inverse_type}'。{details}",
                    inference_type="inverse_relation",
                )

                # 检查置信度是否满足最低要求
                if result.confidence >= min_confidence:
                    batch_results.append(result)
                    # 更新已存在关系集合，避免重复推理
                    if inverse_type not in existing_relations:
                        existing_relations[inverse_type] = set()
                    existing_relations[inverse_type].add((rel.target_id, rel.source_id))

            # 添加批处理结果
            results.extend(batch_results)
            result_count += len(batch_results)

            if len(batch_results) > 0:
                batch_time = time.time() - batch_start
                logger.debug(
                    f"反向规则: 规则{rel_type}->{inverse_type}生成了{len(batch_results)}个结果, "
                    f"耗时: {batch_time:.3f}秒"
                )

        rule_time = time.time() - start_rule_time
        if results:
            rule_efficiency = processed_relations / (rule_time + 0.001)  # 避免除零
            logger.debug(
                f"反向规则效率: {rule_efficiency:.1f} 关系/秒, 处理了 {processed_relations} 个关系, 生成了 {result_count} 个结果"
            )

        return results

    def _apply_subrelation_rule(
        self,
        relation_type_index: Dict[str, List[Relationship]],
        min_confidence: float,
        second_order: bool = False,
        iteration_level: int = 1,
    ) -> List[InferenceResult]:
        """
        应用子关系规则

        如果A与B有关系R1，并且R1是R2的子关系，则A与B有关系R2。
        例如：如果A为B提供SQL注入漏洞，则A为B提供漏洞（SQL注入是漏洞的子类）。

        Args:
            relation_type_index: 按关系类型索引的关系字典
            min_confidence: 最小置信度
            second_order: 是否为二阶推理
            iteration_level: 推理迭代级别

        Returns:
            推理结果列表
        """
        results = []
        start_rule_time = time.time()

        # 获取子关系规则
        subrelation_rule = self.rules.get("subrelation_rule")
        if not subrelation_rule:
            return results

        # 更新规则使用次数
        self.stats["rule_usage"][subrelation_rule.name] = (
            self.stats["rule_usage"].get(subrelation_rule.name, 0) + 1
        )

        # 获取子关系映射
        subrelations = self.config.get("subrelations", {})
        if not subrelations:
            return results

        # 配置置信度调整因子
        base_confidence_factor = 1.0
        if second_order:
            base_confidence_factor *= self.config.get("second_order_decay", 0.8)
        if iteration_level > 1:
            base_confidence_factor *= self.config.get(
                f"iteration_{iteration_level}_decay", 0.9 ** (iteration_level - 1)
            )

        # 子关系规则特定置信度因子
        subrelation_confidence_factor = self.config.get("subrelation_confidence_factor", 0.95)
        confidence_factor = base_confidence_factor * subrelation_confidence_factor

        # 处理的关系计数
        processed_relations = 0
        result_count = 0

        # 优化：预构建已存在关系的索引，提高查找效率
        existing_relations = {}  # 关系类型 -> {(源ID, 目标ID)}集合
        for rel_type, relations in relation_type_index.items():
            if rel_type not in existing_relations:
                existing_relations[rel_type] = set()
            for rel in relations:
                existing_relations[rel_type].add((rel.source_id, rel.target_id))
                processed_relations += 1

        # 应用子关系规则
        for child_type, parent_types in subrelations.items():
            if child_type not in relation_type_index:
                continue

            # 获取子关系类型的所有关系
            child_relations = relation_type_index[child_type]

            # 处理每个父关系类型
            for parent_type in parent_types:
                # 获取已存在的父关系集合
                parent_exists = set()
                if parent_type in existing_relations:
                    parent_exists = existing_relations[parent_type]

                # 批量处理子关系推理
                batch_start = time.time()
                batch_results = []

                for rel in child_relations:
                    # 跳过已存在的父关系
                    if (rel.source_id, rel.target_id) in parent_exists:
                        continue

                    # 创建新关系
                    new_relation = {
                        "source_id": rel.source_id,
                        "target_id": rel.target_id,
                        "relationship_type": parent_type,
                    }

                    # 创建推理结果
                    evidence = [
                        {
                            "id": rel.id,
                            "type": "relation",
                            "source_id": rel.source_id,
                            "target_id": rel.target_id,
                            "relationship_type": rel.relationship_type.value,
                        }
                    ]

                    # 计算置信度
                    rel_confidence = (
                        rel.properties.get("confidence", 1.0) if hasattr(rel, "properties") else 1.0
                    )

                    # 考虑类型层次深度调整置信度
                    hierarchy_depth = self.config.get("subrelation_hierarchy_depths", {}).get(
                        f"{child_type}->{parent_type}", 1
                    )

                    # 根据层次深度调整置信度
                    hierarchy_factor = self.config.get("hierarchy_depth_factor", 0.95) ** (
                        hierarchy_depth - 1
                    )
                    adjusted_confidence = (
                        subrelation_rule.confidence
                        * confidence_factor
                        * rel_confidence
                        * hierarchy_factor
                    )

                    # 添加详细解释
                    details = (
                        f"实体 {rel.source_id} 通过 '{child_type}' 关系连接到 {rel.target_id}，"
                        f"根据子关系规则，'{child_type}' 是 '{parent_type}' 的子关系，"
                        f"因此可以推断 {rel.source_id} 通过 '{parent_type}' 关系连接到 {rel.target_id}。"
                        f"置信度计算: 基础({subrelation_rule.confidence:.2f}) × "
                        f"调整因子({confidence_factor:.2f}) × "
                        f"关系置信度({rel_confidence:.2f}) × "
                        f"层次调整({hierarchy_factor:.2f}) = {adjusted_confidence:.2f}"
                    )

                    result = InferenceResult(
                        conclusion=new_relation,
                        confidence=adjusted_confidence,
                        evidence=evidence,
                        explanation=f"根据子关系规则，如果A与B有关系'{child_type}'，并且'{child_type}'是'{parent_type}'的子关系，则A与B有关系'{parent_type}'。{details}",
                        inference_type="subrelation_rule",
                    )

                    # 检查置信度是否满足最低要求
                    if result.confidence >= min_confidence:
                        batch_results.append(result)
                        # 更新已存在关系集合，避免重复推理
                        if parent_type not in existing_relations:
                            existing_relations[parent_type] = set()
                        existing_relations[parent_type].add((rel.source_id, rel.target_id))

                # 添加批处理结果
                results.extend(batch_results)
                result_count += len(batch_results)

                if len(batch_results) > 0:
                    batch_time = time.time() - batch_start
                    logger.debug(
                        f"子关系规则: 规则{child_type}->{parent_type}生成了{len(batch_results)}个结果, "
                        f"耗时: {batch_time:.3f}秒"
                    )

        rule_time = time.time() - start_rule_time
        if results:
            rule_efficiency = processed_relations / (rule_time + 0.001)  # 避免除零
            logger.debug(
                f"子关系规则效率: {rule_efficiency:.1f} 关系/秒, 处理了 {processed_relations} 个关系, 生成了 {result_count} 个结果"
            )

        return results

    def _process_uncertainty(self, results: List[InferenceResult]) -> None:
        """
        处理推理结果的不确定性

        如果配置了不确定性处理器，使用它处理每个推理结果。

        Args:
            results: 推理结果列表
        """
        # 检查是否导入了不确定性处理器
        try:
            from .uncertainty import UncertaintyHandler, UncertaintyModel

            # 获取配置
            uncertainty_config = self.config.get("uncertainty", {})
            default_model = uncertainty_config.get("default_model", "bayesian")

            # 创建不确定性处理器
            handler = UncertaintyHandler(config=uncertainty_config)

            # 处理每个结果
            for result in results:
                # 根据推理类型选择适当的不确定性模型
                if result.inference_type == "transitive_relation":
                    model = UncertaintyModel.BAYESIAN
                elif result.inference_type == "symmetric_relation":
                    model = UncertaintyModel.FUZZY
                elif result.inference_type == "relation_composition":
                    model = UncertaintyModel.PROBABILITY
                elif result.inference_type == "inverse_relation":
                    model = UncertaintyModel.EVIDENCE
                elif result.inference_type == "subrelation_rule":
                    model = UncertaintyModel.ENTROPY
                else:
                    model = UncertaintyModel(default_model)

                # 应用不确定性处理
                handler.process_result(result, model)

            logger.debug(f"已处理 {len(results)} 个推理结果的不确定性")

        except (ImportError, ModuleNotFoundError) as e:
            logger.warning(f"无法导入不确定性处理模块: {e}")
        except Exception as e:
            logger.error(f"处理不确定性时出错: {e}")

    def apply_inference_results(
        self,
        results: List[InferenceResult],
        min_confidence: float = 0.6,
        batch_size: int = 100,
        update_existing: bool = False,
    ) -> int:
        """
        应用推理结果到知识图谱

        Args:
            results: 推理结果列表
            min_confidence: 最小置信度
            batch_size: 批处理大小
            update_existing: 是否更新已存在的关系

        Returns:
            成功应用的结果数量
        """
        if not results:
            logger.info("没有推理结果需要应用")
            return 0

        applied_count = 0
        failed_count = 0
        skipped_count = 0
        start_time = time.time()

        # 检查是否需要批处理
        if len(results) > batch_size:
            logger.info(f"将 {len(results)} 个推理结果分批应用，每批 {batch_size} 个")

            # 分批处理
            for i in range(0, len(results), batch_size):
                batch = results[i : i + batch_size]
                batch_result = self.apply_inference_results(
                    results=batch,
                    min_confidence=min_confidence,
                    batch_size=batch_size,
                    update_existing=update_existing,
                )
                applied_count += batch_result

            logger.info(f"批处理完成，总共应用了 {applied_count} 个推理结果")
            return applied_count

        # 查询现有关系避免重复
        existing_relations = {}
        if not update_existing:
            # 收集所有需要查询的源目标对
            source_target_pairs = set()
            for result in results:
                if result.confidence >= min_confidence:
                    conclusion = result.conclusion
                    if all(
                        key in conclusion for key in ["source_id", "target_id", "relationship_type"]
                    ):
                        source_id = conclusion["source_id"]
                        target_id = conclusion["target_id"]
                        source_target_pairs.add((source_id, target_id))

            # 对每个源实体查询其所有关系
            for source_id, target_id in source_target_pairs:
                # 查询从源到目标的关系
                query = RelationQuery(source_id=source_id, target_id=target_id)
                relations = self.relation_manager.query_relations(query)

                for rel in relations:
                    key = (rel.source_id, rel.target_id, rel.relationship_type.value)
                    existing_relations[key] = rel

        # 处理每个推理结果
        new_relationships = []

        for result in results:
            # 检查置信度是否满足最低要求
            if result.confidence < min_confidence:
                skipped_count += 1
                continue

            # 获取推理结论
            conclusion = result.conclusion

            if all(key in conclusion for key in ["source_id", "target_id", "relationship_type"]):
                source_id = conclusion["source_id"]
                target_id = conclusion["target_id"]
                relationship_type = conclusion["relationship_type"]

                # 检查是否已存在关系
                relation_key = (source_id, target_id, relationship_type)
                if not update_existing and relation_key in existing_relations:
                    # 关系已存在且不需要更新
                    skipped_count += 1
                    continue

                # 获取证据ID列表
                evidence_ids = []
                for evidence in result.evidence:
                    if isinstance(evidence, dict) and "id" in evidence:
                        evidence_ids.append(evidence["id"])

                # 创建或更新关系的属性
                properties = {
                    "inferred": True,
                    "confidence": result.confidence,
                    "inference_type": result.inference_type,
                    "inference_time": datetime.now().isoformat(),
                    "explanation": result.explanation,
                    "evidence_count": len(result.evidence),
                }

                if evidence_ids:
                    properties["evidence_ids"] = json.dumps(evidence_ids)

                # 如果有不确定性信息，添加到属性中
                if hasattr(result, "uncertainty_info") and result.uncertainty_info:
                    properties["uncertainty_model"] = result.uncertainty_info.get(
                        "model", "unknown"
                    )
                    properties["uncertainty_details"] = json.dumps(result.uncertainty_info)

                # 创建关系对象
                relationship = Relationship(
                    id=(
                        str(uuid.uuid4())
                        if relation_key not in existing_relations
                        else existing_relations[relation_key].id
                    ),
                    source_id=source_id,
                    target_id=target_id,
                    relationship_type=RelationType.from_string(relationship_type),
                    properties=properties,
                )

                # 添加到批处理列表
                new_relationships.append(relationship)

        # 批量添加关系
        if new_relationships:
            success_count = 0
            for relationship in new_relationships:
                if (
                    update_existing
                    and (
                        relationship.source_id,
                        relationship.target_id,
                        relationship.relationship_type.value,
                    )
                    in existing_relations
                ):
                    # 更新现有关系
                    success = self.relation_manager.update_relation(relationship)
                else:
                    # 添加新关系
                    success = self.relation_manager.add_relation(relationship)

                if success:
                    success_count += 1
                    applied_count += 1

                    # 只记录前5个，避免日志过多
                    if success_count <= 5:
                        logger.info(
                            f"已应用推理结果: {relationship.source_id} --[{relationship.relationship_type.value}]--> {relationship.target_id}, 置信度: {relationship.properties.get('confidence', 'N/A')}"
                        )
                else:
                    failed_count += 1

                    # 只记录前5个失败，避免日志过多
                    if failed_count <= 5:
                        logger.warning(
                            f"应用推理结果失败: {relationship.source_id} --[{relationship.relationship_type.value}]--> {relationship.target_id}"
                        )

            if success_count > 5:
                logger.info(f"... 以及 {success_count - 5} 个其他成功应用的结果")

            if failed_count > 5:
                logger.warning(f"... 以及 {failed_count - 5} 个其他失败的应用结果")

        # 记录总数和耗时
        processing_time = time.time() - start_time
        logger.info(
            f"处理了 {len(results)} 个推理结果，成功应用 {applied_count} 个，跳过 {skipped_count} 个，失败 {failed_count} 个，耗时 {processing_time:.2f} 秒"
        )

        return applied_count

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        # 创建当前统计信息的副本
        stats = self.stats.copy()

        # 计算缓存命中率等衍生指标
        if stats["inferences_count"] > 0:
            stats["success_rate"] = stats["successful_inferences"] / stats["inferences_count"]
        else:
            stats["success_rate"] = 0.0

        # 添加规则统计
        stats["rules_count"] = len(self.rules)
        stats["rule_names"] = list(self.rules.keys())

        # 排序规则使用情况
        if stats["rule_usage"]:
            sorted_rules = sorted(stats["rule_usage"].items(), key=lambda x: x[1], reverse=True)
            stats["most_used_rules"] = dict(sorted_rules[:5])

        return stats

    def close(self) -> None:
        """关闭推理引擎"""
        # 目前没有需要关闭的资源
        logger.info("关系推理引擎已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器
    relation_manager = RelationManager()

    # 创建图查询
    graph_query = GraphQuery(relation_manager=relation_manager)

    # 创建配置
    config = {
        "transitive_relation_types": ["contains", "part_of", "superclass_of"],
        "symmetric_relation_types": ["similar_to", "related_to", "connected_to"],
        "relation_compositions": [
            ["contains", "vulnerable_to", "exposes"],
            ["uses", "vulnerable_to", "vulnerable_to"],
        ],
        "inverse_relations": {
            "contains": "contained_in",
            "uses": "used_by",
            "calls": "called_by",
            "imports": "imported_by",
            "depends_on": "dependency_of",
        },
        "subrelations": {
            "buffer_overflow": ["vulnerability"],
            "sql_injection": ["vulnerability"],
            "xss": ["vulnerability"],
            "rce": ["vulnerability"],
        },
    }

    # 创建关系推理引擎
    engine = RelationInferenceEngine(
        relation_manager=relation_manager, graph_query=graph_query, config=config
    )

    # 创建示例实体和关系
    entity1 = Entity(id="E1", name="Entity1", entity_type=EntityType.BINARY_FILE)
    entity2 = Entity(id="E2", name="Entity2", entity_type=EntityType.FUNCTION)
    entity3 = Entity(id="E3", name="Entity3", entity_type=EntityType.SECTION)

    relation1 = Relationship(
        id="R1", source_id="E1", target_id="E2", relationship_type=RelationType.CONTAINS
    )

    relation2 = Relationship(
        id="R2", source_id="E2", target_id="E3", relationship_type=RelationType.CONTAINS
    )

    # 添加实体和关系
    relation_manager.add_relation(relation1)
    relation_manager.add_relation(relation2)

    # 进行推理
    inference_results = engine.infer_new_relations(source_id="E1", max_depth=2)

    # 打印推理结果
    print(f"推理结果数量: {len(inference_results)}")
    for result in inference_results:
        print(f"推理结论: {result.conclusion}")
        print(f"置信度: {result.confidence}")
        print(f"推理类型: {result.inference_type}")
        print(f"解释: {result.explanation}")
        print(f"证据: {result.evidence}")
        print("---")

    # 应用推理结果
    applied_count = engine.apply_inference_results(inference_results)
    print(f"成功应用的推理结果数量: {applied_count}")

    # 查看统计信息
    stats = engine.get_stats()
    print(f"统计信息: {stats}")

    # 关闭引擎
    engine.close()
