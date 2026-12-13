"""知识迁移 + 统计/缓存 — 从 connector.py 拆分（T4，Cycle 4）。

原文件: connector.py（4199 行）→ 拆分为 7 个 ≤1500 行子模块（mixin pattern）。
行为等价: 所有方法经 MRO 仍可用；self 属性访问跨 mixin 生效（同一实例）。
"""

from __future__ import annotations


"""
跨领域连接模块

提供知识图谱中跨领域知识连接功能，支持不同领域间的知识关联和迁移，
实现跨领域推理和知识融合。
"""

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入相关模块 (三层: cross_domain → inference → core)
from ...entity_model import EntityModel, EntityType
from ...graph_query import GraphQuery
from ...relation_manager import RelationManager, RelationQuery
from ...relation_model import RelationModel, RelationType
from ...vector_storage import SearchResult, VectorStorageManager

# 导入基础推理结果
from ..models import InferenceResult


# 配置日志
logger = logging.getLogger(__name__)

from .connector_utils import (
    build_enhanced_graph,
    calculate_centrality,
    calculate_distances_with_paths,
    deduplicate_connections,
    generate_transitive_connection_description,
)
from .models import DomainConnection, DomainConnectorConfig, DomainInfo, DomainType


class ConnectorTransferMixin:
    """知识迁移 + 统计/缓存（mixin）。"""

    def analyze_domain_knowledge(self, domain_type: Union[DomainType, str]) -> Dict[str, Any]:
        """
        分析领域知识

        Args:
            domain_type: 领域类型

        Returns:
            领域知识分析结果
        """
        # 转换领域类型
        if isinstance(domain_type, str):
            try:
                domain_type = DomainType(domain_type)
            except ValueError:
                logger.warning(f"无效的领域类型: {domain_type}")
                return {"error": f"无效的领域类型: {domain_type}"}

        # 获取领域信息
        domain_info = self.connector_config.domains.get(domain_type.value)
        if not domain_info:
            return {"error": f"领域 {domain_type.value} 不存在"}

        # 收集领域内实体和关系信息
        entity_count = 0
        relation_count = 0
        relation_types = {}

        # 统计与其他领域的连接情况
        cross_domain_connections = {}

        # 使用关系管理器查询关系
        for relation_type in domain_info.relation_types:
            try:
                # 查询该类型的关系
                query = RelationQuery(relation_types=[RelationType(relation_type)])
                relations = self.relation_manager.query_relations(query)

                # 统计关系数量
                count = len(relations)
                relation_count += count
                relation_types[relation_type] = count

                # 统计跨领域连接
                for relation in relations:
                    # 检查是否为跨领域连接
                    if hasattr(relation, "source_domain") and hasattr(relation, "target_domain"):
                        source_domain = relation.source_domain
                        target_domain = relation.target_domain

                        if source_domain != target_domain:
                            # 确定连接的另一领域
                            other_domain = (
                                target_domain
                                if source_domain == domain_type.value
                                else source_domain
                            )

                            if other_domain not in cross_domain_connections:
                                cross_domain_connections[other_domain] = 0
                            cross_domain_connections[other_domain] += 1

            except ValueError:
                logger.warning(f"无效的关系类型: {relation_type}")

        # 返回分析结果
        return {
            "domain": domain_info.to_dict(),
            "statistics": {
                "entity_count": entity_count,
                "relation_count": relation_count,
                "relation_types": relation_types,
                "cross_domain_connections": cross_domain_connections,
            },
        }

    def find_domain_transfer_patterns(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        min_confidence: float = 0.6,
    ) -> Dict[str, Any]:
        """
        查找领域间的迁移模式

        分析两个领域之间的连接模式，识别实体和关系的映射规则，
        发现领域知识迁移的通用模式，并提供实例示例。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            min_confidence: 最小置信度

        Returns:
            领域迁移模式分析结果
        """
        start_time = time.time()

        # 转换领域类型
        if isinstance(source_domain, str):
            try:
                source_domain = DomainType(source_domain)
            except ValueError:
                logger.warning(f"无效的源领域类型: {source_domain}")
                return {"error": f"无效的源领域类型: {source_domain}"}

        if isinstance(target_domain, str):
            try:
                target_domain = DomainType(target_domain)
            except ValueError:
                logger.warning(f"无效的目标领域类型: {target_domain}")
                return {"error": f"无效的目标领域类型: {target_domain}"}

        # 获取领域信息
        source_info = self.connector_config.domains.get(source_domain.value)
        target_info = self.connector_config.domains.get(target_domain.value)

        if not source_info:
            return {"error": f"源领域 {source_domain.value} 不存在"}

        if not target_info:
            return {"error": f"目标领域 {target_domain.value} 不存在"}

        # 获取预定义的跨领域连接配置
        predefined_connections = []
        for conn in self.connector_config.connections:
            if (conn.source_domain == source_domain and conn.target_domain == target_domain) or (
                conn.source_domain == target_domain and conn.target_domain == source_domain
            ):
                predefined_connections.append(conn)

        # 收集实体和关系映射模式
        entity_mappings = {}
        relation_mappings = {}

        # 合并所有连接中的映射规则
        for conn in predefined_connections:
            if "entity_mappings" in conn.mapping_rules:
                # 合并实体映射
                for source_type, target_types in conn.mapping_rules["entity_mappings"].items():
                    if source_type not in entity_mappings:
                        entity_mappings[source_type] = set()

                    if isinstance(target_types, list):
                        entity_mappings[source_type].update(target_types)
                    else:
                        entity_mappings[source_type].add(target_types)

            if "relation_mappings" in conn.mapping_rules:
                # 合并关系映射
                for source_type, target_type in conn.mapping_rules["relation_mappings"].items():
                    relation_mappings[source_type] = target_type

        # 查找实际的跨领域关系实例
        relation_instances = []
        instance_types = {}  # 关系类型 -> 实例计数

        # 查询具有领域属性的关系
        try:
            # 创建复合查询
            all_rel_types = list(relation_mappings.values())

            # 如果有映射关系类型，执行查询
            if all_rel_types:
                # 使用关系管理器查询关系
                for relation_type in set(all_rel_types):
                    try:
                        query = RelationQuery(relation_types=[RelationType(relation_type)])
                        relations = self.relation_manager.query_relations(query)

                        # 筛选跨领域关系
                        for relation in relations:
                            # 检查是否为所需的跨领域连接
                            if hasattr(relation, "properties"):
                                rel_source_domain = relation.properties.get("source_domain")
                                rel_target_domain = relation.properties.get("target_domain")

                                if not rel_source_domain or not rel_target_domain:
                                    continue

                                # 检查领域是否匹配
                                domains_match = (
                                    rel_source_domain == source_domain.value
                                    and rel_target_domain == target_domain.value
                                ) or (
                                    rel_source_domain == target_domain.value
                                    and rel_target_domain == source_domain.value
                                )

                                if domains_match and relation.confidence >= min_confidence:
                                    # 统计关系类型
                                    rel_type = relation.relationship_type.value
                                    if rel_type not in instance_types:
                                        instance_types[rel_type] = 0
                                    instance_types[rel_type] += 1

                                    # 添加关系实例（限制每种类型的数量）
                                    if instance_types[rel_type] <= 5:  # 每种类型最多5个示例
                                        relation_instances.append(relation.to_dict())
                    except ValueError as e:
                        logger.warning(f"处理关系类型 {relation_type} 时出错: {e}")

            # 补充查询：查找带有特定属性的跨领域关系
            additional_query = RelationQuery(
                properties={
                    "source_domain": source_domain.value,
                    "target_domain": target_domain.value,
                }
            )
            additional_relations = self.relation_manager.query_relations(additional_query)

            for relation in additional_relations:
                if relation.confidence >= min_confidence:
                    # 检查是否已添加
                    rel_id = relation.id
                    if not any(r.get("id") == rel_id for r in relation_instances):
                        # 统计关系类型
                        rel_type = relation.relationship_type.value
                        if rel_type not in instance_types:
                            instance_types[rel_type] = 0
                        instance_types[rel_type] += 1

                        # 添加关系实例（限制每种类型的数量）
                        if instance_types[rel_type] <= 5:  # 每种类型最多5个示例
                            relation_instances.append(relation.to_dict())

        except Exception as e:
            logger.error(f"查询跨领域关系时出错: {e}")

        # 收集域间关系统计
        domain_relation_stats = {
            "total_instances": sum(instance_types.values()),
            "relation_type_distribution": instance_types,
            "most_common_types": sorted(instance_types.items(), key=lambda x: x[1], reverse=True)[
                :5
            ],
        }

        # 发现频繁模式：识别常见的实体类型映射和关系类型映射
        frequent_patterns = self._discover_domain_transfer_patterns(
            source_domain.value, target_domain.value
        )

        # 分析实体对齐：找出在两个领域中表示相同概念的实体
        entity_alignments = self._analyze_entity_alignments(
            source_domain.value, target_domain.value, min_confidence
        )

        # 分析关系转换规则
        relation_transformation_rules = self._discover_relation_transformations(
            relation_instances, relation_mappings
        )

        # 生成域间知识转换建议
        knowledge_transfer_suggestions = self._generate_knowledge_transfer_suggestions(
            source_info.to_dict(),
            target_info.to_dict(),
            entity_mappings,
            relation_mappings,
            domain_relation_stats,
        )

        # 准备返回结果
        result = {
            "source_domain": source_info.to_dict(),
            "target_domain": target_info.to_dict(),
            "predefined_connections": [conn.to_dict() for conn in predefined_connections],
            "transfer_patterns": {
                "entity_mappings": {k: list(v) for k, v in entity_mappings.items()},
                "relation_mappings": relation_mappings,
                "relation_instances": relation_instances,  # 已在上面限制每种类型的数量
                "relation_instance_count": sum(instance_types.values()),
                "relation_type_distribution": instance_types,
            },
            "domain_relation_stats": domain_relation_stats,
            "frequent_patterns": frequent_patterns,
            "entity_alignments": entity_alignments,
            "relation_transformation_rules": relation_transformation_rules,
            "knowledge_transfer_suggestions": knowledge_transfer_suggestions,
            "processing_time": time.time() - start_time,
        }

        return result

    def transfer_domain_knowledge(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        entity_ids: List[str] = None,
        relation_types: List[str] = None,
        min_confidence: float = 0.7,
        auto_create: bool = False,
    ) -> Dict[str, Any]:
        """
        跨领域知识迁移

        将一个领域中的知识迁移到另一个领域，包括实体映射和关系转换，
        支持手动指定实体和关系，或自动发现潜在的迁移机会。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            entity_ids: 要迁移的实体ID列表，为空时自动选择
            relation_types: 要迁移的关系类型列表，为空时使用所有关系
            min_confidence: 最小置信度
            auto_create: 是否自动创建新的关系

        Returns:
            知识迁移结果
        """
        start_time = time.time()

        # 转换领域类型
        if isinstance(source_domain, str):
            try:
                source_domain = DomainType(source_domain)
            except ValueError:
                logger.warning(f"无效的源领域类型: {source_domain}")
                return {"error": f"无效的源领域类型: {source_domain}"}

        if isinstance(target_domain, str):
            try:
                target_domain = DomainType(target_domain)
            except ValueError:
                logger.warning(f"无效的目标领域类型: {target_domain}")
                return {"error": f"无效的目标领域类型: {target_domain}"}

        # 获取领域信息
        source_info = self.connector_config.domains.get(source_domain.value)
        target_info = self.connector_config.domains.get(target_domain.value)

        if not source_info:
            return {"error": f"源领域 {source_domain.value} 不存在"}

        if not target_info:
            return {"error": f"目标领域 {target_domain.value} 不存在"}

        # 获取迁移映射规则
        transfer_patterns = self.find_domain_transfer_patterns(
            source_domain, target_domain, min_confidence
        )

        if "error" in transfer_patterns:
            return transfer_patterns

        entity_mappings = transfer_patterns.get("transfer_patterns", {}).get("entity_mappings", {})
        relation_mappings = transfer_patterns.get("transfer_patterns", {}).get(
            "relation_mappings", {}
        )

        # 如果未指定实体，自动选择适合迁移的实体
        if not entity_ids:
            entity_ids = self._select_transferable_entities(
                source_domain.value, target_domain.value, min_confidence
            )

            if not entity_ids:
                return {
                    "error": "无法找到适合迁移的实体",
                    "source_domain": source_domain.value,
                    "target_domain": target_domain.value,
                }

        # 执行知识迁移
        transfer_results = []
        created_relations = []
        failed_transfers = []

        # 对每个实体进行迁移
        for entity_id in entity_ids:
            # 验证实体领域
            entity_domain = self._identify_entity_domain(entity_id)
            if not entity_domain or entity_domain != source_domain:
                failed_transfers.append(
                    {"entity_id": entity_id, "reason": f"实体不属于源领域 {source_domain.value}"}
                )
                continue

            # 获取实体关系
            entity_relations = self.relation_manager.get_entity_relations(
                entity_id, direction="outgoing"
            )

            # 过滤指定的关系类型
            if relation_types:
                entity_relations = [
                    rel for rel in entity_relations if rel.relationship_type.value in relation_types
                ]

            # 迁移每个符合条件的关系
            for relation in entity_relations:
                rel_type = relation.relationship_type.value
                target_rel_type = relation_mappings.get(rel_type)

                # 跳过没有映射的关系类型
                if not target_rel_type:
                    continue

                # 获取目标实体（可能需要根据实体映射规则转换）
                target_entity_id = relation.target_id
                target_entity_domain = self._identify_entity_domain(target_entity_id)

                # 如果目标实体不属于目标领域或源领域，跳过
                if not target_entity_domain or (
                    target_entity_domain != target_domain and target_entity_domain != source_domain
                ):
                    continue

                # 计算迁移置信度
                transfer_confidence = (
                    relation.confidence * 0.9 if hasattr(relation, "confidence") else 0.8
                )

                # 创建迁移结果
                transfer_result = {
                    "source_entity": entity_id,
                    "target_entity": target_entity_id,
                    "source_relation": rel_type,
                    "target_relation": target_rel_type,
                    "confidence": transfer_confidence,
                    "created": False,
                }

                # 如果自动创建，创建新关系
                if auto_create and transfer_confidence >= min_confidence:
                    try:
                        # 创建跨领域关系
                        new_relation = self.create_domain_connection(
                            source_id=entity_id,
                            target_id=target_entity_id,
                            relation_type=target_rel_type,
                            confidence=transfer_confidence,
                        )

                        if new_relation:
                            transfer_result["created"] = True
                            transfer_result["relation_id"] = new_relation.get("relation_id")
                            created_relations.append(new_relation)
                    except Exception as e:
                        logger.error(f"创建跨领域关系时出错: {e}")
                        transfer_result["error"] = str(e)

                transfer_results.append(transfer_result)

        # 准备返回结果
        result = {
            "source_domain": source_info.to_dict(),
            "target_domain": target_info.to_dict(),
            "entity_count": len(entity_ids),
            "transferred_count": len(transfer_results),
            "created_relation_count": len(created_relations),
            "transfer_results": transfer_results,
            "created_relations": created_relations,
            "failed_transfers": failed_transfers,
            "processing_time": time.time() - start_time,
        }

        return result

    def _select_transferable_entities(
        self, source_domain: str, target_domain: str, min_confidence: float
    ) -> List[str]:
        """
        选择适合迁移的实体

        基于领域和关系特征，识别适合迁移的实体。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            min_confidence: 最小置信度

        Returns:
            实体ID列表
        """
        # 获取候选实体
        candidate_entities = set()

        # 方法1：从已有跨领域关系中获取源实体
        try:
            # 查找从源领域到目标领域的现有跨领域关系
            query1 = RelationQuery(
                properties={"source_domain": source_domain, "target_domain": target_domain}
            )
            existing_relations = self.relation_manager.query_relations(query1)

            # 提取源实体
            for relation in existing_relations:
                if relation.confidence >= min_confidence:
                    candidate_entities.add(relation.source_id)

            # 查找可能属于源领域的实体（基于关系）
            query2 = RelationQuery(properties={"domain": source_domain})
            domain_relations = self.relation_manager.query_relations(query2)

            # 添加源实体
            for relation in domain_relations:
                if (
                    hasattr(relation, "properties")
                    and relation.properties.get("domain") == source_domain
                ):
                    candidate_entities.add(relation.source_id)

        except Exception as e:
            logger.warning(f"查询候选实体时出错: {e}")

        # 方法2：使用向量搜索查找相似实体
        if self.vector_storage.is_available() and candidate_entities:
            try:
                # 选择一些种子实体进行扩展
                seed_entities = list(candidate_entities)[:5]  # 限制数量

                for seed_id in seed_entities:
                    # 获取实体内容
                    entity_content = self._get_entity_content(seed_id)
                    if not entity_content:
                        continue

                    # 用于查询的提示
                    query = f"领域: {source_domain} {entity_content}"

                    # 查找源领域中的相似实体
                    search_results = self.vector_storage.search(
                        query=query, filter={"domain": source_domain}, n_results=10
                    )

                    # 添加高相似度的实体
                    for result in search_results:
                        if result.score >= min_confidence:
                            candidate_entities.add(result.id)

            except Exception as e:
                logger.warning(f"使用向量搜索扩展候选实体时出错: {e}")

        # 验证实体领域
        verified_entities = []
        for entity_id in candidate_entities:
            entity_domain = self._identify_entity_domain(entity_id)
            if entity_domain and entity_domain.value == source_domain:
                verified_entities.append(entity_id)

        # 返回最多100个实体
        return verified_entities[:100]

    def _discover_domain_transfer_patterns(
        self, source_domain: str, target_domain: str
    ) -> Dict[str, Any]:
        """
        发现领域迁移模式

        分析两个领域之间的连接，发现频繁出现的模式。

        Args:
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            频繁模式
        """
        # 查询跨领域连接
        patterns = {
            "entity_type_patterns": {},
            "relation_type_patterns": {},
            "subgraph_patterns": [],
        }

        try:
            # 查询从源领域到目标领域的关系
            query = RelationQuery(
                properties={"source_domain": source_domain, "target_domain": target_domain}
            )
            relations = self.relation_manager.query_relations(query)

            # 统计关系类型分布
            relation_types = {}
            entity_pairs = {}  # (源实体类型, 目标实体类型) -> 计数

            for relation in relations:
                # 统计关系类型
                rel_type = relation.relationship_type.value
                if rel_type not in relation_types:
                    relation_types[rel_type] = 0
                relation_types[rel_type] += 1

                # 尝试获取实体类型
                source_id = relation.source_id
                target_id = relation.target_id

                # 简化起见，这里假设实体类型可以从关系属性中获取
                # 实际情况可能需要查询实体存储
                if hasattr(relation, "properties"):
                    source_type = relation.properties.get("source_type", "unknown")
                    target_type = relation.properties.get("target_type", "unknown")

                    # 统计实体类型对
                    pair_key = (source_type, target_type)
                    if pair_key not in entity_pairs:
                        entity_pairs[pair_key] = 0
                    entity_pairs[pair_key] += 1

            # 提取最常见的模式
            patterns["relation_type_patterns"] = dict(
                sorted(relation_types.items(), key=lambda x: x[1], reverse=True)[:10]
            )  # 最多10种类型

            patterns["entity_type_patterns"] = {
                f"{src}->{tgt}": count
                for (src, tgt), count in sorted(
                    entity_pairs.items(), key=lambda x: x[1], reverse=True
                )[:10]  # 最多10种类型对
            }

        except Exception as e:
            logger.warning(f"发现领域迁移模式时出错: {e}")

        return patterns

    def _analyze_entity_alignments(
        self, source_domain: str, target_domain: str, min_confidence: float
    ) -> List[Dict[str, Any]]:
        """
        分析实体对齐

        找出在两个领域中表示相同概念的实体。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            min_confidence: 最小置信度

        Returns:
            实体对齐列表
        """
        alignments = []

        # 使用语义相似度查找对齐实体
        if self.vector_storage.is_available():
            try:
                # 查询源领域实体
                source_entities = self.vector_storage.search(
                    query=f"domain:{source_domain}",
                    filter={"domain": source_domain},
                    n_results=50,  # 限制数量
                )

                # 对每个源实体，查找目标领域中的相似实体
                for source_entity in source_entities:
                    source_id = source_entity.id

                    # 获取实体内容
                    entity_content = self._get_entity_content(source_id)
                    if not entity_content:
                        continue

                    # 在目标领域中搜索
                    similar_entities = self.vector_storage.search(
                        query=entity_content,
                        filter={"domain": target_domain},
                        n_results=5,  # 每个源实体最多5个目标实体
                    )

                    # 添加高相似度的实体
                    for target_entity in similar_entities:
                        if target_entity.score >= min_confidence:
                            alignments.append(
                                {
                                    "source_id": source_id,
                                    "target_id": target_entity.id,
                                    "confidence": target_entity.score,
                                    "similarity_type": "semantic",
                                }
                            )

            except Exception as e:
                logger.warning(f"分析实体对齐时出错: {e}")

        # 基于关系模式的对齐
        # 例如：如果两个实体有类似的关系模式，可能表示相同的概念
        # 这部分可以根据需要扩展

        return alignments

    def _discover_relation_transformations(
        self, relation_instances: List[Dict[str, Any]], relation_mappings: Dict[str, str]
    ) -> Dict[str, Any]:
        """
        发现关系转换规则

        分析关系实例，发现关系类型之间的转换规则。

        Args:
            relation_instances: 关系实例列表
            relation_mappings: 关系映射

        Returns:
            关系转换规则
        """
        # 分析关系转换
        transformation_rules = {
            "direct_mappings": relation_mappings,
            "inferred_mappings": {},
            "transformation_examples": [],
        }

        # 从实例中提取转换示例
        for instance in relation_instances[:10]:  # 最多10个示例
            rel_type = instance.get("relationship_type")
            if not rel_type:
                continue

            # 检查是否有映射关系
            target_type = relation_mappings.get(rel_type)
            if target_type:
                example = {
                    "source_relation": rel_type,
                    "target_relation": target_type,
                    "instance": {
                        "id": instance.get("id"),
                        "source_id": instance.get("source_id"),
                        "target_id": instance.get("target_id"),
                    },
                }
                transformation_rules["transformation_examples"].append(example)

        return transformation_rules

    def _generate_knowledge_transfer_suggestions(
        self,
        source_domain: Dict[str, Any],
        target_domain: Dict[str, Any],
        entity_mappings: Dict[str, Any],
        relation_mappings: Dict[str, Any],
        relation_stats: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """
        生成知识迁移建议

        基于领域特性和连接模式，提供知识迁移建议。

        Args:
            source_domain: 源领域信息
            target_domain: 目标领域信息
            entity_mappings: 实体映射
            relation_mappings: 关系映射
            relation_stats: 关系统计

        Returns:
            知识迁移建议列表
        """
        suggestions = []

        # 基于关系统计的建议
        total_instances = relation_stats.get("total_instances", 0)

        if total_instances == 0:
            # 没有现有关系，建议创建初始映射
            suggestions.append(
                {
                    "type": "create_initial_mapping",
                    "description": f"创建从 {source_domain.get('name')} 到 {target_domain.get('name')} 的初始映射",
                    "priority": "high",
                    "details": "这两个领域之间尚未有关系实例，建议创建初始映射关系，开启跨领域知识连接。",
                }
            )
        elif total_instances < 10:
            # 关系较少，建议扩展映射
            suggestions.append(
                {
                    "type": "expand_mapping",
                    "description": f"扩展从 {source_domain.get('name')} 到 {target_domain.get('name')} 的映射",
                    "priority": "medium",
                    "details": f"这两个领域之间只有 {total_instances} 个关系实例，建议扩展现有的映射关系。",
                }
            )
        else:
            # 关系充足，建议优化映射
            suggestions.append(
                {
                    "type": "optimize_mapping",
                    "description": f"优化从 {source_domain.get('name')} 到 {target_domain.get('name')} 的映射",
                    "priority": "low",
                    "details": f"这两个领域之间已有 {total_instances} 个关系实例，建议优化现有的映射关系以提高质量。",
                }
            )

        # 基于实体映射的建议
        if not entity_mappings:
            suggestions.append(
                {
                    "type": "define_entity_mapping",
                    "description": f"定义从 {source_domain.get('name')} 到 {target_domain.get('name')} 的实体映射",
                    "priority": "high",
                    "details": "缺少实体类型映射规则，这会影响跨领域连接的质量。",
                }
            )

        # 基于关系映射的建议
        if not relation_mappings:
            suggestions.append(
                {
                    "type": "define_relation_mapping",
                    "description": f"定义从 {source_domain.get('name')} 到 {target_domain.get('name')} 的关系映射",
                    "priority": "high",
                    "details": "缺少关系类型映射规则，这会限制跨领域推理的能力。",
                }
            )

        # 添加领域特定的建议
        source_type = source_domain.get("type")
        target_type = target_domain.get("type")

        # 安全领域到代码领域的特殊建议
        if source_type == "security" and target_type == "code":
            suggestions.append(
                {
                    "type": "security_to_code",
                    "description": "将安全漏洞知识应用到代码组件",
                    "priority": "medium",
                    "details": "安全漏洞知识可以帮助识别代码中的潜在问题，建议使用漏洞模式自动扫描代码组件。",
                }
            )

        # Web3领域到安全领域的特殊建议
        elif source_type == "web3" and target_type == "security":
            suggestions.append(
                {
                    "type": "web3_to_security",
                    "description": "将Web3合约模式与安全漏洞关联",
                    "priority": "medium",
                    "details": "Web3智能合约中的特定模式可能对应安全漏洞，建议建立模式与漏洞的映射关系。",
                }
            )

        return suggestions

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        # 计算运行时间
        uptime = time.time() - self.stats["start_time"]

        # 计算衍生统计信息
        stats = self.stats.copy()
        stats["uptime"] = uptime

        # 计算缓存命中率
        total_searches = stats["total_inferences"]
        if total_searches > 0:
            # 缓存大小
            stats["entity_domain_cache_size"] = len(self.entity_domain_cache)
            stats["connection_cache_size"] = len(self.connection_cache)
            stats["semantic_cache_size"] = len(self.semantic_cache)

            # 语义搜索成功率
            semantic_searches = stats["semantic_searches"]
            if semantic_searches > 0:
                stats["semantic_success_rate"] = (
                    stats["successful_semantic_matches"] / semantic_searches
                )

        # 计算平均处理时间
        if total_searches > 0:
            stats["avg_processing_time"] = stats["total_processing_time"] / total_searches

        return stats

    def _clear_caches(self) -> None:
        """清除所有缓存"""
        self.entity_domain_cache.clear()
        self.connection_cache.clear()
        self.semantic_cache.clear()
        logger.debug("已清除所有缓存")

    def clear_cache(self, cache_type: str = "all") -> Dict[str, Any]:
        """
        清除缓存

        Args:
            cache_type: 缓存类型 (all, entity_domain, connection, semantic)

        Returns:
            清除结果
        """
        result = {"cleared": True, "cache_type": cache_type}

        if cache_type == "all":
            self._clear_caches()
        elif cache_type == "entity_domain":
            self.entity_domain_cache.clear()
        elif cache_type == "connection":
            self.connection_cache.clear()
        elif cache_type == "semantic":
            self.semantic_cache.clear()
        else:
            result["cleared"] = False
            result["error"] = f"无效的缓存类型: {cache_type}"

        return result

    def add_finding(self, domain: str, finding: Dict[str, Any]) -> None:
        """添加来自某个域的发现结果(适配器方法)

        Args:
            domain: 来源域名称
            finding: 发现结果字典
        """
        if not hasattr(self, "_findings_buffer"):
            self._findings_buffer: Dict[str, list] = {}
        self._findings_buffer.setdefault(domain, []).append(finding)

    def analyze_cross_domain(self, target_domain: str = "") -> Dict[str, Any]:
        """分析跨域相关性(适配器方法)

        Args:
            target_domain: 目标域名称，如果指定则只分析与该域的相关性

        Returns:
            包含correlations、domains、mode和total的字典
        """
        if not hasattr(self, "_findings_buffer") or not self._findings_buffer:
            return {"correlations": [], "domains": [], "mode": "empty"}

        correlations = []
        domains = list(self._findings_buffer.keys())
        for i, d1 in enumerate(domains):
            for d2 in domains[i + 1 :]:
                if target_domain and d2 != target_domain and d1 != target_domain:
                    continue
                for f1 in self._findings_buffer[d1][:10]:
                    for f2 in self._findings_buffer[d2][:10]:
                        if f1.get("severity") in ("critical", "high") or f2.get("severity") in (
                            "critical",
                            "high",
                        ):
                            correlations.append(
                                {
                                    "source_domain": d1,
                                    "target_domain": d2,
                                    "source_finding": f1.get("title", str(f1)[:80]),
                                    "target_finding": f2.get("title", str(f2)[:80]),
                                    "confidence": 0.6,
                                }
                            )
        return {
            "correlations": correlations,
            "domains": domains,
            "mode": "buffer",
            "total": len(correlations),
        }

    def close(self) -> None:
        """关闭跨领域连接器"""
        # 清除缓存
        self._clear_caches()

        logger.info("跨领域连接器已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器和图查询
    relation_manager = RelationManager()
    graph_query = GraphQuery(relation_manager=relation_manager)
    vector_storage = VectorStorageManager()

    # 创建跨领域连接器
    connector = CrossDomainConnector(
        relation_manager=relation_manager, graph_query=graph_query, vector_storage=vector_storage
    )

    # 查找跨领域连接
    result = connector.find_connections("entity1")
    print(f"查找到 {result.conclusion.get('connection_count', 0)} 个跨领域连接")

    # 关闭连接器
