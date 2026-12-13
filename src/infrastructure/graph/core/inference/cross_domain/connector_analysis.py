"""关系分析 + 语义增强 — 从 connector.py 拆分（T4，Cycle 4）。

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


class ConnectorAnalysisMixin:
    """关系分析 + 语义增强（mixin）。"""

    def _determine_relation_type(
        self,
        source_id: str,
        target_id: str,
        source_domain: str,
        target_domain: str,
        search_result: Any,
    ) -> Tuple[str, float]:
        """
        确定最合适的关系类型

        分析源实体和目标实体，确定最合适的关系类型及置信度。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            source_domain: 源实体领域
            target_domain: 目标实体领域
            search_result: 搜索结果

        Returns:
            关系类型和置信度的元组
        """
        # 默认关系类型和置信度
        default_relation_type = RelationType.RELATED_TO.value
        default_confidence = 0.7

        # 检查元数据中是否有建议的关系类型
        if search_result.metadata and "suggested_relation" in search_result.metadata:
            suggested_relation = search_result.metadata["suggested_relation"]
            # 验证关系类型是否有效
            try:
                RelationType(suggested_relation)
                return suggested_relation, 0.9  # 高置信度
            except (ValueError, TypeError):
                pass

        # 检查我们是否有预定义的领域间关系映射
        domain_relation_mappings = self.config.get("domain_relation_mappings", {})
        domain_pair_key = f"{source_domain}:{target_domain}"

        if domain_pair_key in domain_relation_mappings:
            relation_type = domain_relation_mappings[domain_pair_key]
            try:
                RelationType(relation_type)
                return relation_type, 0.85  # 相当高的置信度
            except (ValueError, TypeError):
                pass

        # 尝试根据实体类型确定关系
        source_type = self._get_entity_type(source_id)
        target_type = self._get_entity_type(target_id)

        if source_type and target_type:
            entity_relation_mappings = self.config.get("entity_relation_mappings", {})
            type_pair_key = f"{source_type}:{target_type}"

            if type_pair_key in entity_relation_mappings:
                relation_type = entity_relation_mappings[type_pair_key]
                try:
                    RelationType(relation_type)
                    return relation_type, 0.8  # 较高置信度
                except (ValueError, TypeError):
                    pass

        # 分析两个实体之间的关系（如果有）
        existing_relations = self._find_existing_relations(source_id, target_id)
        if existing_relations:
            # 使用已存在的关系类型
            relation_type = existing_relations[0].relationship_type.value
            return relation_type, 0.95  # 很高的置信度

        # 检查语义相似度的类型
        if (
            hasattr(search_result, "search_metadata")
            and "strategy" in search_result.search_metadata
        ):
            strategy = search_result.search_metadata["strategy"]

            # 根据不同的策略选择关系类型
            if strategy == "domain_specific":
                return RelationType.BELONGS_TO.value, 0.75
            if strategy == "attribute_based":
                return RelationType.HAS_ATTRIBUTE.value, 0.7
            if strategy == "expanded":
                return RelationType.CONNECTED_TO.value, 0.65

        # 使用默认关系类型
        return default_relation_type, default_confidence

    def _get_entity_type(self, entity_id: str) -> Optional[str]:
        """
        获取实体类型

        尝试获取实体的类型信息。

        Args:
            entity_id: 实体ID

        Returns:
            实体类型或None
        """
        # 尝试从向量存储获取实体信息
        if self.vector_storage.is_available():
            try:
                entity_info = self.vector_storage.get_by_id(entity_id)
                if (
                    entity_info
                    and hasattr(entity_info, "metadata")
                    and "type" in entity_info.metadata
                ):
                    return entity_info.metadata["type"]
            except Exception:
                pass

        # 尝试从关系中推断类型
        relations = self.relation_manager.get_entity_relations(entity_id, direction="both")
        for relation in relations:
            # 检查关系属性是否包含类型信息
            if hasattr(relation, "properties") and relation.properties:
                properties = relation.properties
                if "source_type" in properties and entity_id == relation.source_id:
                    return properties["source_type"]
                if "target_type" in properties and entity_id == relation.target_id:
                    return properties["target_type"]

        return None

    def _find_existing_relations(self, source_id: str, target_id: str) -> List[Any]:
        """
        查找已存在的关系

        检查两个实体之间是否已存在关系。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID

        Returns:
            关系列表
        """
        # 查询从源实体到目标实体的关系
        outgoing_relations = self.relation_manager.get_entity_relations(
            source_id, direction="outgoing"
        )
        existing_relations = [rel for rel in outgoing_relations if rel.target_id == target_id]

        # 如果没有从源到目标的关系，检查从目标到源的关系
        if not existing_relations:
            incoming_relations = self.relation_manager.get_entity_relations(
                source_id, direction="incoming"
            )
            existing_relations = [rel for rel in incoming_relations if rel.source_id == target_id]

        return existing_relations

    def _calculate_semantic_confidence(
        self,
        similarity_score: float,
        relation_confidence: float,
        strategy: str,
        domain_relevance: float,
    ) -> float:
        """
        计算语义连接置信度

        综合多种因素计算语义连接的最终置信度。

        Args:
            similarity_score: 语义相似度分数
            relation_confidence: 关系类型置信度
            strategy: 查询策略
            domain_relevance: 领域相关性

        Returns:
            最终置信度
        """
        # 为不同的策略分配权重，可以从配置中读取
        strategy_weights = self.config.get(
            "confidence_strategy_weights",
            {
                "basic": 1.0,
                "expanded": 1.1,
                "contextual": 1.2,
                "domain_specific": 1.25,
                "attribute_based": 1.15,
                "hybrid": 1.3,
            },
        )

        # 获取策略权重，默认为1.0
        strategy_weight = strategy_weights.get(strategy, 1.0)

        # 计算加权置信度
        confidence_factors = [
            similarity_score * 0.4,  # 语义相似度占40%
            relation_confidence * 0.3,  # 关系置信度占30%
            domain_relevance * 0.2,  # 领域相关性占20%
            strategy_weight * 0.1,  # 策略权重占10%
        ]

        # 计算最终置信度
        final_confidence = sum(confidence_factors)

        # 确保置信度在0-1范围内
        return max(0.1, min(0.95, final_confidence))

    def _generate_semantic_connection_description(
        self,
        source_id: str,
        target_id: str,
        source_domain: str,
        target_domain: str,
        relation_type: str,
        confidence: float,
        search_result: Any,
    ) -> str:
        """
        生成语义连接描述

        生成丰富的语义连接描述文本。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            source_domain: 源实体领域
            target_domain: 目标实体领域
            relation_type: 关系类型
            confidence: 置信度
            search_result: 搜索结果

        Returns:
            连接描述
        """
        # 获取目标实体名称或类型
        target_name = "未知"
        target_type = "未知"
        if hasattr(search_result, "metadata") and search_result.metadata:
            metadata = search_result.metadata
            target_name = metadata.get("name", metadata.get("title", target_id))
            target_type = metadata.get("type", "实体")

        # 关系类型的自然语言表述
        relation_desc = {
            "related_to": "与...相关",
            "affects": "影响",
            "similar_to": "类似于",
            "connected_to": "连接到",
            "belongs_to": "属于",
            "has_attribute": "具有属性",
            "depends_on": "依赖于",
            "implements": "实现",
            "exploits": "利用",
            "mitigates": "缓解",
        }.get(relation_type.lower(), "关联到")

        # 置信度的文字表述
        confidence_desc = ""
        if confidence >= 0.85:
            confidence_desc = "高置信度"
        elif confidence >= 0.7:
            confidence_desc = "中等置信度"
        else:
            confidence_desc = "低置信度"

        # 查询策略描述
        strategy = "基础查询"
        if (
            hasattr(search_result, "search_metadata")
            and "strategy" in search_result.search_metadata
        ):
            strategy_map = {
                "basic": "基础特征查询",
                "expanded": "扩展关系查询",
                "contextual": "上下文丰富查询",
                "domain_specific": "领域特定查询",
                "attribute_based": "属性特征查询",
                "hybrid": "混合策略查询",
            }
            strategy = strategy_map.get(search_result.search_metadata["strategy"], "基础查询")

        # 构建描述
        return (
            f"通过语义相似度 ({confidence:.2f}, {confidence_desc}) "
            f"{relation_desc} {target_domain} 领域的 {target_type} '{target_name}', "
            f"使用 {strategy} "
            f"[{source_domain} → {target_domain}]"
        )

    def _enhance_semantic_connections(
        self, connections: List[Dict[str, Any]], source_id: str, source_domain: DomainType
    ) -> List[Dict[str, Any]]:
        """
        增强语义连接

        对语义连接进行后处理和增强，添加更多上下文和细节。

        Args:
            connections: 连接列表
            source_id: 源实体ID
            source_domain: 源实体领域

        Returns:
            增强后的连接列表
        """
        if not connections:
            return []

        # 创建相关指标
        enhanced_connections = []

        # 按置信度排序
        sorted_connections = sorted(connections, key=lambda x: x.get("confidence", 0), reverse=True)

        # 识别连接集群
        clusters = self._identify_connection_clusters(sorted_connections)

        # 增强每个连接
        for connection in sorted_connections:
            # 深拷贝连接对象，避免修改原始对象
            enhanced = connection.copy()

            # 添加到对应的集群
            cluster_id = self._find_connection_cluster(connection, clusters)
            if cluster_id is not None:
                enhanced["cluster_id"] = cluster_id
                enhanced["cluster_size"] = len(clusters[cluster_id])

                # 为簇中的连接添加相关连接信息
                related_connections = []
                for related_conn in clusters[cluster_id]:
                    if related_conn.get("target_id") != connection.get("target_id"):
                        related_connections.append(
                            {
                                "target_id": related_conn.get("target_id"),
                                "relation_type": related_conn.get("relation_type"),
                                "confidence": related_conn.get("confidence"),
                            }
                        )

                if related_connections:
                    enhanced["related_connections"] = related_connections[:3]  # 最多添加3个相关连接

            # 尝试添加上下文信息
            try:
                context_info = self._get_connection_context(
                    connection.get("source_id"),
                    connection.get("target_id"),
                    connection.get("relation_type"),
                )

                if context_info:
                    enhanced["context"] = context_info
            except Exception as e:
                logger.debug(f"获取连接上下文时出错: {e}")

            enhanced_connections.append(enhanced)

        return enhanced_connections

    def _identify_connection_clusters(
        self, connections: List[Dict[str, Any]]
    ) -> Dict[int, List[Dict[str, Any]]]:
        """
        识别连接集群

        根据关系类型、目标领域等因素将连接分组成集群。

        Args:
            connections: 连接列表

        Returns:
            集群字典 (集群ID -> 连接列表)
        """
        clusters = {}  # 集群ID -> 连接列表

        # 按关系类型和目标领域分组
        grouped_connections = {}
        for connection in connections:
            relation_type = connection.get("relation_type")
            target_domain = connection.get("target_domain")

            # 创建组键
            group_key = f"{relation_type}:{target_domain}"

            if group_key not in grouped_connections:
                grouped_connections[group_key] = []

            grouped_connections[group_key].append(connection)

        # 创建集群
        cluster_id = 0
        for group_key, group_connections in grouped_connections.items():
            if len(group_connections) >= 2:
                # 多个连接形成一个集群
                clusters[cluster_id] = group_connections
                cluster_id += 1
            else:
                # 单个连接形成独立集群
                for connection in group_connections:
                    clusters[cluster_id] = [connection]
                    cluster_id += 1

        return clusters

    def _find_connection_cluster(
        self, connection: Dict[str, Any], clusters: Dict[int, List[Dict[str, Any]]]
    ) -> Optional[int]:
        """
        查找连接所属的集群

        Args:
            connection: 连接对象
            clusters: 集群字典

        Returns:
            集群ID或None
        """
        for cluster_id, cluster_connections in clusters.items():
            if any(
                conn.get("target_id") == connection.get("target_id") for conn in cluster_connections
            ):
                return cluster_id

        return None

    def _get_connection_context(
        self, source_id: str, target_id: str, relation_type: str
    ) -> Optional[Dict[str, Any]]:
        """
        获取连接上下文

        收集与连接相关的上下文信息，如共同相关的实体等。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型

        Returns:
            上下文信息字典或None
        """
        context = {}

        # 获取源实体和目标实体的关系
        source_relations = self.relation_manager.get_entity_relations(source_id, direction="both")
        target_relations = self.relation_manager.get_entity_relations(target_id, direction="both")

        # 查找共同相关的实体
        source_related_entities = set()
        for relation in source_relations:
            if relation.source_id == source_id:
                source_related_entities.add(relation.target_id)
            else:
                source_related_entities.add(relation.source_id)

        target_related_entities = set()
        for relation in target_relations:
            if relation.source_id == target_id:
                target_related_entities.add(relation.target_id)
            else:
                target_related_entities.add(relation.source_id)

        # 计算共同关联的实体
        common_entities = source_related_entities.intersection(target_related_entities)
        if common_entities:
            context["common_entities"] = list(common_entities)[:5]  # 最多5个共同实体
            context["common_entity_count"] = len(common_entities)

        # 如果有共同实体，这增加了关系的可信度
        if common_entities:
            context["strengthens_confidence"] = True

        return context if context else None

    def _get_entity_semantic_info(self, entity_id: str) -> Dict[str, Any]:
        """
        获取实体的语义信息

        收集实体的丰富信息，用于构建更有效的语义查询。

        Args:
            entity_id: 实体ID

        Returns:
            实体语义信息字典
        """
        # 初始化结果
        entity_info = {"id": entity_id, "attributes": {}, "relations": []}

        # 获取实体的关系
        relations = self.relation_manager.get_entity_relations(entity_id, direction="both")
        if not relations:
            return entity_info

        # 提取关系信息
        for relation in relations:
            rel_info = {
                "type": relation.relationship_type.value,
                "direction": "outgoing" if relation.source_id == entity_id else "incoming",
                "other_id": (
                    relation.target_id if relation.source_id == entity_id else relation.source_id
                ),
            }

            # 如果关系有属性，添加到关系信息中
            if hasattr(relation, "properties") and relation.properties:
                props = {}
                # 只收集关键属性
                for key in ["name", "description", "type", "category", "value"]:
                    if key in relation.properties:
                        props[key] = relation.properties[key]

                if props:
                    rel_info["properties"] = props

            entity_info["relations"].append(rel_info)

        # 以后可以扩展为从实体存储中获取实体属性
        # 例如: entity = self.entity_store.get_entity(entity_id)

        return entity_info

    def _build_semantic_query(
        self, entity_info: Dict[str, Any], source_domain: DomainType, strategy: str
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        构建语义查询

        根据不同的策略构建语义查询，以提高跨领域连接的质量。

        Args:
            entity_info: 实体信息
            source_domain: 源实体领域
            strategy: 查询策略

        Returns:
            查询字符串和搜索配置的元组
        """
        entity_id = entity_info.get("id", "")
        domain = entity_info.get("domain", source_domain.value)
        entity_type = entity_info.get("type", "unknown")

        # 默认搜索配置
        search_config = {"n_results": self.connector_config.connection_limit}

        # 根据策略构建查询
        if strategy == "basic":
            # 基本查询：使用实体ID和领域
            query = f"实体: {entity_id} 领域: {domain} 类型: {entity_type}"

        elif strategy == "expanded":
            # 扩展查询：包含关系信息
            relations = entity_info.get("relations", [])
            if not relations:
                return None, {}

            relation_texts = []
            for i, rel in enumerate(relations[:5]):  # 限制使用的关系数量
                other_id = rel.get("other_id", "")
                rel_type = rel.get("type", "")
                direction = rel.get("direction", "")

                if direction == "outgoing":
                    relation_texts.append(f"{rel_type} -> {other_id}")
                else:
                    relation_texts.append(f"{other_id} -> {rel_type}")

            relations_str = ", ".join(relation_texts)
            query = f"实体: {entity_id} 领域: {domain} 类型: {entity_type} 关系: [{relations_str}]"

        elif strategy == "contextual":
            # 上下文查询：使用关系描述创建更丰富的查询
            attributes = entity_info.get("attributes", {})
            relations = entity_info.get("relations", [])

            context_elements = []

            # 添加属性信息
            for attr_name, attr_value in attributes.items():
                if isinstance(attr_value, str):
                    context_elements.append(f"{attr_name}: {attr_value}")

            # 添加关系信息（带有属性）
            for rel in relations[:3]:  # 限制使用的关系数量
                rel_type = rel.get("type", "")
                other_id = rel.get("other_id", "")
                direction = rel.get("direction", "")
                properties = rel.get("properties", {})

                rel_desc = f"与 {other_id} 有 {rel_type} 关系"
                if properties:
                    props_str = ", ".join([f"{k}: {v}" for k, v in properties.items()])
                    rel_desc += f" ({props_str})"

                context_elements.append(rel_desc)

            if not context_elements:
                return None, {}

            context_str = " | ".join(context_elements)
            query = f"领域: {domain} 上下文: {context_str}"

            # 为上下文查询增加结果数量
            search_config["n_results"] = self.connector_config.connection_limit * 2

        else:
            # 未知策略
            return None, {}

        return query, search_config

    def _get_semantic_threshold(self, strategy: str) -> float:
        """
        获取语义阈值

        不同查询策略使用不同的相似度阈值。

        Args:
            strategy: 查询策略

        Returns:
            相似度阈值
        """
        # 从配置获取策略特定的阈值
        threshold_config = self.config.get("semantic_thresholds", {})

        if strategy in threshold_config:
            return threshold_config[strategy]

        # 使用默认阈值
        return self.connector_config.semantic_threshold

    def _deduplicate_search_results(self, results: List[SearchResult]) -> List[SearchResult]:
        """
        去重并排序搜索结果

        Args:
            results: 搜索结果列表

        Returns:
            去重后的结果列表
        """
        # 创建ID到最高得分结果的映射
        best_results = {}

        for result in results:
            result_id = result.id

            if result_id not in best_results or result.score > best_results[result_id].score:
                best_results[result_id] = result

        # 转换为列表并按分数排序
        unique_results = list(best_results.values())
        unique_results.sort(key=lambda x: x.score, reverse=True)

        return unique_results
