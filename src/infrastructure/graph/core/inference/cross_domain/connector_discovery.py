"""连接发现 + 搜索/查询处理 — 从 connector.py 拆分（T4，Cycle 4）。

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


class ConnectorDiscoveryMixin:
    """连接发现 + 搜索/查询处理（mixin）。"""

    def find_connections(
        self, source_id: str, domains: List[str] = None, max_connections: int = 10
    ) -> InferenceResult:
        """
        查找跨领域连接

        Args:
            source_id: 源实体ID
            domains: 目标领域列表
            max_connections: 最大连接数

        Returns:
            推理结果
        """
        start_time = time.time()

        # 如果未指定领域，使用所有领域
        if not domains:
            domains = [domain.value for domain in DomainType]

        # 限制连接数
        if max_connections <= 0:
            max_connections = self.connector_config.connection_limit

        # 检查缓存
        cache_key = f"{source_id}_{'-'.join(sorted(domains))}"
        if cache_key in self.connection_cache:
            logger.debug(f"使用缓存的连接结果: {cache_key}")
            return self.connection_cache[cache_key]

        # 查找源实体的领域
        source_domain = self._identify_entity_domain(source_id)
        if not source_domain:
            logger.warning(f"无法确定实体 {source_id} 的领域")
            result = InferenceResult(
                conclusion={"error": "无法确定源实体的领域"},
                confidence=0.0,
                explanation="无法确定源实体的领域，无法建立跨领域连接。",
                inference_type="cross_domain:error",
            )
            return result

        # 收集潜在的跨领域连接
        connections = []
        evidence = []

        # 尝试使用不同方法查找连接
        # 1. 基于已定义的领域连接
        predefined_connections = self._find_predefined_connections(
            source_id, source_domain, domains
        )
        if predefined_connections:
            connections.extend(predefined_connections)
            evidence.append({"type": "predefined", "connections": len(predefined_connections)})

        # 2. 基于关系路径
        path_connections = self._find_path_connections(source_id, source_domain, domains)
        if path_connections:
            connections.extend(path_connections)
            evidence.append({"type": "path", "connections": len(path_connections)})

        # 3. 基于语义相似度
        if self.connector_config.use_vector_search and self.vector_storage.is_available():
            semantic_connections = self._find_semantic_connections(
                source_id, source_domain, domains
            )
            if semantic_connections:
                connections.extend(semantic_connections)
                evidence.append({"type": "semantic", "connections": len(semantic_connections)})

        # 4. 传递推理（如果启用）
        if self.connector_config.transitive_inference:
            transitive_connections = self._find_transitive_connections(
                source_id, source_domain, domains
            )
            if transitive_connections:
                connections.extend(transitive_connections)
                evidence.append({"type": "transitive", "connections": len(transitive_connections)})

        # 去重和限制数量
        unique_connections = self._deduplicate_connections(connections)
        if len(unique_connections) > max_connections:
            unique_connections = unique_connections[:max_connections]

        # 计算整体置信度
        confidence = 0.0
        if unique_connections:
            confidence = sum(conn.get("confidence", 0.0) for conn in unique_connections) / len(
                unique_connections
            )

        # 创建推理结果
        result = InferenceResult(
            conclusion={
                "source_id": source_id,
                "source_domain": source_domain.value,
                "target_domains": domains,
                "connections": unique_connections,
                "connection_count": len(unique_connections),
            },
            confidence=confidence,
            evidence=evidence,
            explanation=f"从实体 {source_id} ({source_domain.value} 领域) 发现了 {len(unique_connections)} 个跨领域连接。",
            inference_type="cross_domain:connections",
        )

        # 缓存结果
        self.connection_cache[cache_key] = result

        # 更新统计信息
        self.stats["total_inferences"] += 1
        if unique_connections:
            self.stats["successful_connections"] += 1

            domain_key = source_domain.value
            if domain_key not in self.stats["connection_by_domain"]:
                self.stats["connection_by_domain"][domain_key] = 0
            self.stats["connection_by_domain"][domain_key] += 1

        # 记录处理时间
        processing_time = time.time() - start_time
        self.stats["total_processing_time"] += processing_time

        logger.info(
            f"为实体 {source_id} ({source_domain.value}) 找到了 {len(unique_connections)} 个跨领域连接，耗时 {processing_time:.2f}秒"
        )
        return result

    def _identify_entity_domain(self, entity_id: str) -> Optional[DomainType]:
        """确定实体所属的领域"""
        # 检查缓存
        if entity_id in self.entity_domain_cache:
            return self.entity_domain_cache[entity_id]

        # 获取实体的关系
        relations = self.relation_manager.get_entity_relations(entity_id, direction="both")

        if not relations:
            return None

        # 提取关系类型
        relation_types = set()
        for relation in relations:
            relation_types.add(relation.relation_type.value)

        # 在领域中查找匹配的关系类型
        best_match = None
        best_score = 0

        for domain_id, domain_info in self.connector_config.domains.items():
            # 计算关系类型匹配度
            domain_relation_types = set(domain_info.relation_types)
            matches = domain_relation_types.intersection(relation_types)

            if matches:
                score = len(matches) / len(domain_relation_types) if domain_relation_types else 0
                if score > best_score:
                    best_score = score
                    best_match = domain_info.type

        # 缓存结果
        if best_match:
            self.entity_domain_cache[entity_id] = best_match

        return best_match

    def _find_predefined_connections(
        self, source_id: str, source_domain: DomainType, target_domains: List[str]
    ) -> List[Dict[str, Any]]:
        """查找预定义的领域连接"""
        connections = []

        # 找出合适的领域连接
        domain_connections = []
        for conn in self.connector_config.connections:
            # 检查源领域是否匹配
            if conn.source_domain != source_domain:
                continue

            # 检查目标领域是否在目标列表中
            if conn.target_domain.value not in target_domains:
                continue

            domain_connections.append(conn)

        # 如果没有预定义连接，返回空
        if not domain_connections:
            return []

        # 对于每个领域连接，查找潜在的目标实体
        for domain_conn in domain_connections:
            target_domain_info = self.connector_config.domains.get(domain_conn.target_domain.value)
            if not target_domain_info:
                continue

            # 获取映射规则
            mapping_rules = domain_conn.mapping_rules

            # 获取源实体的关系
            source_relations = self.relation_manager.get_entity_relations(
                source_id, direction="outgoing"
            )

            # 使用映射规则查找潜在目标
            for relation in source_relations:
                # 检查关系是否有映射
                source_relation_type = relation.relation_type.value
                if "relation_mappings" not in mapping_rules:
                    continue

                relation_mappings = mapping_rules["relation_mappings"]
                if source_relation_type not in relation_mappings:
                    continue

                # 获取映射的目标关系类型
                target_relation_type = relation_mappings[source_relation_type]

                # 检查目标实体是否属于目标领域
                target_id = relation.target_id
                target_domain = self._identify_entity_domain(target_id)

                if target_domain and target_domain == domain_conn.target_domain:
                    # 创建连接
                    connections.append(
                        {
                            "source_id": source_id,
                            "target_id": target_id,
                            "relation_type": domain_conn.relation_type.value,
                            "source_domain": source_domain.value,
                            "target_domain": domain_conn.target_domain.value,
                            "confidence": domain_conn.confidence,
                            "connection_type": "predefined",
                            "description": f"通过预定义规则 '{domain_conn.description}' 建立连接",
                        }
                    )

        return connections

    def _find_path_connections(
        self, source_id: str, source_domain: DomainType, target_domains: List[str]
    ) -> List[Dict[str, Any]]:
        """基于路径查找跨领域连接"""
        connections = []

        # 获取源实体的邻居
        neighbors_result = self.graph_query.get_neighbors(source_id, direction="both")

        # 检查邻居实体的领域
        for relation_group in [
            neighbors_result.get("outgoing", []),
            neighbors_result.get("incoming", []),
        ]:
            for relation_dict in relation_group:
                # 获取目标实体ID
                if "source_id" in relation_dict and relation_dict["source_id"] != source_id:
                    target_id = relation_dict["source_id"]
                elif "target_id" in relation_dict and relation_dict["target_id"] != source_id:
                    target_id = relation_dict["target_id"]
                else:
                    continue

                # 确定目标实体的领域
                target_domain = self._identify_entity_domain(target_id)
                if not target_domain:
                    continue

                # 检查是否为不同领域
                if target_domain != source_domain and target_domain.value in target_domains:
                    # 获取关系类型
                    relation_type = relation_dict.get("relation_type", "related_to")

                    # 创建连接
                    connections.append(
                        {
                            "source_id": source_id,
                            "target_id": target_id,
                            "relation_type": relation_type,
                            "source_domain": source_domain.value,
                            "target_domain": target_domain.value,
                            "confidence": 0.7,  # 默认置信度
                            "connection_type": "path",
                            "description": f"通过直接关系 '{relation_type}' 建立连接",
                        }
                    )

        # 探索二阶连接
        if len(connections) < self.connector_config.connection_limit:
            # 获取源实体的子图
            subgraph = self.graph_query.explore_subgraph(
                center_id=source_id, max_depth=2, max_nodes=50
            )

            # 分析子图中的实体和关系
            nodes = subgraph.get("nodes", [])
            edges = subgraph.get("edges", [])

            # 构建节点索引
            node_index = {}
            for node in nodes:
                node_id = node.get("id")
                if node_id:
                    node_index[node_id] = node

            # 构建边索引
            edge_source_index = {}  # 源ID -> 边列表
            edge_target_index = {}  # 目标ID -> 边列表

            for edge in edges:
                source_id_edge = edge.get("source_id")
                target_id_edge = edge.get("target_id")

                if source_id_edge:
                    if source_id_edge not in edge_source_index:
                        edge_source_index[source_id_edge] = []
                    edge_source_index[source_id_edge].append(edge)

                if target_id_edge:
                    if target_id_edge not in edge_target_index:
                        edge_target_index[target_id_edge] = []
                    edge_target_index[target_id_edge].append(edge)

            # 寻找两步路径
            for node_id in node_index:
                # 跳过源实体
                if node_id == source_id:
                    continue

                # 确定节点领域
                node_domain = self._identify_entity_domain(node_id)
                if (
                    not node_domain
                    or node_domain == source_domain
                    or node_domain.value not in target_domains
                ):
                    continue

                # 查找从源到该节点的路径
                paths = self.graph_query.find_path(source_id, node_id, max_depth=2)

                for path in paths:
                    if path and len(path) == 2:  # 两步路径
                        # 获取中间节点
                        intermediate_relation = path[0]
                        target_relation = path[1]

                        # 获取中间节点的ID
                        if "target_id" in intermediate_relation:
                            intermediate_id = intermediate_relation["target_id"]
                        else:
                            continue

                        # 创建连接
                        connections.append(
                            {
                                "source_id": source_id,
                                "target_id": node_id,
                                "intermediate_id": intermediate_id,
                                "relation_type": "related_to",  # 默认关系类型
                                "source_domain": source_domain.value,
                                "target_domain": node_domain.value,
                                "confidence": 0.6,  # 较低置信度
                                "connection_type": "path_2step",
                                "description": f"通过中间节点 {intermediate_id} 建立连接",
                            }
                        )

        return connections

    def _find_semantic_connections(
        self, source_id: str, source_domain: DomainType, target_domains: List[str]
    ) -> List[Dict[str, Any]]:
        """
        基于语义相似度查找跨领域连接

        利用向量嵌入和语义搜索发现在不同领域间具有相似语义的实体，
        支持多种语义特征提取策略，增强知识图谱的跨领域连接能力。

        Args:
            source_id: 源实体ID
            source_domain: 源实体所属领域
            target_domains: 目标领域列表

        Returns:
            跨领域连接列表
        """
        start_time = time.time()
        connections = []

        # 检查向量存储是否可用
        if not self.vector_storage.is_available():
            logger.warning("向量存储不可用，无法执行语义搜索")
            return []

        # 检查缓存
        cache_key = f"semantic_{source_id}_{'-'.join(sorted(target_domains))}"
        if cache_key in self.semantic_cache:
            logger.debug(f"使用缓存的语义搜索结果: {cache_key}")
            return self.semantic_cache[cache_key]

        # 更新统计信息
        self.stats["semantic_searches"] += 1

        # 获取源实体的全面语义内容
        entity_content = self._get_entity_content(source_id)

        # 获取源实体的结构化语义信息
        entity_info = self._get_entity_semantic_info(source_id)

        # 如果没有获取到任何结构化信息，尝试使用基本信息
        if not entity_info:
            entity_info = {
                "id": source_id,
                "domain": source_domain.value,
                "type": "unknown",
            }

        # 高级查询生成策略
        query_strategies = self.config.get(
            "semantic_query_strategies",
            [
                "basic",  # 基本特征查询
                "expanded",  # 扩展关系查询
                "contextual",  # 上下文丰富查询
                "domain_specific",  # 领域特定查询
                "attribute_based",  # 属性特征查询
                "hybrid",  # 混合策略查询
            ],
        )

        # 汇总搜索结果
        search_results_combined = []
        strategy_success_count = {}

        # 使用多种查询策略执行搜索
        for strategy in query_strategies:
            # 跳过不支持的策略
            if strategy not in self._get_supported_query_strategies():
                logger.debug(f"跳过不支持的查询策略: {strategy}")
                continue

            # 根据策略构建查询
            query, search_config = self._build_semantic_query(
                entity_info=entity_info,
                source_domain=source_domain,
                strategy=strategy,
                entity_content=entity_content,
            )

            if not query:
                continue

            logger.debug(f"执行语义搜索，策略: {strategy}, 查询: '{query[:50]}...'")

            # 构建高级领域过滤条件
            filter_config = self._build_domain_filter(
                source_domain, target_domains, strategy, search_config
            )

            # 确定结果数量并应用策略特定调整
            n_results = self._determine_result_count(strategy, search_config)

            # 执行语义搜索，使用更多向量搜索参数
            try:
                # 获取策略特定的搜索参数
                search_params = self._get_search_params_for_strategy(strategy, search_config)

                search_results = self.vector_storage.search(
                    query=query, filter=filter_config, n_results=n_results, **search_params
                )

                # 为每个结果添加丰富的元数据
                for result in search_results:
                    if not hasattr(result, "search_metadata"):
                        result.search_metadata = {}

                    # 记录查询策略及其他元信息
                    result.search_metadata.update(
                        {
                            "strategy": strategy,
                            "query": query[:100] + "..." if len(query) > 100 else query,
                            "search_time": time.time() - start_time,
                            "filter": str(filter_config),
                        }
                    )

                # 将结果添加到汇总结果集
                search_results_combined.extend(search_results)

                # 记录策略成功数
                strategy_success_count[strategy] = len(search_results)
                logger.debug(f"策略 '{strategy}' 找到 {len(search_results)} 个结果")

            except Exception as e:
                logger.warning(f"执行语义搜索时出错 (策略: {strategy}): {e}")

        # 高级结果处理：去重、排序、评分调整
        processed_results = self._process_search_results(
            search_results_combined, source_domain, target_domains, strategy_success_count
        )

        # 处理搜索结果并创建连接
        successful_matches = 0
        processed_targets = set()  # 用于跟踪已处理的目标实体

        for result in processed_results:
            # 获取该查询策略的阈值
            threshold = self._get_semantic_threshold(
                result.search_metadata.get("strategy", "basic")
                if hasattr(result, "search_metadata")
                else "basic"
            )

            # 检查相似度是否达到阈值
            if result.score < threshold:
                continue

            # 获取目标实体ID
            target_id = result.id

            # 跳过已处理的目标
            if target_id in processed_targets:
                continue

            processed_targets.add(target_id)

            # 获取目标领域
            target_domain_str = result.metadata.get("domain") if result.metadata else None
            if not target_domain_str:
                continue

            try:
                target_domain = DomainType(target_domain_str)
            except ValueError:
                continue

            # 确保目标领域在目标列表中
            if target_domain.value not in target_domains:
                continue

            successful_matches += 1

            # 确定最合适的关系类型
            relation_type, relation_confidence = self._determine_relation_type(
                source_id, target_id, source_domain.value, target_domain.value, result
            )

            # 调整最终置信度，融合多种因素
            final_confidence = self._calculate_semantic_confidence(
                result.score,  # 基础语义相似度
                relation_confidence,  # 关系类型置信度
                (
                    result.search_metadata.get("strategy", "basic")
                    if hasattr(result, "search_metadata")
                    else "basic"
                ),  # 查询策略
                self._get_domain_relevance(
                    source_domain.value, target_domain.value, ""
                ),  # 领域相关性
            )

            # 创建丰富的连接对象
            connection = {
                "source_id": source_id,
                "target_id": target_id,
                "relation_type": relation_type,
                "source_domain": source_domain.value,
                "target_domain": target_domain.value,
                "confidence": final_confidence,
                "connection_type": "semantic",
                "description": self._generate_semantic_connection_description(
                    source_id,
                    target_id,
                    source_domain.value,
                    target_domain.value,
                    relation_type,
                    final_confidence,
                    result,
                ),
                "similarity_score": result.score,
            }

            # 添加丰富的语义元数据
            if hasattr(result, "search_metadata"):
                # 保留重要的搜索元数据
                connection["semantic_metadata"] = {
                    "strategy": result.search_metadata.get("strategy", "basic"),
                    "threshold": threshold,
                    "query_type": result.search_metadata.get("query_type", "default"),
                }

            # 尝试提取和添加关键实体内容
            try:
                target_content = self._get_entity_content(target_id)
                if target_content:
                    # 提取内容摘要（最多200个字符）
                    content_summary = (
                        target_content[:200] + "..."
                        if len(target_content) > 200
                        else target_content
                    )
                    connection["target_content_summary"] = content_summary
            except Exception as e:
                logger.debug(f"提取目标实体内容时出错: {e}")

            # 添加目标实体信息（如果可用）
            if result.metadata:
                # 提取关键元数据
                target_metadata = {}
                important_keys = [
                    "type",
                    "name",
                    "title",
                    "description",
                    "category",
                    "created_at",
                    "updated_at",
                    "source",
                    "version",
                ]

                for key in important_keys:
                    if key in result.metadata:
                        target_metadata[key] = result.metadata[key]

                connection["target_metadata"] = target_metadata

            # 添加到结果集
            connections.append(connection)

            # 检查是否已达到最大连接数
            if len(connections) >= self.connector_config.connection_limit:
                break

        # 执行关系增强
        if self.config.get("enable_relation_enhancement", True) and connections:
            connections = self._enhance_semantic_connections(connections, source_id, source_domain)

        # 更新统计信息
        self.stats["successful_semantic_matches"] += successful_matches

        # 缓存结果
        self.semantic_cache[cache_key] = connections

        processing_time = time.time() - start_time
        logger.debug(
            f"语义搜索完成: 尝试 {len(search_results_combined)} 个候选, "
            f"匹配 {successful_matches} 个有效结果, "
            f"创建 {len(connections)} 个连接, 耗时 {processing_time:.2f}秒"
        )

        return connections

    def _get_supported_query_strategies(self) -> List[str]:
        """
        获取支持的查询策略列表

        Returns:
            支持的查询策略列表
        """
        return [
            "basic",  # 基本特征查询
            "expanded",  # 扩展关系查询
            "contextual",  # 上下文丰富查询
            "domain_specific",  # 领域特定查询
            "attribute_based",  # 属性特征查询
            "hybrid",  # 混合策略查询
        ]

    def _build_domain_filter(
        self,
        source_domain: DomainType,
        target_domains: List[str],
        strategy: str,
        search_config: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        构建领域过滤条件

        根据策略和配置构建高级的领域过滤条件。

        Args:
            source_domain: 源实体领域
            target_domains: 目标领域列表
            strategy: 查询策略
            search_config: 搜索配置

        Returns:
            过滤条件配置
        """
        # 如果配置中已指定过滤条件，直接使用
        if "filter" in search_config:
            return search_config["filter"]

        # 构建基础领域过滤条件
        domain_filters = []
        for domain in target_domains:
            if domain != source_domain.value:
                domain_filters.append({"domain": domain})

        # 如果没有目标领域，返回None（不过滤）
        if not domain_filters:
            return None

        # 不同策略可能有不同的过滤规则
        if strategy == "domain_specific":
            # 为领域特定查询添加额外条件
            domain_importance = self.config.get("domain_importance", {})

            # 如果有领域重要性配置，按重要性排序目标领域
            if domain_importance:
                domain_filters.sort(
                    key=lambda x: domain_importance.get(x.get("domain", ""), 0), reverse=True
                )

            # 可能还需要添加领域特有的元数据过滤条件
            return {"$or": domain_filters}

        if strategy == "attribute_based":
            # 可能需要添加属性特有的过滤条件
            return {
                "$and": [
                    {"$or": domain_filters},
                    # 可以添加其他属性过滤条件，如实体类型等
                ]
            }

        # 默认过滤条件
        return {"$or": domain_filters}

    def _determine_result_count(self, strategy: str, search_config: Dict[str, Any]) -> int:
        """
        确定结果数量

        根据策略和配置确定搜索结果数量。

        Args:
            strategy: 查询策略
            search_config: 搜索配置

        Returns:
            结果数量
        """
        # 如果配置中已指定结果数量，直接使用
        if "n_results" in search_config:
            return search_config["n_results"]

        # 获取策略特定的结果数量配置
        strategy_result_counts = self.config.get("strategy_result_counts", {})

        # 如果有策略特定配置，使用该配置
        if strategy in strategy_result_counts:
            return strategy_result_counts[strategy]

        # 根据策略类型设置默认值
        if strategy == "basic":
            return 5  # 基本策略返回少量结果
        if strategy == "expanded":
            return 8  # 扩展策略返回更多结果
        if strategy == "contextual":
            return 10  # 上下文策略返回更多详细结果
        if strategy == "domain_specific":
            return 12  # 领域特定策略返回更多领域相关结果
        if strategy == "hybrid":
            return 15  # 混合策略返回最全面的结果集
        # 默认使用配置中的连接限制
        return self.connector_config.connection_limit

    def _get_search_params_for_strategy(
        self, strategy: str, search_config: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        获取策略特定的搜索参数

        不同策略可能需要不同的向量搜索参数。

        Args:
            strategy: 查询策略
            search_config: 搜索配置

        Returns:
            搜索参数
        """
        # 基础搜索参数
        params = {}

        # 添加向量存储支持的额外参数
        if strategy == "hybrid":
            # 混合策略可能使用语义和关键词混合搜索
            params["use_hybrid_search"] = True
            params["alpha"] = search_config.get("alpha", 0.7)  # 语义搜索权重

        elif strategy == "domain_specific":
            # 领域特定策略可能使用更严格的相似度度量
            params["similarity_cutoff"] = search_config.get("similarity_cutoff", 0.6)

        elif strategy == "contextual":
            # 上下文策略可能使用更多的结果重排序
            params["rerank"] = search_config.get("rerank", True)
            params["rerank_factor"] = search_config.get("rerank_factor", 0.8)

        # 从配置中获取通用参数
        strategy_params = self.config.get("search_params", {}).get(strategy, {})
        params.update(strategy_params)

        # 优先使用search_config中的参数（如果有）
        if "search_params" in search_config:
            params.update(search_config["search_params"])

        return params

    def _process_search_results(
        self,
        results: List[Any],
        source_domain: DomainType,
        target_domains: List[str],
        strategy_success_count: Dict[str, int],
    ) -> List[Any]:
        """
        处理搜索结果

        高级结果处理，包括去重、排序、加权策略和领域相关性调整。

        Args:
            results: 搜索结果列表
            source_domain: 源实体领域
            target_domains: 目标领域列表
            strategy_success_count: 策略成功计数

        Returns:
            处理后的结果列表
        """
        if not results:
            return []

        # 去重处理
        deduplicated_results = self._deduplicate_search_results(results)

        # 为不同领域分配权重（可配置）
        domain_weights = self.config.get("domain_weights", {})

        # 为不同策略分配权重（可配置）
        strategy_weights = self.config.get(
            "strategy_weights",
            {
                "basic": 1.0,
                "expanded": 1.1,
                "contextual": 1.2,
                "domain_specific": 1.3,
                "attribute_based": 1.15,
                "hybrid": 1.25,
            },
        )

        # 调整得分
        for result in deduplicated_results:
            original_score = result.score

            # 应用领域权重
            domain = result.metadata.get("domain", "") if result.metadata else ""
            domain_weight = domain_weights.get(domain, 1.0)

            # 应用策略权重
            strategy = (
                result.search_metadata.get("strategy", "basic")
                if hasattr(result, "search_metadata")
                else "basic"
            )
            strategy_weight = strategy_weights.get(strategy, 1.0)

            # 计算策略成功率因子（使用较成功的策略结果）
            strategy_success_factor = 1.0
            if strategy in strategy_success_count and sum(strategy_success_count.values()) > 0:
                strategy_success = strategy_success_count[strategy]
                total_success = sum(strategy_success_count.values())
                strategy_success_factor = 1.0 + 0.2 * (strategy_success / total_success)

            # 应用领域相关性
            domain_relevance = 1.0
            if domain and domain != source_domain.value:
                domain_relevance = self._get_domain_relevance(source_domain.value, domain, "")

            # 综合调整分数
            adjusted_score = (
                original_score
                * domain_weight
                * strategy_weight
                * strategy_success_factor
                * domain_relevance
            )

            # 确保分数在0-1范围内
            adjusted_score = max(0.0, min(1.0, adjusted_score))

            # 保存原始分数
            if not hasattr(result, "search_metadata"):
                result.search_metadata = {}
            result.search_metadata["original_score"] = original_score

            # 更新分数
            result.score = adjusted_score

        # 按调整后的分数重新排序
        deduplicated_results.sort(key=lambda x: x.score, reverse=True)

        return deduplicated_results
