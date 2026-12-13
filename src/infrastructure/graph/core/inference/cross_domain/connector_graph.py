"""传递/图分析 — 从 connector.py 拆分（T4，Cycle 4）。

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


class ConnectorGraphMixin:
    """传递/图分析（mixin）。"""

    def _find_transitive_connections(
        self, source_id: str, source_domain: DomainType, target_domains: List[str]
    ) -> List[Dict[str, Any]]:
        """
        查找传递性跨领域连接

        通过中间实体发现不同领域之间的传递性连接，支持多跳连接和
        复杂的知识传递路径，适用于发现间接但有意义的跨领域关系。

        Args:
            source_id: 源实体ID
            source_domain: 源实体所属领域
            target_domains: 目标领域列表

        Returns:
            跨领域连接列表
        """
        start_time = time.time()
        connections = []
        processed_intermediates = 0

        # 高级配置参数
        max_depth = self.config.get("transitive_max_depth", 3)
        max_nodes = self.config.get("transitive_max_nodes", 300)  # 增加默认值以支持更复杂的路径发现
        path_decay_factor = self.config.get("path_decay_factor", 0.8)
        confidence_threshold = self.config.get("transitive_min_confidence", 0.5)
        allow_multi_domain_paths = self.config.get(
            "allow_multi_domain_paths", True
        )  # 允许跨多个领域的路径
        consider_relation_semantics = self.config.get(
            "consider_relation_semantics", True
        )  # 考虑关系语义
        prioritize_central_entities = self.config.get(
            "prioritize_central_entities", True
        )  # 优先处理中心度高的实体

        logger.debug(f"获取实体 {source_id} 的子图，深度={max_depth}，最大节点数={max_nodes}")
        subgraph = self.graph_query.explore_subgraph(
            center_id=source_id, max_depth=max_depth, max_nodes=max_nodes
        )

        nodes = subgraph.get("nodes", [])
        edges = subgraph.get("edges", [])

        if not nodes or not edges:
            logger.debug("获取到空子图，无法进行传递性连接分析")
            return []

        logger.debug(f"获取到子图，包含 {len(nodes)} 个节点和 {len(edges)} 条边")

        # 构建高效的图结构和索引
        graph = self._build_enhanced_graph(nodes, edges)

        # 计算实体的中心度
        centrality_scores = self._calculate_centrality(graph) if prioritize_central_entities else {}

        # 使用高效算法计算距离
        distances, paths = self._calculate_distances_with_paths(source_id, graph)

        # 创建领域映射（节点ID -> 领域）
        domain_mapping = {}
        for node in nodes:
            node_id = node.get("id")
            if node_id and node_id != source_id:
                node_domain = self._get_node_domain(node)
                if not node_domain and node.get("properties", {}).get("domain"):
                    # 尝试从节点属性中获取领域
                    try:
                        node_domain = DomainType(node.get("properties", {}).get("domain"))
                    except (ValueError, TypeError):
                        pass

                if not node_domain:
                    # 回退到标准领域识别方法
                    node_domain = self._identify_entity_domain(node_id)

                if node_domain:
                    domain_mapping[node_id] = node_domain

        # 寻找多领域路径
        domain_paths = self._find_domain_paths(
            source_id, source_domain, target_domains, graph, domain_mapping, paths
        )

        # 评估传递性连接的候选实体，使用更全面的标准
        candidate_entities = self._evaluate_transitive_candidates(
            source_id=source_id,
            source_domain=source_domain,
            target_domains=target_domains,
            graph=graph,
            domain_mapping=domain_mapping,
            distances=distances,
            paths=paths,
            centrality_scores=centrality_scores,
            domain_paths=domain_paths,
        )

        # 记录已处理的连接，避免重复
        processed_connections = set()  # (source_id, target_id, relation_type)

        # 高效批处理: 动态调整批大小以优化性能
        batch_size = min(
            self.config.get("transitive_batch_size", 10), max(5, len(candidate_entities) // 10)
        )  # 自适应批大小

        # 为大型批次启用并行处理
        parallel_processing = len(candidate_entities) > 20 and batch_size > 5

        for batch_start in range(0, len(candidate_entities), batch_size):
            batch = candidate_entities[batch_start : batch_start + batch_size]
            batch_connections = []

            for candidate in batch:
                intermediate_id = candidate["id"]
                intermediate_domain = candidate["domain"]
                intermediate_info = candidate.get("info", {})
                distance = candidate.get("distance", float("inf"))
                path_quality = candidate.get("path_quality", 0.5)
                centrality = candidate.get("centrality", 0.0)
                domain_path = candidate.get("domain_path", [])

                processed_intermediates += 1

                # 高级路径评估：考虑路径质量、领域相关性和中心度
                path_score = self._calculate_path_score(
                    distance=distance,
                    path_quality=path_quality,
                    centrality=centrality,
                    domain_path=domain_path,
                    source_domain=source_domain,
                    target_domains=target_domains,
                )

                # 在确定路径质量较高的情况下继续处理
                if path_score < self.config.get("min_path_score", 0.4):
                    continue

                # 获取中间实体的连接
                try:
                    # 使用缓存优化查找连接
                    cache_key = f"transitive_{intermediate_id}_{'-'.join(sorted(target_domains))}"
                    intermediate_result = None

                    # 检查缓存
                    if (
                        hasattr(self, "_intermediate_cache")
                        and cache_key in self._intermediate_cache
                    ):
                        intermediate_result = self._intermediate_cache[cache_key]
                    else:
                        # 根据路径质量动态调整最大连接数
                        max_connections = max(
                            3,
                            min(
                                10,
                                int(
                                    self.config.get("transitive_max_connections", 5)
                                    * path_score
                                    * 2
                                ),
                            ),
                        )

                        intermediate_result = self.find_connections(
                            source_id=intermediate_id,
                            domains=target_domains,
                            max_connections=max_connections,
                        )

                        # 缓存结果
                        if not hasattr(self, "_intermediate_cache"):
                            self._intermediate_cache = {}
                        self._intermediate_cache[cache_key] = intermediate_result

                    # 检查是否有有效结果
                    if intermediate_result.confidence < confidence_threshold:
                        continue

                    # 提取连接并添加高级元信息
                    intermediate_connections = intermediate_result.conclusion.get("connections", [])
                    for conn in intermediate_connections:
                        target_id = conn.get("target_id")
                        target_domain_value = conn.get("target_domain")

                        if not target_id or not target_domain_value:
                            continue

                        # 检查目标领域是否在目标列表中
                        if target_domain_value not in target_domains:
                            continue

                        # 检查目标是否不是源实体和中间实体
                        if target_id == source_id or target_id == intermediate_id:
                            continue

                        # 检查是否已经处理过该连接
                        connection_key = (source_id, target_id, RelationType.RELATED_TO.value)
                        if connection_key in processed_connections:
                            continue

                        # 高级置信度计算：考虑路径质量、关系语义和领域特性
                        # 基础置信度从中间结果和目标连接获取
                        base_confidence = intermediate_result.confidence * conn.get(
                            "confidence", 0.5
                        )

                        # 应用路径衰减，考虑路径长度和质量
                        effective_distance = distance * (
                            1.0 - path_quality * 0.5
                        )  # 考虑路径质量的有效距离
                        path_confidence = base_confidence * (
                            path_decay_factor ** (effective_distance - 1)
                        )

                        # 考虑整个跨领域路径的相关性
                        domain_path_relevance = self._calculate_domain_path_relevance(
                            [source_domain.value] + domain_path + [target_domain_value]
                        )

                        # 如果启用了关系语义考虑，进一步调整置信度
                        semantic_factor = 1.0
                        if consider_relation_semantics:
                            semantic_factor = self._evaluate_relation_semantics(
                                source_id,
                                intermediate_id,
                                target_id,
                                conn.get("relation_type", RelationType.RELATED_TO.value),
                            )

                        # 计算最终置信度
                        final_confidence = (
                            path_confidence * domain_path_relevance * semantic_factor * path_score
                        )
                        final_confidence = max(0.1, min(0.95, final_confidence))  # 限制在合理范围内

                        # 使用之前计算的路径而不是重新计算
                        source_to_intermediate_path = paths.get(intermediate_id, [])

                        # 丰富的连接元数据
                        connection = {
                            "source_id": source_id,
                            "target_id": target_id,
                            "intermediate_id": intermediate_id,
                            "relation_type": RelationType.RELATED_TO.value,
                            "source_domain": source_domain.value,
                            "intermediate_domain": intermediate_domain.value,
                            "target_domain": target_domain_value,
                            "confidence": final_confidence,
                            "connection_type": "transitive",
                            "path_length": distance,
                            "path_quality": path_quality,
                            "path_score": path_score,
                            "domain_path": domain_path,
                            "domain_path_relevance": domain_path_relevance,
                            "semantic_factor": semantic_factor,
                            "path_to_intermediate": source_to_intermediate_path,
                            "intermediate_centrality": centrality,
                            "description": self._generate_transitive_connection_description(
                                source_id,
                                target_id,
                                intermediate_id,
                                source_domain.value,
                                intermediate_domain.value,
                                target_domain_value,
                                distance,
                                path_quality,
                                domain_path,
                            ),
                        }

                        # 添加原始连接的关键信息
                        if "connection_type" in conn:
                            connection["target_connection_type"] = conn["connection_type"]

                        if "description" in conn:
                            connection["target_description"] = conn["description"]

                        batch_connections.append(connection)
                        processed_connections.add(connection_key)

                except Exception as e:
                    logger.warning(f"处理中间实体 {intermediate_id} 时出错: {e}")

            # 将批次结果添加到总结果
            connections.extend(batch_connections)

            # 检查是否已收集足够的连接
            max_total_connections = self.config.get("max_transitive_total_connections", 100)
            if len(connections) >= max_total_connections:
                logger.debug(f"已达到最大传递连接数 {max_total_connections}，停止处理")
                break

        # 按置信度排序并去除低质量连接
        connections.sort(key=lambda x: x.get("confidence", 0), reverse=True)

        # 关联分析：识别和标记紧密相关的传递连接
        if len(connections) > 1:
            connections = self._analyze_related_connections(connections)

        processing_time = time.time() - start_time
        logger.debug(
            f"传递性连接分析: 处理了 {processed_intermediates} 个中间实体，"
            f"找到 {len(connections)} 个传递连接，耗时 {processing_time:.2f}秒"
        )

        return connections

    def _build_enhanced_graph(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, List[Dict[str, Any]]]:
        """构建增强的图结构（委托 connector_utils）"""
        return build_enhanced_graph(nodes, edges)

    def _calculate_distances_with_paths(
        self, start_id: str, graph: Dict[str, List[Dict[str, Any]]]
    ) -> Tuple[Dict[str, float], Dict[str, List[Dict[str, Any]]]]:
        """BFS 距离和路径计算（委托 connector_utils）"""
        return calculate_distances_with_paths(start_id, graph)

    def _calculate_centrality(self, graph: Dict[str, List[Dict[str, Any]]]) -> Dict[str, float]:
        """度中心性计算（委托 connector_utils）"""
        return calculate_centrality(graph)

    def _get_node_domain(self, node: Dict[str, Any]) -> Optional[DomainType]:
        """
        从节点信息中获取领域

        尝试多种方法从节点信息中提取领域类型。

        Args:
            node: 节点信息

        Returns:
            领域类型或None
        """
        # 尝试从节点属性中获取领域
        properties = node.get("properties", {})

        # 尝试多种可能的领域字段名
        domain_fields = ["domain", "Domain", "domainType", "domain_type", "type"]

        for field in domain_fields:
            if field in properties:
                try:
                    return DomainType(properties[field])
                except (ValueError, TypeError):
                    # 如果无法转换为DomainType，继续尝试其他字段
                    pass

        # 尝试从节点标签获取领域
        labels = node.get("labels", [])
        for label in labels:
            try:
                return DomainType(label)
            except (ValueError, TypeError):
                # 如果无法转换为DomainType，继续尝试其他标签
                pass

        # 无法确定领域
        return None

    def _find_domain_paths(
        self,
        source_id: str,
        source_domain: DomainType,
        target_domains: List[str],
        graph: Dict[str, List[Dict[str, Any]]],
        domain_mapping: Dict[str, DomainType],
        paths: Dict[str, List[Dict[str, Any]]],
    ) -> Dict[str, List[str]]:
        """
        寻找领域路径

        寻找从源领域到目标领域的路径，可能经过多个中间领域。

        Args:
            source_id: 源实体ID
            source_domain: 源实体领域
            target_domains: 目标领域列表
            graph: 图结构
            domain_mapping: 实体ID到领域的映射
            paths: 路径映射

        Returns:
            实体ID到领域路径的映射（实体ID -> 领域路径）
        """
        domain_paths = {}  # 实体ID -> 领域路径

        # 对于图中的每个节点
        for node_id, path in paths.items():
            if node_id == source_id:
                continue

            # 获取节点领域
            node_domain = domain_mapping.get(node_id)
            if not node_domain:
                continue

            # 如果是目标领域之一，跳过 - 我们寻找的是中间节点
            if node_domain.value in target_domains:
                continue

            # 使用路径分析领域路径
            domain_path = []
            current_domain = source_domain

            # 分析路径中的每一步
            for step in path:
                step_target = step.get("target")
                if step_target in domain_mapping:
                    step_domain = domain_mapping[step_target]

                    # 如果领域变化，记录新领域
                    if step_domain != current_domain:
                        domain_path.append(step_domain.value)
                        current_domain = step_domain

            # 存储领域路径（如果非空）
            if domain_path:
                domain_paths[node_id] = domain_path

        return domain_paths

    def _evaluate_transitive_candidates(
        self,
        source_id: str,
        source_domain: DomainType,
        target_domains: List[str],
        graph: Dict[str, List[Dict[str, Any]]],
        domain_mapping: Dict[str, DomainType],
        distances: Dict[str, float],
        paths: Dict[str, List[Dict[str, Any]]],
        centrality_scores: Dict[str, float],
        domain_paths: Dict[str, List[str]],
    ) -> List[Dict[str, Any]]:
        """
        评估传递性连接的候选实体

        全面评估中间实体，考虑路径质量、领域关系等因素。

        Args:
            source_id: 源实体ID
            source_domain: 源实体领域
            target_domains: 目标领域列表
            graph: 图结构
            domain_mapping: 实体ID到领域的映射
            distances: 距离映射
            paths: 路径映射
            centrality_scores: 中心度分数映射
            domain_paths: 领域路径映射

        Returns:
            评估后的候选实体列表
        """
        candidates = []

        for node_id, domain in domain_mapping.items():
            # 跳过同领域的节点，除非明确允许
            if domain == source_domain and not self.config.get(
                "allow_same_domain_intermediates", False
            ):
                continue

            # 获取到源节点的距离
            distance = distances.get(node_id, float("inf"))
            if distance == float("inf"):
                continue  # 不可达节点

            # 路径长度限制
            max_path_length = self.config.get("max_path_length", 4)
            if distance > max_path_length:
                continue

            # 计算路径质量
            path = paths.get(node_id, [])
            path_quality = self._calculate_path_quality(path, domain_mapping)

            # 获取中心度分数
            centrality = centrality_scores.get(node_id, 0.0)

            # 获取领域路径
            domain_path = domain_paths.get(node_id, [])

            # 创建候选实体
            candidate = {
                "id": node_id,
                "domain": domain,
                "distance": distance,
                "path_quality": path_quality,
                "centrality": centrality,
                "domain_path": domain_path,
                "info": {},  # 可用于存储额外信息
            }

            # 计算综合得分
            score = self._calculate_candidate_score(candidate, source_domain, target_domains)
            candidate["score"] = score

            candidates.append(candidate)

        # 按综合得分排序
        candidates.sort(key=lambda x: x.get("score", 0), reverse=True)

        # 限制候选实体数量
        max_candidates = self.config.get("max_transitive_candidates", 100)
        return candidates[:max_candidates]

    def _calculate_path_quality(
        self, path: List[Dict[str, Any]], domain_mapping: Dict[str, DomainType]
    ) -> float:
        """
        计算路径质量

        评估路径的质量，考虑关系类型、权重等因素。

        Args:
            path: 路径
            domain_mapping: 实体ID到领域的映射

        Returns:
            路径质量分数 (0-1)
        """
        if not path:
            return 0.0

        # 路径中关系类型的重要性权重
        relation_weights = {
            "affects": 0.9,
            "related_to": 0.7,
            "has_part": 0.8,
            "part_of": 0.8,
            "similar_to": 0.8,
            "calls": 0.7,
            "implements": 0.8,
            "depends_on": 0.7,
            "contains": 0.8,
            "exploits": 0.9,
            "mitigates": 0.9,
        }

        # 获取配置的关系权重
        config_weights = self.config.get("relation_weights", {})
        relation_weights.update(config_weights)

        # 默认权重
        default_weight = 0.5

        # 路径质量度量
        qualities = []
        domains_visited = set()

        for step in path:
            # 获取步骤中的关系类型和权重
            relation_type = step.get("type", "unknown").lower()
            edge_weight = step.get("weight", 1.0)

            # 获取关系权重
            relation_weight = relation_weights.get(relation_type, default_weight)

            # 考虑领域变化
            target_id = step.get("target")
            if target_id in domain_mapping:
                target_domain = domain_mapping[target_id].value
                domains_visited.add(target_domain)

            # 计算步骤质量
            step_quality = relation_weight * edge_weight
            qualities.append(step_quality)

        # 计算平均质量，考虑领域多样性
        avg_quality = sum(qualities) / len(qualities) if qualities else 0.0

        # 领域多样性奖励
        domain_diversity = len(domains_visited) / len(path) if path else 0

        # 组合质量分数
        final_quality = avg_quality * (1 + 0.2 * domain_diversity)

        # 确保在有效范围内
        return max(0.1, min(1.0, final_quality))

    def _calculate_candidate_score(
        self, candidate: Dict[str, Any], source_domain: DomainType, target_domains: List[str]
    ) -> float:
        """
        计算候选实体综合得分

        综合考虑距离、路径质量、中心度和领域路径。

        Args:
            candidate: 候选实体
            source_domain: 源实体领域
            target_domains: 目标领域列表

        Returns:
            综合得分 (0-1)
        """
        # 获取基本属性
        distance = candidate.get("distance", float("inf"))
        path_quality = candidate.get("path_quality", 0.0)
        centrality = candidate.get("centrality", 0.0)
        domain_path = candidate.get("domain_path", [])

        # 距离分数：距离越短越好（使用指数衰减）
        distance_score = 1.0 * (0.7 ** (distance - 1)) if distance > 0 else 1.0

        # 领域路径评分
        if domain_path:
            # 计算领域路径得分，考虑领域之间的相关性
            domain_path_extended = [source_domain.value] + domain_path
            domain_path_score = self._calculate_domain_path_relevance(domain_path_extended)
        else:
            domain_path_score = 0.5  # 默认值

        # 加权计算最终得分
        final_score = (
            0.35 * distance_score  # 距离权重
            + 0.30 * path_quality  # 路径质量权重
            + 0.20 * centrality  # 中心度权重
            + 0.15 * domain_path_score  # 领域路径权重
        )

        return final_score

    def _calculate_domain_path_relevance(self, domain_path: List[str]) -> float:
        """
        计算领域路径相关性

        评估领域路径的整体相关性，考虑相邻领域的相关性。

        Args:
            domain_path: 领域路径

        Returns:
            相关性得分 (0-1)
        """
        if not domain_path or len(domain_path) < 2:
            return 0.8  # 默认值

        # 计算相邻领域之间的相关性
        relevance_scores = []
        for i in range(len(domain_path) - 1):
            source = domain_path[i]
            target = domain_path[i + 1]

            # 获取两个领域之间的相关性
            relevance = self._get_domain_relevance(source, target, "")
            relevance_scores.append(relevance)

        # 计算平均相关性
        avg_relevance = sum(relevance_scores) / len(relevance_scores)

        # 路径长度惩罚：路径越长，相关性越低
        length_penalty = 1.0 / (1.0 + 0.1 * (len(domain_path) - 2))

        # 计算最终相关性得分
        final_relevance = avg_relevance * length_penalty

        return final_relevance

    def _calculate_path_score(
        self,
        distance: float,
        path_quality: float,
        centrality: float,
        domain_path: List[str],
        source_domain: DomainType,
        target_domains: List[str],
    ) -> float:
        """
        计算路径得分

        综合评估路径的质量分数，用于筛选高质量的传递性连接。

        Args:
            distance: 路径距离
            path_quality: 路径质量
            centrality: 中心度
            domain_path: 领域路径
            source_domain: 源领域
            target_domains: 目标领域列表

        Returns:
            路径得分 (0-1)
        """
        # 距离评分（距离越短越好）
        distance_score = 1.0 * (0.75 ** (distance - 1)) if distance > 0 else 1.0

        # 领域路径评分
        domain_path_score = 0.7  # 默认值
        if domain_path:
            full_path = [source_domain.value] + domain_path
            # 检查路径是否连接到目标领域
            connects_to_target = any(domain in target_domains for domain in domain_path)
            domain_path_score = self._calculate_domain_path_relevance(full_path)
            if connects_to_target:
                domain_path_score *= 1.2  # 提升连接到目标领域的路径

        # 计算最终得分，使用加权平均
        weights = {"distance": 0.35, "path_quality": 0.30, "centrality": 0.20, "domain_path": 0.15}

        # 使用配置的权重（如果有）
        config_weights = self.config.get("path_score_weights", {})
        weights.update(config_weights)

        # 计算加权得分
        final_score = (
            weights["distance"] * distance_score
            + weights["path_quality"] * path_quality
            + weights["centrality"] * centrality
            + weights["domain_path"] * domain_path_score
        )

        return final_score

    def _evaluate_relation_semantics(
        self, source_id: str, intermediate_id: str, target_id: str, relation_type: str
    ) -> float:
        """
        评估关系语义

        分析关系的语义重要性，用于调整连接的置信度。

        Args:
            source_id: 源实体ID
            intermediate_id: 中间实体ID
            target_id: 目标实体ID
            relation_type: 关系类型

        Returns:
            语义因子 (0.5-1.5)
        """
        # 定义关系重要性
        relation_importance = {
            "affects": 1.3,
            "exploits": 1.4,
            "mitigates": 1.3,
            "related_to": 1.0,
            "contains": 1.2,
            "implements": 1.25,
            "depends_on": 1.15,
            "has_part": 1.1,
            "part_of": 1.1,
            "similar_to": 1.05,
            "calls": 1.1,
        }

        # 使用配置的关系重要性（如果有）
        config_importance = self.config.get("relation_importance", {})
        relation_importance.update(config_importance)

        # 获取关系的重要性因子
        importance_factor = relation_importance.get(relation_type.lower(), 1.0)

        # 如果向量存储可用，尝试使用语义相似度
        semantic_factor = 1.0
        if self.vector_storage.is_available():
            try:
                source_content = self._get_entity_content(source_id)
                target_content = self._get_entity_content(target_id)

                if source_content and target_content:
                    # 计算语义相似度
                    similarity = self.vector_storage.calculate_similarity(
                        source_content, target_content
                    )
                    if similarity > 0:
                        # 映射相似度到 0.8-1.2 范围
                        semantic_factor = 0.8 + similarity * 0.4

            except Exception as e:
                logger.debug(f"计算语义相似度时出错: {e}")

        # 组合因子，确保在合理范围内
        combined_factor = importance_factor * semantic_factor
        return max(0.5, min(1.5, combined_factor))

    def _analyze_related_connections(
        self, connections: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        分析关联连接

        识别并标记紧密相关的传递连接，可能形成连接簇。

        Args:
            connections: 连接列表

        Returns:
            带有关联信息的连接列表
        """
        if not connections:
            return []

        # 创建连接索引（目标实体 -> 连接）
        target_index = {}
        for i, conn in enumerate(connections):
            target_id = conn.get("target_id")
            if target_id not in target_index:
                target_index[target_id] = []
            target_index[target_id].append(i)

        # 创建中间实体索引（中间实体 -> 连接）
        intermediate_index = {}
        for i, conn in enumerate(connections):
            intermediate_id = conn.get("intermediate_id")
            if intermediate_id not in intermediate_index:
                intermediate_index[intermediate_id] = []
            intermediate_index[intermediate_id].append(i)

        # 查找连接簇
        clusters = []
        processed = set()

        for i, conn in enumerate(connections):
            if i in processed:
                continue

            # 查找与当前连接共享中间实体或目标实体的其他连接
            cluster = {i}
            target_id = conn.get("target_id")
            intermediate_id = conn.get("intermediate_id")

            # 添加共享目标的连接
            if target_id in target_index:
                cluster.update(target_index[target_id])

            # 添加共享中间实体的连接
            if intermediate_id in intermediate_index:
                cluster.update(intermediate_index[intermediate_id])

            # 如果形成了簇（大于1个连接）
            if len(cluster) > 1:
                clusters.append(cluster)
                processed.update(cluster)

        # 标记连接的簇信息
        for cluster_id, cluster in enumerate(clusters):
            cluster_connections = [connections[i] for i in cluster]

            # 计算簇的平均置信度
            avg_confidence = sum(c.get("confidence", 0) for c in cluster_connections) / len(
                cluster_connections
            )

            # 标记簇中的连接
            for i in cluster:
                connections[i]["cluster_id"] = cluster_id
                connections[i]["cluster_size"] = len(cluster)
                connections[i]["cluster_avg_confidence"] = avg_confidence

        return connections

    def _generate_transitive_connection_description(
        self,
        source_id: str,
        target_id: str,
        intermediate_id: str,
        source_domain: str,
        intermediate_domain: str,
        target_domain: str,
        distance: float,
        path_quality: float,
        domain_path: List[str],
    ) -> str:
        """生成传递性连接描述（委托 connector_utils）"""
        return generate_transitive_connection_description(
            source_id,
            target_id,
            intermediate_id,
            source_domain,
            intermediate_domain,
            target_domain,
            distance,
            path_quality,
            domain_path,
        )

    def _build_graph_from_subgraph(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, List[Tuple[str, str]]]:
        """
        从子图构建图结构用于路径查找

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            图结构（邻接表）
        """
        graph = {}  # 节点ID -> [(目标节点ID, 关系类型)]

        # 初始化图
        for node in nodes:
            node_id = node.get("id")
            if node_id:
                graph[node_id] = []

        # 添加边
        for edge in edges:
            source = edge.get("source")
            target = edge.get("target")
            rel_type = edge.get("type", "unknown")

            if source and target:
                if source in graph:
                    graph[source].append((target, rel_type))

                # 为无向图处理添加反向边（可选，取决于需求）
                if target in graph:
                    graph[target].append((source, f"reverse_{rel_type}"))

        return graph

    def _calculate_distances(
        self, start_id: str, graph: Dict[str, List[Tuple[str, str]]]
    ) -> Dict[str, int]:
        """
        使用BFS计算起始节点到所有其他节点的距离

        Args:
            start_id: 起始节点ID
            graph: 图结构

        Returns:
            距离映射（节点ID -> 距离）
        """
        distances = {start_id: 0}
        queue = [(start_id, 0)]  # (节点ID, 距离)

        while queue:
            node_id, distance = queue.pop(0)

            for neighbor, _ in graph.get(node_id, []):
                if neighbor not in distances:
                    distances[neighbor] = distance + 1
                    queue.append((neighbor, distance + 1))

        return distances

    def _find_shortest_path(
        self,
        start_id: str,
        target_id: str,
        graph: Dict[str, List[Tuple[str, str]]],
        distances: Dict[str, int],
    ) -> List[Dict[str, Any]]:
        """
        找到两个节点之间的最短路径

        Args:
            start_id: 起始节点ID
            target_id: 目标节点ID
            graph: 图结构
            distances: 距离映射

        Returns:
            路径节点列表
        """
        if target_id not in distances:
            return []

        # 从目标节点开始回溯到起始节点
        path = []
        current = target_id

        while current != start_id:
            # 找到距离比当前节点小1的邻居
            for neighbor, rel_type in graph.get(current, []):
                if neighbor in distances and distances[neighbor] == distances[current] - 1:
                    # 添加当前节点到路径
                    path.append({"source": neighbor, "target": current, "relation_type": rel_type})
                    current = neighbor
                    break

        # 反转路径，使其从起始节点开始
        path.reverse()
        return path

    def _get_domain_relevance(
        self, source_domain: str, intermediate_domain: str, target_domain: str
    ) -> float:
        """
        获取领域相关性系数

        计算不同领域之间的相关性程度，用于调整传递性连接的置信度。
        可以扩展为完整的领域相关性矩阵。

        Args:
            source_domain: 源领域
            intermediate_domain: 中间领域
            target_domain: 目标领域

        Returns:
            相关性系数 (0-1)
        """
        # 检查是否有预定义的领域连接
        domain_relevance_matrix = self.config.get("domain_relevance_matrix", {})

        # 尝试直接获取
        key = f"{source_domain}~{intermediate_domain}~{target_domain}"
        if key in domain_relevance_matrix:
            return domain_relevance_matrix[key]

        # 尝试获取源-目标相关性
        source_target_key = f"{source_domain}~{target_domain}"
        if source_target_key in domain_relevance_matrix:
            return domain_relevance_matrix[source_target_key]

        # 检查是否存在直接的领域连接
        for conn in self.connector_config.connections:
            if (
                conn.source_domain.value == source_domain
                and conn.target_domain.value == target_domain
            ):
                return conn.confidence
            if (
                conn.source_domain.value == target_domain
                and conn.target_domain.value == source_domain
            ):
                return conn.confidence

        # 使用默认相关性
        return self.config.get("default_domain_relevance", 0.7)

    def _get_entity_content(self, entity_id: str) -> Optional[str]:
        """
        获取实体的内容描述

        从多个来源收集实体的内容描述，包括实体属性、关系和向量存储中的元数据，
        用于语义搜索和跨领域知识连接。

        Args:
            entity_id: 实体ID

        Returns:
            实体内容描述或None
        """
        # 初始化内容元素
        content_elements = []

        # 获取实体的关系
        relations = self.relation_manager.get_entity_relations(entity_id, direction="both")

        # 从关系中收集实体属性和信息
        if relations:
            # 收集关系类型统计
            relation_types = {}
            related_entities = []

            for relation in relations:
                # 记录关系类型
                rel_type = relation.relationship_type.value
                if rel_type not in relation_types:
                    relation_types[rel_type] = 0
                relation_types[rel_type] += 1

                # 记录关联实体
                if relation.source_id == entity_id:
                    related_entities.append(relation.target_id)
                else:
                    related_entities.append(relation.source_id)

                # 检查关系属性
                if hasattr(relation, "properties") and relation.properties:
                    for key, value in relation.properties.items():
                        # 只使用信息性属性
                        if key in ["name", "description", "type", "category"] and isinstance(
                            value, str
                        ):
                            content_elements.append(f"{key}: {value}")

            # 添加关系统计信息
            relation_info = []
            for rel_type, count in relation_types.items():
                relation_info.append(f"{rel_type}: {count}")

            if relation_info:
                content_elements.append("关系类型: " + ", ".join(relation_info))

            # 添加关联实体信息（限制数量）
            if related_entities:
                related_sample = related_entities[:5]  # 限制数量
                content_elements.append("关联实体: " + ", ".join(related_sample))

        # 尝试从向量存储中获取实体内容
        if self.vector_storage.is_available():
            try:
                # 直接获取实体向量记录
                vector_info = self.vector_storage.get_by_id(entity_id)

                if vector_info and hasattr(vector_info, "metadata"):
                    # 从元数据中提取关键信息
                    metadata = vector_info.metadata

                    for key in [
                        "name",
                        "title",
                        "description",
                        "content",
                        "summary",
                        "domain",
                        "type",
                    ]:
                        if key in metadata and isinstance(metadata[key], str):
                            content_elements.append(f"{key}: {metadata[key]}")

            except Exception as e:
                logger.debug(f"从向量存储获取实体 {entity_id} 内容时出错: {e}")

        # 如果找到内容，合并并返回
        if content_elements:
            return "\n".join(content_elements)

        # 无内容情况
        return None
