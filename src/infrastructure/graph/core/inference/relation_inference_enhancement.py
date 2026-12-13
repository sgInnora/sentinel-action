"""
关系推理引擎增强模块

为知识图谱的关系推理引擎提供高级增强功能，包括传递关系推理算法优化、对称关系推理性能提升、
复合关系推理增强、关系权重动态调整和基于向量相似度的关系推理等功能。
"""

import heapq
import logging
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from ..entity_model import Entity, EntityType
from ..graph_query import GraphQuery
from ..relation_manager import RelationManager, RelationQuery
from ..relation_model import Relationship, RelationType
from ..vector_storage import VectorStorageManager
from .inference_engine import InferenceResult
from .relation_inference import RelationInferenceEngine, RelationRule


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class RelationPath:
    """关系路径类，表示实体间的连接路径"""

    nodes: List[str]  # 节点ID列表
    edges: List[Relationship]  # 路径上的关系列表
    weight: float = 1.0  # A默认权重，值越小表示路径越重要
    confidence: float = 1.0  # 路径置信度

    def __lt__(self, other: Any) -> Any:
        """比较操作符，用于优先队列"""
        return self.weight < other.weight


class TransitiveRelationOptimizer:
    """传递关系推理优化器"""

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """
        初始化传递关系推理优化器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.max_depth = self.config.get("max_transitive_depth", 5)
        self.min_confidence = self.config.get("min_transitive_confidence", 0.6)
        self.cycle_detection = self.config.get("enable_cycle_detection", True)
        self.weight_decay_factor = self.config.get("transitive_weight_decay", 0.9)
        self.confidence_decay_strategy = self.config.get("confidence_decay_strategy", "exponential")

        # 缓存
        self._path_cache = {}  # (source_id, target_id, rel_type) -> RelationPath列表
        self._cycle_cache = set()  # (node1, node2, ...) 节点循环路径

        logger.debug("TransitiveRelationOptimizer 初始化完成")

    def find_transitive_paths(
        self,
        relations: List[Relationship],
        source_id: str,
        relation_type: str,
        relation_index: Optional[Dict[str, List[Relationship]]] = None,
    ) -> List[RelationPath]:
        """
        查找从指定源节点出发的传递关系路径

        Args:
            relations: 关系列表
            source_id: 源节点ID
            relation_type: 关系类型
            relation_index: 关系索引（可选，用于提高性能）

        Returns:
            关系路径列表
        """
        # 创建缓存键
        cache_key = (source_id, relation_type)
        if cache_key in self._path_cache:
            return self._path_cache[cache_key]

        start_time = time.time()

        # 如果没有提供索引，创建索引以提高查找效率
        rel_index = relation_index or self._build_relation_index(relations)

        # 检查关系类型是否存在
        if relation_type not in rel_index:
            return []

        # 创建用于广度优先搜索的数据结构
        queue = deque(
            [(source_id, [source_id], [], 1.0, 1.0)]
        )  # (当前节点, 节点路径, 边路径, 权重, 置信度)
        visited = {source_id: 0}  # 节点 -> 已访问深度
        paths = []

        while queue and len(paths) < self.config.get("max_paths_per_source", 100):
            current_id, node_path, edge_path, weight, confidence = queue.popleft()

            # 获取当前深度
            depth = len(node_path) - 1

            # 如果达到最大深度，停止扩展
            if depth >= self.max_depth:
                continue

            # 获取从当前节点出发的关系
            relevant_relations = []
            for rel in rel_index.get(relation_type, []):
                if rel.source_id == current_id:
                    relevant_relations.append(rel)

            # 遍历当前节点的外向关系
            for rel in relevant_relations:
                target_id = rel.target_id

                # 跳过自循环
                if target_id == current_id:
                    continue

                # 循环检测（如果启用）
                if self.cycle_detection and target_id in node_path:
                    # 将循环添加到缓存
                    cycle_start = node_path.index(target_id)
                    cycle = tuple(node_path[cycle_start:] + [target_id])
                    self._cycle_cache.add(cycle)
                    continue

                # 计算新路径的权重
                rel_weight = (
                    rel.properties.get("weight", 1.0) if hasattr(rel, "properties") else 1.0
                )
                rel_confidence = (
                    rel.properties.get("confidence", 1.0) if hasattr(rel, "properties") else 1.0
                )

                # 应用传递衰减因子
                new_weight = weight * (rel_weight / self.weight_decay_factor)

                # 根据策略计算置信度
                if self.confidence_decay_strategy == "exponential":
                    new_confidence = confidence * rel_confidence * (self.weight_decay_factor**depth)
                elif self.confidence_decay_strategy == "linear":
                    new_confidence = confidence * rel_confidence * (1.0 - 0.1 * depth)
                elif self.confidence_decay_strategy == "harmonic":
                    new_confidence = confidence * rel_confidence * (1.0 / (1.0 + 0.2 * depth))
                else:  # 默认乘积策略
                    new_confidence = confidence * rel_confidence

                # 如果置信度过低，跳过
                if new_confidence < self.min_confidence:
                    continue

                # 创建新路径
                new_node_path = node_path + [target_id]
                new_edge_path = edge_path + [rel]

                # 同一节点，更好的路径才进一步探索
                if target_id in visited and visited[target_id] <= len(new_node_path):
                    # 如果已经有更短的路径到达该节点，跳过
                    # 除非配置了允许多个路径
                    if not self.config.get("allow_multiple_paths", False):
                        continue

                # 更新访问记录
                visited[target_id] = len(new_node_path)

                # 创建关系路径
                path = RelationPath(
                    nodes=new_node_path,
                    edges=new_edge_path,
                    weight=new_weight,
                    confidence=new_confidence,
                )

                # 添加到路径列表
                paths.append(path)

                # 继续扩展搜索（除非是最后一层）
                if len(new_node_path) < self.max_depth + 1:
                    queue.append(
                        (target_id, new_node_path, new_edge_path, new_weight, new_confidence)
                    )

        # 按置信度对路径进行排序
        paths.sort(key=lambda p: p.confidence, reverse=True)

        # 优化：限制每个目标节点的最大路径数
        max_paths_per_target = self.config.get("max_paths_per_target", 3)
        if max_paths_per_target > 0:
            target_paths = defaultdict(list)
            for path in paths:
                target = path.nodes[-1]
                if len(target_paths[target]) < max_paths_per_target:
                    target_paths[target].append(path)

            # 重建路径列表
            paths = [path for sublist in target_paths.values() for path in sublist]

        # 缓存结果
        self._path_cache[cache_key] = paths

        process_time = time.time() - start_time
        logger.debug(
            f"从 {source_id} 查找 {relation_type} 关系的传递路径完成，找到 {len(paths)} 条路径，耗时: {process_time:.3f}秒"
        )

        return paths

    def generate_inference_results(
        self,
        paths: List[RelationPath],
        relation_type: str,
        min_confidence: float,
        rule: RelationRule,
    ) -> List[InferenceResult]:
        """
        根据关系路径生成推理结果

        Args:
            paths: 关系路径列表
            relation_type: 关系类型
            min_confidence: 最小置信度
            rule: 使用的规则

        Returns:
            推理结果列表
        """
        results = []

        # 跟踪已生成的关系，避免重复
        generated_relations = set()

        for path in paths:
            if len(path.nodes) < 2 or not path.edges:
                continue

            # 获取路径起点和终点
            source_id = path.nodes[0]
            target_id = path.nodes[-1]

            # 跳过自循环
            if source_id == target_id:
                continue

            # 检查是否已生成该关系
            relation_key = (source_id, target_id)
            if relation_key in generated_relations:
                continue

            # 检查置信度是否满足要求
            if path.confidence < min_confidence:
                continue

            # 创建关系结论
            conclusion = {
                "source_id": source_id,
                "target_id": target_id,
                "relationship_type": relation_type,
            }

            # 创建证据列表
            evidence = [
                {
                    "id": edge.id,
                    "type": "relation",
                    "source_id": edge.source_id,
                    "target_id": edge.target_id,
                    "relationship_type": edge.relationship_type.value,
                }
                for edge in path.edges
            ]

            # 创建路径描述
            path_description = " -> ".join(path.nodes)

            # 添加详细解释，包含路径信息
            details = (
                f"发现从 {source_id} 到 {target_id} 的传递路径: {path_description}，"
                f"路径长度: {len(path.edges)}，置信度: {path.confidence:.2f}。"
                f"基于传递规则，可以推断 {source_id} 通过 {relation_type} 关系直接连接到 {target_id}。"
            )

            # 创建推理结果
            result = InferenceResult(
                conclusion=conclusion,
                confidence=path.confidence,
                evidence=evidence,
                explanation=f"根据增强传递规则，发现多级传递关系。{details}",
                inference_type="enhanced_transitive_relation",
            )

            # 添加结果
            results.append(result)
            generated_relations.add(relation_key)

        # 结果按置信度排序
        results.sort(key=lambda r: r.confidence, reverse=True)

        return results

    def _build_relation_index(self, relations: List[Relationship]) -> Dict[str, List[Relationship]]:
        """构建关系类型索引"""
        index = defaultdict(list)
        for rel in relations:
            rel_type = rel.relationship_type.value
            index[rel_type].append(rel)
        return index


class RelationWeightAdjuster:
    """关系权重动态调整器"""

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """
        初始化关系权重动态调整器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.propagation_factor = self.config.get("weight_propagation_factor", 0.5)
        self.update_threshold = self.config.get("weight_update_threshold", 0.1)
        self.learning_rate = self.config.get("weight_learning_rate", 0.05)
        self.max_rounds = self.config.get("weight_adjustment_rounds", 5)

        # 记录历史权重变化
        self.weight_history = defaultdict(list)

        logger.debug("RelationWeightAdjuster 初始化完成")

    def adjust_weights(
        self, relations: List[Relationship], evidence_weights: Optional[Dict[str, float]] = None
    ) -> Dict[str, float]:
        """
        调整关系权重

        Args:
            relations: 关系列表
            evidence_weights: 证据权重字典，关系ID到权重的映射

        Returns:
            更新后的权重字典，关系ID到权重的映射
        """
        if not relations:
            return {}

        # 如果没有提供证据权重，使用默认权重
        evidence_weights = evidence_weights or {}

        # 创建关系ID到关系的映射
        relation_map = {rel.id: rel for rel in relations}

        # 创建关系图（邻接表）
        graph = defaultdict(list)
        for rel in relations:
            graph[rel.source_id].append((rel.target_id, rel.id))

        # 初始化权重
        weights = {}
        for rel in relations:
            # 使用提供的证据权重或从关系属性中获取或使用默认值
            weights[rel.id] = evidence_weights.get(
                rel.id, rel.properties.get("weight", 1.0) if hasattr(rel, "properties") else 1.0
            )

        # 执行多轮权重调整
        for round_num in range(self.max_rounds):
            # 收集需要更新的权重
            updates = {}

            # 对每个关系进行权重传播
            for rel_id, rel in relation_map.items():
                source_id = rel.source_id
                target_id = rel.target_id

                # 计算传入和传出关系的权重影响
                incoming_weight = 0.0
                outgoing_weight = 0.0

                # 统计从相同目标出发的关系
                for neighbor, out_rel_id in graph[target_id]:
                    if neighbor != source_id:  # 避免自循环
                        outgoing_weight += weights[out_rel_id]

                # 统计指向相同源的关系
                for node in graph:
                    for neighbor, in_rel_id in graph[node]:
                        if neighbor == source_id and node != target_id:  # 避免自循环
                            incoming_weight += weights[in_rel_id]

                # 计算调整因子
                adjustment = (incoming_weight + outgoing_weight) * self.propagation_factor

                # 应用学习率
                delta = self.learning_rate * adjustment

                # 如果变化足够大，记录更新
                current_weight = weights[rel_id]
                if abs(delta) > self.update_threshold * current_weight:
                    new_weight = max(0.1, current_weight + delta)  # 确保权重为正
                    updates[rel_id] = new_weight

            # 如果没有更新，提前结束
            if not updates:
                break

            # 应用更新
            for rel_id, new_weight in updates.items():
                weights[rel_id] = new_weight
                # 记录权重历史
                self.weight_history[rel_id].append(new_weight)

            logger.debug(f"权重调整轮次 {round_num + 1}: 更新了 {len(updates)} 个关系的权重")

        return weights

    def compute_confidence_from_weights(self, weights: Dict[str, float], path: List[str]) -> float:
        """
        根据路径的权重计算置信度

        Args:
            weights: 权重字典，关系ID到权重的映射
            path: 关系ID路径

        Returns:
            路径置信度
        """
        if not path:
            return 0.0

        # 获取路径上所有关系的权重
        path_weights = [weights.get(rel_id, 1.0) for rel_id in path]

        # 计算置信度
        confidence_strategy = self.config.get("confidence_strategy", "product")

        if confidence_strategy == "product":
            # 乘积策略：所有权重的乘积，适合较短路径
            confidence = 1.0
            for weight in path_weights:
                confidence *= max(0.0, min(1.0, 1.0 / (weight if weight > 0 else 1.0)))

        elif confidence_strategy == "harmonic_mean":
            # 调和平均值策略：适合平衡长短路径
            if all(w > 0 for w in path_weights):
                inverted_weights = [1.0 / w for w in path_weights]
                confidence = (
                    len(inverted_weights) / sum(inverted_weights)
                    if sum(inverted_weights) > 0
                    else 0.0
                )
            else:
                confidence = 0.0

        elif confidence_strategy == "weighted_average":
            # 加权平均策略：考虑路径位置的影响
            total_weight = sum(1.0 / (i + 1) for i in range(len(path_weights)))
            confidence = 0.0
            for i, weight in enumerate(path_weights):
                position_weight = 1.0 / (i + 1)
                confidence += (1.0 / (weight if weight > 0 else 1.0)) * (
                    position_weight / total_weight
                )

        else:  # 默认最小值策略
            # 最小值策略：取最弱的链接
            confidence = min(1.0 / (w if w > 0 else 1.0) for w in path_weights)

        # 规范化到[0,1]范围
        confidence = max(0.0, min(1.0, confidence))

        return confidence


class VectorBasedRelationInference:
    """基于向量相似度的关系推理"""

    def __init__(
        self, vector_storage: Optional[VectorStorageManager] = None, config: Dict[str, Any] = None
    ):
        """
        初始化基于向量相似度的关系推理

        Args:
            vector_storage: 向量存储管理器
            config: 配置参数
        """
        self.vector_storage = vector_storage
        self.config = config or {}
        self.similarity_threshold = self.config.get("similarity_threshold", 0.75)
        self.max_similar_entities = self.config.get("max_similar_entities", 50)
        self.enable_relation_transfer = self.config.get("enable_relation_transfer", True)
        self.transfer_confidence_factor = self.config.get("transfer_confidence_factor", 0.8)

        # 性能优化配置
        self.batch_size = self.config.get("vector_batch_size", 100)
        self.similarity_cache = {}  # (entity_id1, entity_id2) -> similarity
        self.vector_cache = {}  # entity_id -> vector

        logger.debug("VectorBasedRelationInference 初始化完成")

    def initialize(self, vector_storage: VectorStorageManager) -> None:
        """
        初始化向量存储

        Args:
            vector_storage: 向量存储管理器
        """
        self.vector_storage = vector_storage

    def infer_relations_from_vectors(
        self,
        entities: List[str],
        relation_types: List[str],
        existing_relations: List[Relationship] = None,
    ) -> List[InferenceResult]:
        """
        根据向量相似度推断实体间的关系

        Args:
            entities: 实体ID列表
            relation_types: 要推断的关系类型列表
            existing_relations: 已存在的关系列表

        Returns:
            推理结果列表
        """
        if not self.vector_storage:
            logger.warning("无法执行基于向量的关系推理：向量存储未初始化")
            return []

        if not entities:
            return []

        # 记录开始时间
        start_time = time.time()
        results = []

        # 获取所有实体的向量表示
        entity_vectors = {}
        unembedded_entities = []

        # 首先检查缓存
        for entity_id in entities:
            if entity_id in self.vector_cache:
                entity_vectors[entity_id] = self.vector_cache[entity_id]
            else:
                unembedded_entities.append(entity_id)

        # 分批次获取向量嵌入
        if unembedded_entities:
            for i in range(0, len(unembedded_entities), self.batch_size):
                batch = unembedded_entities[i : i + self.batch_size]
                try:
                    # 获取批量实体的向量嵌入
                    batch_vectors = self.vector_storage.get_entity_vectors(batch)

                    # 更新向量字典和缓存
                    for entity_id, vector in batch_vectors.items():
                        if vector is not None and len(vector) > 0:
                            entity_vectors[entity_id] = vector
                            self.vector_cache[entity_id] = vector
                except Exception as e:
                    logger.error(f"获取实体向量时出错: {e}")

        # 如果没有有效的向量，返回空结果
        valid_entities = list(entity_vectors.keys())
        if len(valid_entities) < 2:
            logger.warning(f"有效实体数量不足，无法执行向量相似度计算: {len(valid_entities)}")
            return []

        # 构建已存在关系的索引，避免重复推断
        existing_relation_index = set()
        if existing_relations:
            for rel in existing_relations:
                existing_relation_index.add(
                    (rel.source_id, rel.target_id, rel.relationship_type.value)
                )

        # 计算实体间的相似度和推断关系
        for i, entity1 in enumerate(valid_entities):
            # 优化：每个实体只处理最相似的一些实体
            similarities = []

            for j, entity2 in enumerate(valid_entities):
                if i == j:  # 跳过自身
                    continue

                # 检查缓存
                cache_key = (entity1, entity2)
                if cache_key in self.similarity_cache:
                    similarity = self.similarity_cache[cache_key]
                else:
                    # 计算余弦相似度
                    vec1 = entity_vectors[entity1]
                    vec2 = entity_vectors[entity2]

                    # 向量归一化
                    norm1 = np.linalg.norm(vec1)
                    norm2 = np.linalg.norm(vec2)

                    if norm1 > 0 and norm2 > 0:
                        similarity = np.dot(vec1, vec2) / (norm1 * norm2)
                    else:
                        similarity = 0.0

                    # 更新缓存
                    self.similarity_cache[cache_key] = similarity
                    self.similarity_cache[(entity2, entity1)] = similarity  # 对称性

                if similarity >= self.similarity_threshold:
                    similarities.append((entity2, similarity))

            # 按相似度排序并取前N个
            similarities.sort(key=lambda x: x[1], reverse=True)
            top_similar = similarities[: self.max_similar_entities]

            # 生成关系推理结果
            for entity2, similarity in top_similar:
                # 计算基于相似度的置信度
                confidence_base = similarity

                for relation_type in relation_types:
                    # 跳过已存在的关系
                    if (entity1, entity2, relation_type) in existing_relation_index:
                        continue

                    # 根据不同关系类型调整置信度
                    relation_factor = self.config.get(f"{relation_type}_similarity_factor", 1.0)
                    adjusted_confidence = confidence_base * relation_factor

                    # 如果置信度满足阈值，创建推理结果
                    if adjusted_confidence >= self.similarity_threshold:
                        # 创建关系结论
                        conclusion = {
                            "source_id": entity1,
                            "target_id": entity2,
                            "relationship_type": relation_type,
                        }

                        # 创建证据，基于向量相似度
                        evidence = [
                            {
                                "type": "vector_similarity",
                                "source_id": entity1,
                                "target_id": entity2,
                                "similarity": similarity,
                            }
                        ]

                        # 添加详细解释
                        details = (
                            f"实体 {entity1} 和 {entity2} 的向量表示相似度为 {similarity:.4f}，"
                            f"超过阈值 {self.similarity_threshold}。基于语义相似性，"
                            f"推断这两个实体间可能存在 '{relation_type}' 关系。"
                            f"置信度计算: 相似度({similarity:.4f}) × "
                            f"关系因子({relation_factor:.2f}) = {adjusted_confidence:.4f}"
                        )

                        # 创建推理结果
                        result = InferenceResult(
                            conclusion=conclusion,
                            confidence=adjusted_confidence,
                            evidence=evidence,
                            explanation=f"基于向量相似度推断关系。{details}",
                            inference_type="vector_similarity_relation",
                        )

                        # 添加结果
                        results.append(result)

        # 添加关系迁移推理
        if self.enable_relation_transfer and existing_relations:
            transfer_results = self._infer_relations_by_transfer(
                entity_vectors, existing_relations, existing_relation_index
            )
            results.extend(transfer_results)

        # 对结果按置信度排序
        results.sort(key=lambda r: r.confidence, reverse=True)

        process_time = time.time() - start_time
        logger.debug(
            f"基于向量的关系推理完成，处理了 {len(valid_entities)} 个实体，生成了 {len(results)} 个结果，耗时: {process_time:.3f}秒"
        )

        return results

    def _infer_relations_by_transfer(
        self,
        entity_vectors: Dict[str, np.ndarray],
        existing_relations: List[Relationship],
        existing_relation_index: Set[Tuple],
    ) -> List[InferenceResult]:
        """
        通过关系迁移推断新关系

        如果A与B相似，B与C有关系R，则A与C可能有关系R。

        Args:
            entity_vectors: 实体ID到向量的映射
            existing_relations: 已存在的关系列表
            existing_relation_index: 已存在关系的索引集合

        Returns:
            推理结果列表
        """
        results = []

        # 为实体对之间的相似度创建索引
        entity_pairs = []
        for e1 in entity_vectors:
            for e2 in entity_vectors:
                if e1 != e2:
                    cache_key = (e1, e2)
                    if (
                        cache_key in self.similarity_cache
                        and self.similarity_cache[cache_key] >= self.similarity_threshold
                    ):
                        entity_pairs.append((e1, e2, self.similarity_cache[cache_key]))

        # 按相似度排序
        entity_pairs.sort(key=lambda x: x[2], reverse=True)

        # 限制处理的相似实体对数量
        max_pairs = self.config.get("max_transfer_pairs", 1000)
        entity_pairs = entity_pairs[:max_pairs]

        # 为每个相似实体对，迁移关系
        for entity1, entity2, similarity in entity_pairs:
            # 查找实体2参与的关系
            for rel in existing_relations:
                transferred_source = None
                transferred_target = None
                original_rel = None

                # 实体2是关系的源
                if rel.source_id == entity2:
                    transferred_source = entity1
                    transferred_target = rel.target_id
                    original_rel = rel

                # 实体2是关系的目标
                elif rel.target_id == entity2:
                    transferred_source = rel.source_id
                    transferred_target = entity1
                    original_rel = rel

                # 如果找到可以迁移的关系
                if transferred_source and transferred_target and original_rel:
                    rel_type = original_rel.relationship_type.value

                    # 检查是否已存在该关系
                    if (
                        transferred_source,
                        transferred_target,
                        rel_type,
                    ) in existing_relation_index:
                        continue

                    # 避免自循环
                    if transferred_source == transferred_target:
                        continue

                    # 计算迁移置信度
                    rel_confidence = (
                        original_rel.properties.get("confidence", 1.0)
                        if hasattr(original_rel, "properties")
                        else 1.0
                    )
                    transferred_confidence = (
                        similarity * rel_confidence * self.transfer_confidence_factor
                    )

                    # 确保置信度满足阈值
                    if transferred_confidence >= self.similarity_threshold:
                        # 创建关系结论
                        conclusion = {
                            "source_id": transferred_source,
                            "target_id": transferred_target,
                            "relationship_type": rel_type,
                        }

                        # 创建证据
                        evidence = [
                            {
                                "type": "vector_similarity",
                                "source_id": entity1,
                                "target_id": entity2,
                                "similarity": similarity,
                            },
                            {
                                "id": original_rel.id,
                                "type": "relation",
                                "source_id": original_rel.source_id,
                                "target_id": original_rel.target_id,
                                "relationship_type": original_rel.relationship_type.value,
                            },
                        ]

                        # 添加详细解释
                        if rel.source_id == entity2:
                            details = (
                                f"实体 {entity1} 和 {entity2} 的向量表示相似度为 {similarity:.4f}，"
                                f"且存在关系 {entity2} --[{rel_type}]--> {rel.target_id}。"
                                f"通过关系迁移，推断 {entity1} --[{rel_type}]--> {rel.target_id} 可能存在。"
                                f"置信度计算: 相似度({similarity:.4f}) × "
                                f"原关系置信度({rel_confidence:.2f}) × "
                                f"迁移因子({self.transfer_confidence_factor:.2f}) = {transferred_confidence:.4f}"
                            )
                        else:
                            details = (
                                f"实体 {entity1} 和 {entity2} 的向量表示相似度为 {similarity:.4f}，"
                                f"且存在关系 {rel.source_id} --[{rel_type}]--> {entity2}。"
                                f"通过关系迁移，推断 {rel.source_id} --[{rel_type}]--> {entity1} 可能存在。"
                                f"置信度计算: 相似度({similarity:.4f}) × "
                                f"原关系置信度({rel_confidence:.2f}) × "
                                f"迁移因子({self.transfer_confidence_factor:.2f}) = {transferred_confidence:.4f}"
                            )

                        # 创建推理结果
                        result = InferenceResult(
                            conclusion=conclusion,
                            confidence=transferred_confidence,
                            evidence=evidence,
                            explanation=f"基于向量相似度的关系迁移推断。{details}",
                            inference_type="vector_relation_transfer",
                        )

                        # 添加结果
                        results.append(result)

        return results


class RelationInferenceEnhancer:
    """关系推理增强器，整合各种增强功能"""

    def __init__(
        self,
        relation_manager: Optional[RelationManager] = None,
        vector_storage: Optional[VectorStorageManager] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化关系推理增强器

        Args:
            relation_manager: 关系管理器
            vector_storage: 向量存储管理器
            config: 配置参数
        """
        self.relation_manager = relation_manager
        self.vector_storage = vector_storage
        self.config = config or {}

        # 初始化各组件
        self.transitive_optimizer = TransitiveRelationOptimizer(
            config=self.config.get("transitive_optimizer", {})
        )

        self.weight_adjuster = RelationWeightAdjuster(config=self.config.get("weight_adjuster", {}))

        self.vector_inference = VectorBasedRelationInference(
            vector_storage=vector_storage, config=self.config.get("vector_inference", {})
        )

        # 功能开关
        self.enable_transitive_optimization = self.config.get(
            "enable_transitive_optimization", True
        )
        self.enable_weight_adjustment = self.config.get("enable_weight_adjustment", True)
        self.enable_vector_inference = self.config.get("enable_vector_inference", True)

        # 性能指标
        self.performance_metrics = {
            "total_enhanced_relations": 0,
            "transitive_optimized_count": 0,
            "weight_adjusted_count": 0,
            "vector_inferred_count": 0,
            "total_time": 0.0,
        }

        logger.info("关系推理增强器初始化完成")

    def enhance_relation_inference(
        self,
        engine: RelationInferenceEngine,
        source_id: Optional[str] = None,
        relation_types: Optional[List[str]] = None,
        min_confidence: float = 0.6,
    ) -> List[InferenceResult]:
        """
        增强关系推理

        Args:
            engine: 关系推理引擎
            source_id: 源实体ID，为None时对所有实体进行推理
            relation_types: 要推理的关系类型列表，为None时使用所有类型
            min_confidence: 最小置信度

        Returns:
            增强的推理结果列表
        """
        if not self.relation_manager:
            self.relation_manager = engine.relation_manager

        start_time = time.time()
        all_results = []

        # 获取关系
        if source_id:
            relationships = self.relation_manager.get_entity_relations(source_id, direction="both")
        else:
            # 获取所有关系
            # 优化：分批处理以避免内存问题
            query = RelationQuery()
            relationships = self.relation_manager.query_relations(query)

        if not relationships:
            logger.info("没有找到关系，无法进行增强推理")
            return []

        # 如果未指定关系类型，则从现有关系中提取
        if not relation_types:
            relation_types = set()
            for rel in relationships:
                relation_types.add(rel.relationship_type.value)
            relation_types = list(relation_types)

        # 1. 应用传递关系优化
        transitive_results = []
        if self.enable_transitive_optimization:
            transitive_start = time.time()

            # 获取需要传递推理的关系类型
            transitive_types = self.config.get("transitive_relation_types", relation_types)
            transitive_types = [t for t in transitive_types if t in relation_types]

            if transitive_types:
                # 构建关系索引
                relation_index = {}
                for rel in relationships:
                    rel_type = rel.relationship_type.value
                    if rel_type not in relation_index:
                        relation_index[rel_type] = []
                    relation_index[rel_type].append(rel)

                # 对每个关系类型执行传递推理
                for rel_type in transitive_types:
                    # 获取所有指定源实体的关系路径
                    source_ids = (
                        [source_id]
                        if source_id
                        else list(set(rel.source_id for rel in relationships))
                    )

                    # 限制处理的源实体数量
                    max_sources = self.config.get("max_transitive_sources", 100)
                    if len(source_ids) > max_sources:
                        logger.info(
                            f"传递优化：源实体数量 {len(source_ids)} 超过限制 {max_sources}，将随机选择 {max_sources} 个实体"
                        )
                        import random

                        random.shuffle(source_ids)
                        source_ids = source_ids[:max_sources]

                    # 获取关系路径
                    for src_id in source_ids:
                        paths = self.transitive_optimizer.find_transitive_paths(
                            relationships, src_id, rel_type, relation_index
                        )

                        # 生成推理结果
                        type_results = self.transitive_optimizer.generate_inference_results(
                            paths, rel_type, min_confidence, engine.rules.get("transitive_relation")
                        )

                        transitive_results.extend(type_results)

            # 更新性能指标
            transitive_time = time.time() - transitive_start
            self.performance_metrics["transitive_optimized_count"] += len(transitive_results)

            logger.info(
                f"传递关系优化完成，生成了 {len(transitive_results)} 个结果，耗时: {transitive_time:.3f}秒"
            )
            all_results.extend(transitive_results)

        # 2. 应用关系权重调整
        adjusted_weights = {}
        if self.enable_weight_adjustment:
            weight_start = time.time()

            # 调整关系权重
            adjusted_weights = self.weight_adjuster.adjust_weights(relationships)

            # 更新关系属性
            weight_adjusted_count = 0
            for rel_id, weight in adjusted_weights.items():
                for rel in relationships:
                    if rel.id == rel_id:
                        old_weight = (
                            rel.properties.get("weight", 1.0) if hasattr(rel, "properties") else 1.0
                        )
                        if abs(weight - old_weight) > 0.01:  # 忽略微小变化
                            if not hasattr(rel, "properties"):
                                rel.properties = {}
                            rel.properties["weight"] = weight
                            rel.properties["weight_adjusted"] = True
                            weight_adjusted_count += 1
                        break

            # 更新性能指标
            weight_time = time.time() - weight_start
            self.performance_metrics["weight_adjusted_count"] += weight_adjusted_count

            logger.info(
                f"关系权重调整完成，更新了 {weight_adjusted_count} 个关系的权重，耗时: {weight_time:.3f}秒"
            )

        # 3. 应用基于向量相似度的关系推理
        vector_results = []
        if self.enable_vector_inference and self.vector_storage:
            vector_start = time.time()

            # 获取所有相关实体ID
            entity_ids = set()
            if source_id:
                entity_ids.add(source_id)
                for rel in relationships:
                    if rel.source_id == source_id:
                        entity_ids.add(rel.target_id)
                    elif rel.target_id == source_id:
                        entity_ids.add(rel.source_id)
            else:
                for rel in relationships:
                    entity_ids.add(rel.source_id)
                    entity_ids.add(rel.target_id)

            # 限制处理的实体数量
            max_entities = self.config.get("max_vector_entities", 500)
            if len(entity_ids) > max_entities:
                logger.info(
                    f"向量推理：实体数量 {len(entity_ids)} 超过限制 {max_entities}，将随机选择 {max_entities} 个实体"
                )
                import random

                entity_ids = list(entity_ids)
                random.shuffle(entity_ids)
                entity_ids = entity_ids[:max_entities]

            # 执行基于向量的关系推理
            vector_results = self.vector_inference.infer_relations_from_vectors(
                list(entity_ids), relation_types, relationships
            )

            # 更新性能指标
            vector_time = time.time() - vector_start
            self.performance_metrics["vector_inferred_count"] += len(vector_results)

            logger.info(
                f"基于向量的关系推理完成，生成了 {len(vector_results)} 个结果，耗时: {vector_time:.3f}秒"
            )
            all_results.extend(vector_results)

        # 合并结果，避免重复
        if len(all_results) > 1:
            # 按结论对结果进行分组
            grouped_results = {}
            for result in all_results:
                key = (
                    result.conclusion.get("source_id", ""),
                    result.conclusion.get("target_id", ""),
                    result.conclusion.get("relationship_type", ""),
                )

                if (
                    key not in grouped_results
                    or result.confidence > grouped_results[key].confidence
                ):
                    grouped_results[key] = result

            # 重构结果列表
            all_results = list(grouped_results.values())

            # 按置信度排序
            all_results.sort(key=lambda r: r.confidence, reverse=True)

        # 更新总体性能指标
        total_time = time.time() - start_time
        self.performance_metrics["total_enhanced_relations"] += len(all_results)
        self.performance_metrics["total_time"] += total_time

        logger.info(
            f"关系推理增强完成，总共生成了 {len(all_results)} 个结果，总耗时: {total_time:.3f}秒"
        )

        return all_results

    def get_performance_metrics(self) -> Dict[str, Any]:
        """获取性能指标"""
        metrics = self.performance_metrics.copy()

        # 添加派生指标
        if metrics["total_time"] > 0:
            metrics["relations_per_second"] = (
                metrics["total_enhanced_relations"] / metrics["total_time"]
            )
        else:
            metrics["relations_per_second"] = 0

        # 添加组件指标
        metrics["components"] = {
            "transitive_optimizer": {
                "enabled": self.enable_transitive_optimization,
                "count": metrics["transitive_optimized_count"],
            },
            "weight_adjuster": {
                "enabled": self.enable_weight_adjustment,
                "count": metrics["weight_adjusted_count"],
            },
            "vector_inference": {
                "enabled": self.enable_vector_inference,
                "count": metrics["vector_inferred_count"],
            },
        }

        return metrics


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器
    relation_manager = RelationManager()

    # 创建关系推理引擎
    engine = RelationInferenceEngine(relation_manager=relation_manager)

    # 创建增强器
    enhancer = RelationInferenceEnhancer(relation_manager=relation_manager)

    # 创建示例实体和关系
    relationship1 = Relationship(
        id="R1", source_id="E1", target_id="E2", relationship_type=RelationType.CONTAINS
    )

    relationship2 = Relationship(
        id="R2", source_id="E2", target_id="E3", relationship_type=RelationType.CONTAINS
    )

    # 添加关系
    relation_manager.add_relation(relationship1)
    relation_manager.add_relation(relationship2)

    # 执行增强推理
    results = enhancer.enhance_relation_inference(engine, source_id="E1")

    # 打印结果
    print(f"增强推理结果数量: {len(results)}")
    for result in results:
        print(f"推理结论: {result.conclusion}")
        print(f"置信度: {result.confidence}")
        print(f"推理类型: {result.inference_type}")
        print(f"解释: {result.explanation}")
        print("---")

    # 查看性能指标
    metrics = enhancer.get_performance_metrics()
    print(f"性能指标: {metrics}")


# 向后兼容别名 — 多个模块通过此名称引用
EnhancedRelationInferenceEngine = RelationInferenceEnhancer


def enhance_relation_inference_engine(base_engine: Any) -> Any:
    """工厂函数：增强已有的关系推理引擎"""
    return RelationInferenceEnhancer(
        relation_manager=getattr(base_engine, "relation_manager", None)
    )
