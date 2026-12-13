"""
跨领域知识连接增强模块

为CrossDomainConnector提供高级扩展，增强跨领域知识连接能力，支持更复杂的
知识图谱领域间推理、知识融合和智能模式识别。
"""

import json
import logging
import math
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..entity_model import EntityModel, EntityType
from ..relation_model import RelationType
from ..vector_storage import SearchResult, VectorStorageManager
from .cross_domain import CrossDomainConnector, DomainConnection, DomainType
from .domain_transfer_patterns import DomainKnowledgeTransfer, DomainTransferPattern
from .inference_engine import InferenceResult


# 配置日志
logger = logging.getLogger(__name__)


class CrossDomainMetapath:
    """
    跨领域元路径

    表示不同领域之间的知识传递路径，包含多个领域节点和转换规则。
    """

    def __init__(self, name: str, description: str = "", confidence: float = 0.8) -> None:
        """
        初始化跨领域元路径

        Args:
            name: 元路径名称
            description: 元路径描述
            confidence: 置信度
        """
        self.name = name
        self.description = description
        self.confidence = confidence
        self.path = []  # 领域序列
        self.transformations = []  # 转换规则列表
        self.metadata = {}  # 元数据
        self.created_at = time.time()

    def add_domain(self, domain: DomainType) -> None:
        """
        添加领域节点

        Args:
            domain: 领域类型
        """
        self.path.append(domain)

    def add_transformation(
        self, source_idx: int, target_idx: int, transformation_rules: Dict[str, Any]
    ) -> None:
        """
        添加转换规则

        Args:
            source_idx: 源领域索引
            target_idx: 目标领域索引
            transformation_rules: 转换规则
        """
        self.transformations.append(
            {"source_idx": source_idx, "target_idx": target_idx, "rules": transformation_rules}
        )

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        return {
            "name": self.name,
            "description": self.description,
            "confidence": self.confidence,
            "path": [domain.value for domain in self.path],
            "transformations": self.transformations,
            "metadata": self.metadata,
            "created_at": self.created_at,
        }


class EnhancedCrossDomainConnector:
    """
    增强型跨领域连接器

    提供扩展的跨领域知识连接功能，包括元路径发现、多跳推理和知识融合。
    """

    def __init__(self, cross_domain_connector: CrossDomainConnector) -> None:
        """
        初始化增强型跨领域连接器

        Args:
            cross_domain_connector: 基础跨领域连接器
        """
        self.connector = cross_domain_connector

        # 访问内部组件
        self.relation_manager = cross_domain_connector.relation_manager
        self.graph_query = cross_domain_connector.graph_query
        self.vector_storage = cross_domain_connector.vector_storage
        self.connector_config = cross_domain_connector.connector_config

        # 创建知识转移组件
        self.knowledge_transfer = DomainKnowledgeTransfer(
            cross_domain_connector=cross_domain_connector
        )

        # 缓存
        self.metapath_cache = {}  # {source_domain}_{target_domain} -> 元路径列表
        self.multihop_cache = {}  # {source_id}_{target_domains} -> 推理结果

        # 统计信息
        self.stats = {
            "metapaths_discovered": 0,
            "multihop_inferences": 0,
            "successful_inferences": 0,
            "total_processing_time": 0.0,
            "start_time": time.time(),
        }

    def find_domain_metapaths(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        max_length: int = 3,
    ) -> List[CrossDomainMetapath]:
        """
        发现领域元路径

        寻找从源领域到目标领域的可能元路径，包括中间领域和转换规则。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            max_length: 最大路径长度

        Returns:
            元路径列表
        """
        start_time = time.time()

        # 转换领域类型
        if isinstance(source_domain, str):
            source_domain = DomainType(source_domain)
        if isinstance(target_domain, str):
            target_domain = DomainType(target_domain)

        # 检查缓存
        cache_key = f"{source_domain.value}_{target_domain.value}_{max_length}"
        if cache_key in self.metapath_cache:
            return self.metapath_cache[cache_key]

        # 获取所有领域连接
        all_connections = self.connector_config.connections

        # 构建领域图
        domain_graph = defaultdict(list)

        for conn in all_connections:
            domain_graph[conn.source_domain].append(
                {
                    "domain": conn.target_domain,
                    "relation": conn.relation_type,
                    "confidence": conn.confidence,
                    "mapping_rules": conn.mapping_rules,
                }
            )

            # 添加反向连接（如果合理）
            if conn.relation_type.value not in [
                "affects",
                "implements",
            ]:  # 例如，这些关系通常是单向的
                domain_graph[conn.target_domain].append(
                    {
                        "domain": conn.source_domain,
                        "relation": conn.relation_type,  # 或者使用反向关系类型
                        "confidence": conn.confidence * 0.9,  # 反向连接可能置信度较低
                        "mapping_rules": conn.mapping_rules,  # 反向映射规则可能需要调整
                    }
                )

        # 使用BFS查找所有路径
        discovered_paths = []

        # 初始路径只包含源领域
        initial_path = [source_domain]
        queue = [(initial_path, [])]  # (path, transformations)

        while queue:
            current_path, current_transformations = queue.pop(0)
            current_domain = current_path[-1]

            # 如果达到目标领域，添加到发现的路径中
            if current_domain == target_domain and len(current_path) > 1:
                # 创建元路径
                metapath = CrossDomainMetapath(
                    name=f"Path-{len(discovered_paths) + 1}",
                    description=f"从 {source_domain.value} 到 {target_domain.value} 的路径，经过 {', '.join([d.value for d in current_path[1:-1]])}",
                    confidence=0.8,  # 默认置信度，可以基于路径特性调整
                )

                # 添加领域节点
                for domain in current_path:
                    metapath.add_domain(domain)

                # 添加转换规则
                for transformation in current_transformations:
                    metapath.add_transformation(
                        source_idx=transformation["source_idx"],
                        target_idx=transformation["target_idx"],
                        transformation_rules=transformation["rules"],
                    )

                # 计算置信度
                if current_transformations:
                    confidence_values = [t.get("confidence", 0.8) for t in current_transformations]
                    metapath.confidence = (
                        sum(confidence_values) / len(confidence_values)
                    ) * math.pow(0.9, len(current_path) - 2)

                # 添加元数据
                metapath.metadata["path_length"] = len(current_path)
                metapath.metadata["direct_connection"] = len(current_path) == 2

                discovered_paths.append(metapath)
                continue

            # 如果路径太长，跳过
            if len(current_path) >= max_length:
                continue

            # 探索相邻领域
            for connection in domain_graph[current_domain]:
                next_domain = connection["domain"]

                # 避免环路
                if next_domain in current_path:
                    continue

                # 创建新路径
                new_path = current_path + [next_domain]

                # 创建新转换
                new_transformation = {
                    "source_idx": len(current_path) - 1,
                    "target_idx": len(current_path),
                    "rules": connection["mapping_rules"],
                    "relation": connection["relation"].value,
                    "confidence": connection["confidence"],
                }

                new_transformations = current_transformations + [new_transformation]

                # 添加到队列
                queue.append((new_path, new_transformations))

        # 缓存结果
        self.metapath_cache[cache_key] = discovered_paths

        # 更新统计信息
        self.stats["metapaths_discovered"] += len(discovered_paths)
        self.stats["total_processing_time"] += time.time() - start_time

        return discovered_paths

    def find_multihop_connections(
        self,
        source_id: str,
        target_domains: List[str] = None,
        max_hops: int = 3,
        min_confidence: float = 0.6,
    ) -> InferenceResult:
        """
        查找多跳连接

        执行多跳推理，在多个领域间发现潜在连接。

        Args:
            source_id: 源实体ID
            target_domains: 目标领域列表
            max_hops: 最大跳数
            min_confidence: 最小置信度

        Returns:
            推理结果
        """
        start_time = time.time()

        # 如果未指定目标领域，使用所有领域
        if not target_domains:
            target_domains = [domain.value for domain in DomainType]

        # 检查缓存
        cache_key = f"{source_id}_{'-'.join(sorted(target_domains))}_{max_hops}"
        if cache_key in self.multihop_cache:
            return self.multihop_cache[cache_key]

        # 获取源实体领域
        source_domain = self.connector._identify_entity_domain(source_id)
        if not source_domain:
            logger.warning(f"无法确定实体 {source_id} 的领域")
            result = InferenceResult(
                conclusion={"error": "无法确定源实体的领域"},
                confidence=0.0,
                explanation="无法确定源实体的领域，无法建立多跳连接。",
                inference_type="multihop:error",
            )
            return result

        # 排除源实体的领域
        filtered_target_domains = [
            domain for domain in target_domains if domain != source_domain.value
        ]

        # 查找潜在的多跳连接
        all_connections = []
        evidence = []

        # 对每个目标领域，查找元路径
        for target_domain_str in filtered_target_domains:
            target_domain = DomainType(target_domain_str)

            # 查找元路径
            metapaths = self.find_domain_metapaths(
                source_domain=source_domain,
                target_domain=target_domain,
                max_length=max_hops + 1,  # +1 因为路径包括源和目标
            )

            # 如果没有元路径，跳过
            if not metapaths:
                continue

            # 对每个元路径，执行多跳推理
            for metapath in metapaths:
                # 创建分层连接队列
                connection_queue = [
                    {
                        "entity_id": source_id,
                        "domain": source_domain,
                        "path": [source_id],
                        "confidence": 1.0,
                        "hop": 0,
                    }
                ]

                final_connections = []

                # 执行分层搜索
                for hop in range(max_hops):
                    if hop >= len(metapath.path) - 1:
                        break

                    new_queue = []

                    for conn in connection_queue:
                        current_entity = conn["entity_id"]
                        current_domain = conn["domain"]
                        current_path = conn["path"]
                        current_confidence = conn["confidence"]

                        # 如果当前实体已经在目标领域，添加到最终结果
                        if current_domain == target_domain:
                            final_connections.append(conn)
                            continue

                        # 获取下一个领域
                        next_domain_idx = hop + 1
                        if next_domain_idx >= len(metapath.path):
                            continue

                        next_domain = metapath.path[next_domain_idx]

                        # 获取转换规则
                        transformation = None
                        for t in metapath.transformations:
                            if t["source_idx"] == hop and t["target_idx"] == next_domain_idx:
                                transformation = t
                                break

                        if not transformation:
                            continue

                        # 查找下一跳连接
                        next_connections = self._find_next_hop_connections(
                            entity_id=current_entity,
                            source_domain=current_domain,
                            target_domain=next_domain,
                            transformation_rules=transformation["rules"],
                            min_confidence=min_confidence,
                        )

                        # 添加到新队列
                        for next_conn in next_connections:
                            # 避免环路
                            if next_conn["entity_id"] in current_path:
                                continue

                            # 计算新置信度
                            new_confidence = current_confidence * next_conn["confidence"]

                            # 如果置信度太低，跳过
                            if new_confidence < min_confidence:
                                continue

                            # 创建新连接
                            new_conn = {
                                "entity_id": next_conn["entity_id"],
                                "domain": next_domain,
                                "path": current_path + [next_conn["entity_id"]],
                                "relations": conn.get("relations", []) + [next_conn["relation"]],
                                "confidence": new_confidence,
                                "hop": hop + 1,
                            }

                            new_queue.append(new_conn)

                    # 更新队列
                    connection_queue = new_queue

                # 添加最终连接到结果
                final_connections.extend(connection_queue)

                # 过滤结果：只保留到达目标领域的连接
                target_connections = [
                    conn
                    for conn in final_connections
                    if conn["domain"] == target_domain and conn["confidence"] >= min_confidence
                ]

                # 如果有连接，添加到结果
                if target_connections:
                    # 处理连接结果
                    processed_connections = []

                    for conn in target_connections:
                        # 获取路径中的实体信息
                        path_info = []
                        for i, entity_id in enumerate(conn["path"]):
                            entity_info = self._get_entity_info(entity_id)
                            if entity_info:
                                path_info.append(entity_info)

                        # 创建连接结果
                        processed_conn = {
                            "source_id": source_id,
                            "target_id": conn["entity_id"],
                            "source_domain": source_domain.value,
                            "target_domain": target_domain.value,
                            "confidence": conn["confidence"],
                            "hop_count": conn["hop"],
                            "path": conn["path"],
                            "path_info": path_info,
                            "relations": conn.get("relations", []),
                            "metapath": metapath.name,
                        }

                        processed_connections.append(processed_conn)

                    # 添加到总结果
                    all_connections.extend(processed_connections)

                    # 添加证据
                    evidence.append(
                        {
                            "type": "metapath",
                            "metapath": metapath.name,
                            "domain_path": [domain.value for domain in metapath.path],
                            "connections": len(processed_connections),
                        }
                    )

        # 对连接进行去重和排序
        unique_connections = self._deduplicate_connections(all_connections)
        sorted_connections = sorted(unique_connections, key=lambda x: x["confidence"], reverse=True)

        # 计算整体置信度
        confidence = 0.0
        if sorted_connections:
            confidence = sum(conn["confidence"] for conn in sorted_connections) / len(
                sorted_connections
            )

        # 创建推理结果
        result = InferenceResult(
            conclusion={
                "source_id": source_id,
                "source_domain": source_domain.value,
                "target_domains": filtered_target_domains,
                "connections": sorted_connections,
                "connection_count": len(sorted_connections),
            },
            confidence=confidence,
            evidence=evidence,
            explanation=f"从实体 {source_id} ({source_domain.value} 领域) 发现了 {len(sorted_connections)} 个多跳跨领域连接。",
            inference_type="multihop:connections",
        )

        # 缓存结果
        self.multihop_cache[cache_key] = result

        # 更新统计信息
        self.stats["multihop_inferences"] += 1
        if sorted_connections:
            self.stats["successful_inferences"] += 1
        self.stats["total_processing_time"] += time.time() - start_time

        return result

    def transfer_domain_knowledge_enhanced(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        entity_ids: List[str] = None,
        use_patterns: bool = True,
        auto_create: bool = False,
    ) -> Dict[str, Any]:
        """
        增强版领域知识迁移

        执行增强版的跨领域知识迁移，支持模式识别和优化。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            entity_ids: 源实体ID列表
            use_patterns: 是否使用模式
            auto_create: 是否自动创建新关系

        Returns:
            迁移结果
        """
        # 使用知识转移组件
        if use_patterns:
            return self.knowledge_transfer.transfer_knowledge_with_patterns(
                source_domain=source_domain,
                target_domain=target_domain,
                entity_ids=entity_ids,
                auto_discover=entity_ids is None,
            )
        return self.knowledge_transfer.transfer_knowledge(
            source_domain=source_domain,
            target_domain=target_domain,
            entity_ids=entity_ids,
            auto_discover=entity_ids is None,
            auto_create=auto_create,
        )

    def analyze_domain_connections(
        self, source_domain: Union[DomainType, str], target_domain: Union[DomainType, str]
    ) -> Dict[str, Any]:
        """
        分析领域连接

        深入分析两个领域之间的连接情况，包括模式、统计和洞察。

        Args:
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            分析结果
        """
        start_time = time.time()

        # 转换领域类型
        if isinstance(source_domain, str):
            source_domain = DomainType(source_domain)
        if isinstance(target_domain, str):
            target_domain = DomainType(target_domain)

        # 获取基础迁移模式
        transfer_patterns = self.connector.find_domain_transfer_patterns(
            source_domain, target_domain
        )

        if "error" in transfer_patterns:
            return transfer_patterns

        # 获取元路径
        metapaths = self.find_domain_metapaths(source_domain, target_domain)

        # 分析实体类型连接
        entity_type_connections = self._analyze_entity_type_connections(
            source_domain, target_domain
        )

        # 分析关系类型分布
        relation_distribution = self._analyze_relation_distribution(source_domain, target_domain)

        # 生成连接洞察
        insights = self._generate_connection_insights(
            source_domain, target_domain, transfer_patterns, metapaths
        )

        # 准备结果
        result = {
            "source_domain": source_domain.value,
            "target_domain": target_domain.value,
            "transfer_patterns": transfer_patterns.get("transfer_patterns", {}),
            "metapaths": [metapath.to_dict() for metapath in metapaths],
            "entity_type_connections": entity_type_connections,
            "relation_distribution": relation_distribution,
            "insights": insights,
            "processing_time": time.time() - start_time,
        }

        return result

    def _find_next_hop_connections(
        self,
        entity_id: str,
        source_domain: DomainType,
        target_domain: DomainType,
        transformation_rules: Dict[str, Any],
        min_confidence: float,
    ) -> List[Dict[str, Any]]:
        """
        查找下一跳连接

        根据转换规则，查找从源实体到目标领域的直接连接。

        Args:
            entity_id: 源实体ID
            source_domain: 源领域
            target_domain: 目标领域
            transformation_rules: 转换规则
            min_confidence: 最小置信度

        Returns:
            连接列表
        """
        connections = []

        # 获取实体关系
        entity_relations = self.relation_manager.get_entity_relations(
            entity_id, direction="outgoing"
        )

        # 获取关系映射
        relation_mappings = transformation_rules.get("relation_mappings", {})

        # 对每个关系，检查是否可以映射到目标领域
        for relation in entity_relations:
            rel_type = relation.relationship_type.value

            # 检查是否有映射
            target_rel_type = relation_mappings.get(rel_type)
            if not target_rel_type:
                continue

            # 获取目标实体
            target_entity_id = relation.target_id

            # 检查目标实体领域
            target_entity_domain = self.connector._identify_entity_domain(target_entity_id)
            if not target_entity_domain or target_entity_domain != target_domain:
                continue

            # 计算置信度
            confidence = relation.confidence if hasattr(relation, "confidence") else 0.8

            # 如果置信度太低，跳过
            if confidence < min_confidence:
                continue

            # 创建连接
            connection = {
                "entity_id": target_entity_id,
                "domain": target_domain,
                "relation": {
                    "type": target_rel_type,
                    "source_relation": rel_type,
                    "source_id": entity_id,
                    "target_id": target_entity_id,
                },
                "confidence": confidence,
            }

            connections.append(connection)

        return connections

    def _get_entity_info(self, entity_id: str) -> Dict[str, Any]:
        """
        获取实体信息

        获取实体的基本信息，包括领域、类型等。

        Args:
            entity_id: 实体ID

        Returns:
            实体信息
        """
        # 尝试从向量存储获取
        if self.vector_storage.is_available():
            try:
                entity_data = self.vector_storage.get_by_id(entity_id)
                if entity_data:
                    # 提取基本信息
                    entity_info = {
                        "id": entity_id,
                        "domain": entity_data.get("metadata", {}).get("domain"),
                        "type": entity_data.get("metadata", {}).get("type"),
                        "name": entity_data.get("metadata", {}).get("name", entity_id),
                    }
                    return entity_info
            except Exception as e:
                logger.warning(f"从向量存储获取实体 {entity_id} 信息时出错: {e}")

        # 尝试从关系获取
        try:
            # 获取实体的关系
            relations = self.relation_manager.get_entity_relations(entity_id, direction="both")

            if relations:
                # 尝试从关系属性中提取信息
                domain = None
                entity_type = None
                name = None

                for relation in relations:
                    # 检查是否有领域信息
                    if hasattr(relation, "properties"):
                        if "domain" in relation.properties and not domain:
                            domain = relation.properties["domain"]

                        if "source_type" in relation.properties and not entity_type:
                            entity_type = relation.properties["source_type"]

                        if "name" in relation.properties and not name:
                            name = relation.properties["name"]

                # 如果找到信息，返回
                if domain or entity_type:
                    return {
                        "id": entity_id,
                        "domain": domain,
                        "type": entity_type,
                        "name": name or entity_id,
                    }
        except Exception as e:
            logger.warning(f"从关系获取实体 {entity_id} 信息时出错: {e}")

        # 如果无法获取详细信息，返回基本信息
        domain = self.connector._identify_entity_domain(entity_id)
        return {"id": entity_id, "domain": domain.value if domain else None, "name": entity_id}

    def _deduplicate_connections(self, connections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        去重连接

        对连接列表进行去重，避免重复。

        Args:
            connections: 连接列表

        Returns:
            去重后的连接列表
        """
        # 使用集合记录已处理的连接
        processed = set()
        unique_connections = []

        for conn in connections:
            # 创建唯一标识
            key = f"{conn['source_id']}_{conn['target_id']}"

            # 如果已处理，跳过
            if key in processed:
                continue

            # 添加到结果和已处理集合
            unique_connections.append(conn)
            processed.add(key)

        return unique_connections

    def _analyze_entity_type_connections(
        self, source_domain: DomainType, target_domain: DomainType
    ) -> Dict[str, Any]:
        """
        分析实体类型连接

        分析两个领域之间的实体类型连接情况。

        Args:
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            实体类型连接分析
        """
        # 查询所有已知的跨领域连接
        entity_type_stats = defaultdict(lambda: defaultdict(int))

        try:
            # 创建查询
            query = {"source_domain": source_domain.value, "target_domain": target_domain.value}

            # 从关系管理器获取连接
            relations = self.relation_manager.query_relations(query)

            # 统计实体类型连接
            for relation in relations:
                source_id = relation.source_id
                target_id = relation.target_id

                # 获取实体信息
                source_info = self._get_entity_info(source_id)
                target_info = self._get_entity_info(target_id)

                # 提取类型
                source_type = source_info.get("type", "unknown")
                target_type = target_info.get("type", "unknown")

                # 统计
                entity_type_stats[source_type][target_type] += 1

            # 转换为常规字典
            result = {}
            for source_type, targets in entity_type_stats.items():
                result[source_type] = dict(targets)

            return {
                "connection_counts": result,
                "total_connections": sum(
                    sum(targets.values()) for targets in entity_type_stats.values()
                ),
            }

        except Exception as e:
            logger.warning(f"分析实体类型连接时出错: {e}")
            return {"error": str(e), "connection_counts": {}, "total_connections": 0}

    def _analyze_relation_distribution(
        self, source_domain: DomainType, target_domain: DomainType
    ) -> Dict[str, Any]:
        """
        分析关系类型分布

        分析两个领域之间的关系类型分布情况。

        Args:
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            关系类型分布分析
        """
        # 查询所有已知的跨领域连接
        relation_stats = Counter()

        try:
            # 创建查询
            query = {"source_domain": source_domain.value, "target_domain": target_domain.value}

            # 从关系管理器获取连接
            relations = self.relation_manager.query_relations(query)

            # 统计关系类型
            for relation in relations:
                rel_type = relation.relationship_type.value
                relation_stats[rel_type] += 1

            # 获取最常见的关系类型
            most_common = relation_stats.most_common(10)

            return {
                "relation_counts": dict(relation_stats),
                "most_common": most_common,
                "total_relations": sum(relation_stats.values()),
            }

        except Exception as e:
            logger.warning(f"分析关系类型分布时出错: {e}")
            return {"error": str(e), "relation_counts": {}, "most_common": [], "total_relations": 0}

    def _generate_connection_insights(
        self,
        source_domain: DomainType,
        target_domain: DomainType,
        transfer_patterns: Dict[str, Any],
        metapaths: List[CrossDomainMetapath],
    ) -> List[Dict[str, Any]]:
        """
        生成连接洞察

        基于分析结果生成连接洞察，提供建议和发现。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            transfer_patterns: 迁移模式
            metapaths: 元路径列表

        Returns:
            连接洞察列表
        """
        insights = []

        # 提取关键信息
        relation_stats = transfer_patterns.get("transfer_patterns", {}).get(
            "relation_type_distribution", {}
        )
        entity_mappings = transfer_patterns.get("transfer_patterns", {}).get("entity_mappings", {})

        # 洞察1：关系类型分布
        if relation_stats:
            # 获取最常见的关系类型
            top_relations = sorted(relation_stats.items(), key=lambda x: x[1], reverse=True)[:3]

            insight = {
                "type": "relation_distribution",
                "title": "主要关系类型",
                "description": f"从 {source_domain.value} 到 {target_domain.value} 的主要关系类型是: "
                + ", ".join([f"{rel} ({count}次)" for rel, count in top_relations]),
                "priority": "medium",
            }
            insights.append(insight)

        # 洞察2：实体映射
        if entity_mappings:
            # 计算映射数量
            mapping_count = sum(len(target_types) for target_types in entity_mappings.values())

            insight = {
                "type": "entity_mappings",
                "title": "实体类型映射",
                "description": f"存在 {len(entity_mappings)} 种源实体类型与 {mapping_count} 种目标实体类型的映射关系。",
                "priority": "high" if mapping_count > 5 else "medium",
            }
            insights.append(insight)

        # 洞察3：元路径
        if metapaths:
            # 检查直接路径
            direct_paths = [
                path for path in metapaths if path.metadata.get("direct_connection", False)
            ]

            if direct_paths:
                insight = {
                    "type": "direct_connection",
                    "title": "直接连接",
                    "description": f"存在从 {source_domain.value} 到 {target_domain.value} 的直接连接路径，共 {len(direct_paths)} 条。",
                    "priority": "high",
                }
                insights.append(insight)

            # 检查间接路径
            indirect_paths = [
                path for path in metapaths if not path.metadata.get("direct_connection", False)
            ]

            if indirect_paths:
                # 按路径长度分组
                path_by_length = defaultdict(list)
                for path in indirect_paths:
                    path_by_length[path.metadata.get("path_length", 0)].append(path)

                # 生成洞察
                for length, paths in sorted(path_by_length.items()):
                    insight = {
                        "type": "indirect_connection",
                        "title": f"{length - 1}跳间接连接",
                        "description": f"存在 {len(paths)} 条通过 {length - 2} 个中间领域从 {source_domain.value} 到 {target_domain.value} 的间接连接路径。",
                        "priority": "medium" if length <= 3 else "low",
                    }
                    insights.append(insight)

        # 洞察4：知识转移建议
        suggestions = transfer_patterns.get("knowledge_transfer_suggestions", [])

        if suggestions:
            for suggestion in suggestions[:3]:  # 最多3个建议
                insight = {
                    "type": "transfer_suggestion",
                    "title": suggestion.get("description", "知识转移建议"),
                    "description": suggestion.get("details", ""),
                    "priority": suggestion.get("priority", "medium"),
                }
                insights.append(insight)

        # 洞察5：领域差异
        source_entity_types = transfer_patterns.get("source_domain", {}).get("entity_types", [])
        target_entity_types = transfer_patterns.get("target_domain", {}).get("entity_types", [])

        if source_entity_types and target_entity_types:
            # 计算共同类型
            common_types = set(source_entity_types).intersection(set(target_entity_types))

            insight = {
                "type": "domain_similarity",
                "title": "领域相似性",
                "description": f"{source_domain.value} 和 {target_domain.value} 领域有 {len(common_types)} 种共同实体类型，"
                + f"相似度为 {len(common_types) / max(len(source_entity_types), len(target_entity_types)):.2f}。",
                "priority": "medium",
            }
            insights.append(insight)

        return insights

    def enhance_cross_domain_connector(self) -> None:
        """
        增强跨领域连接器

        向基础跨领域连接器添加增强功能，扩展其能力。
        """
        # 添加方法
        self.connector.find_domain_metapaths = self.find_domain_metapaths
        self.connector.find_multihop_connections = self.find_multihop_connections
        self.connector.transfer_domain_knowledge_enhanced = self.transfer_domain_knowledge_enhanced
        self.connector.analyze_domain_connections = self.analyze_domain_connections

        # 添加属性
        self.connector.knowledge_transfer = self.knowledge_transfer
        self.connector.metapath_cache = self.metapath_cache
        self.connector.multihop_cache = self.multihop_cache

        # 更新统计信息记录
        original_stats = self.connector.get_stats

        def enhanced_stats() -> Any:
            stats = original_stats()
            stats["enhanced"] = {
                "metapaths_discovered": self.stats["metapaths_discovered"],
                "multihop_inferences": self.stats["multihop_inferences"],
                "successful_inferences": self.stats["successful_inferences"],
            }
            return stats

        self.connector.get_stats = enhanced_stats

        logger.info("跨领域连接器增强完成，添加了元路径发现、多跳推理和知识融合功能。")

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        stats = self.stats.copy()

        # 计算运行时间
        uptime = time.time() - stats["start_time"]
        stats["uptime"] = uptime

        # 计算缓存大小
        stats["metapath_cache_size"] = len(self.metapath_cache)
        stats["multihop_cache_size"] = len(self.multihop_cache)

        # 计算成功率
        if stats["multihop_inferences"] > 0:
            stats["inference_success_rate"] = (
                stats["successful_inferences"] / stats["multihop_inferences"]
            )

        # 计算平均处理时间
        total_operations = stats["metapaths_discovered"] + stats["multihop_inferences"]
        if total_operations > 0:
            stats["avg_processing_time"] = stats["total_processing_time"] / total_operations

        # 添加知识转移统计
        stats["knowledge_transfer"] = self.knowledge_transfer.get_stats()

        return stats


def enhance_cross_domain_connector(connector: CrossDomainConnector) -> CrossDomainConnector:
    """
    增强跨领域连接器

    创建增强型跨领域连接器，扩展基础连接器的功能。

    Args:
        connector: 基础跨领域连接器

    Returns:
        增强后的跨领域连接器
    """
    enhancer = EnhancedCrossDomainConnector(connector)
    enhancer.enhance_cross_domain_connector()
    return connector
