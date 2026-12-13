"""
知识图谱检索模块
提供结合向量检索和图结构的复合知识检索功能，用于增强RAG应用。
"""

import datetime
import json
import logging
import os
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..knowledge_graph.entity_model import Entity, EntityType, Relationship, RelationshipType
from ..knowledge_graph.graph_query import KnowledgeGraphQuery
from ..knowledge_graph.graph_store import KnowledgeGraphStore
from ..ontology.security_ontology import (
    SecurityEntityType,
    SecurityOntologyManager,
    SecurityRelationshipType,
)
from ..vector_db.vector_integration import VectorDBIntegration


logger = logging.getLogger(__name__)


class KnowledgeRetriever:
    """知识图谱检索器，结合向量检索和图结构提供复合知识检索"""

    def __init__(
        self,
        graph_store: KnowledgeGraphStore,
        vector_db: VectorDBIntegration,
        ontology_manager: Optional[SecurityOntologyManager] = None,
    ):
        """
        初始化知识图谱检索器

        Args:
            graph_store: 知识图谱存储
            vector_db: 向量数据库集成
            ontology_manager: 安全本体管理器，可选
        """
        self.graph_store = graph_store
        self.vector_db = vector_db
        self.ontology_manager = ontology_manager
        self.graph_query = KnowledgeGraphQuery(graph_store)

        logger.info("初始化知识图谱检索器")

    def retrieve(
        self,
        query: str,
        k: int = 5,
        entity_types: Optional[List[Union[str, EntityType, SecurityEntityType]]] = None,
        include_neighbors: bool = True,
        max_depth: int = 1,
        retrieval_type: str = "hybrid",
    ) -> Dict[str, Any]:
        """
        检索知识

        Args:
            query: 查询字符串
            k: 返回结果数量
            entity_types: 实体类型限制
            include_neighbors: 是否包含邻居实体
            max_depth: 当包含邻居时的最大深度
            retrieval_type: 检索类型，"vector"、"graph"或"hybrid"

        Returns:
            检索结果字典
        """
        # 记录开始时间
        start_time = time.time()

        # 处理实体类型
        processed_entity_types = self._process_entity_types(entity_types)

        # 根据检索类型选择检索方法
        if retrieval_type == "vector":
            # 仅使用向量检索
            results = self._vector_retrieval(query, k, processed_entity_types)
        elif retrieval_type == "graph":
            # 仅使用图检索
            results = self._graph_retrieval(query, k, processed_entity_types)
        else:
            # 默认使用混合检索
            results = self._hybrid_retrieval(query, k, processed_entity_types)

        # 如果结果为空，尝试备选检索方法
        if not results and retrieval_type != "vector":
            logger.info(f"使用{retrieval_type}检索无结果，尝试向量检索")
            results = self._vector_retrieval(query, k, processed_entity_types)

        # 如果需要包含邻居
        if include_neighbors and results:
            results = self._expand_with_neighbors(results, max_depth, k * 2)

        # 计算检索时间
        elapsed_time = time.time() - start_time

        return {
            "query": query,
            "entities": results,
            "metadata": {
                "retrieval_type": retrieval_type,
                "entity_types": (
                    [et.value if hasattr(et, "value") else str(et) for et in processed_entity_types]
                    if processed_entity_types
                    else None
                ),
                "include_neighbors": include_neighbors,
                "max_depth": max_depth,
                "elapsed_time": elapsed_time,
                "timestamp": datetime.datetime.now().isoformat(),
            },
        }

    def _process_entity_types(
        self, entity_types: Optional[List[Union[str, EntityType, SecurityEntityType]]]
    ) -> Optional[List[EntityType]]:
        """
        处理实体类型参数

        Args:
            entity_types: 原始实体类型列表

        Returns:
            处理后的实体类型列表
        """
        if not entity_types:
            return None

        processed_types = []

        for et in entity_types:
            if isinstance(et, EntityType):
                processed_types.append(et)
            elif isinstance(et, SecurityEntityType) and self.ontology_manager:
                # 将安全实体类型转换为基础实体类型
                base_type = SecurityEntityType.to_entity_type(et)
                processed_types.append(base_type)
            elif isinstance(et, str):
                # 尝试转换字符串
                try:
                    # 先尝试作为基础实体类型
                    processed_types.append(EntityType.from_string(et))
                except Exception:
                    # 再尝试作为安全实体类型
                    if self.ontology_manager:
                        security_type = self.ontology_manager.get_entity_type(et)
                        if security_type:
                            base_type = SecurityEntityType.to_entity_type(security_type)
                            processed_types.append(base_type)

        return processed_types if processed_types else None

    def _vector_retrieval(
        self, query: str, k: int = 5, entity_types: Optional[List[EntityType]] = None
    ) -> List[Dict[str, Any]]:
        """
        向量检索

        Args:
            query: 查询字符串
            k: 返回结果数量
            entity_types: 实体类型限制

        Returns:
            检索结果列表
        """
        # 使用向量数据库进行语义搜索
        vector_results = self.vector_db.semantic_search(
            query=query,
            n_results=k,
            entity_types=entity_types,
            include_relationships=False,  # 只关注实体
        )

        return vector_results

    def _graph_retrieval(
        self, query: str, k: int = 5, entity_types: Optional[List[EntityType]] = None
    ) -> List[Dict[str, Any]]:
        """
        图检索

        Args:
            query: 查询字符串
            k: 返回结果数量
            entity_types: 实体类型限制

        Returns:
            检索结果列表
        """
        # 使用图查询进行搜索
        graph_results = self.graph_query.search_entities(
            query=query, entity_types=entity_types, limit=k
        )

        # 转换为统一格式
        results = []

        for result in graph_results:
            entity = self.graph_store.get_entity(result["id"])

            if entity:
                results.append(
                    {
                        "id": entity.id,
                        "name": entity.name,
                        "type": entity.entity_type.value,
                        "entity_type": "entity",
                        "properties": entity.properties,
                        "relevance": 1.0,  # 图检索没有相关性分数，使用统一值
                    }
                )

        return results

    def _hybrid_retrieval(
        self, query: str, k: int = 5, entity_types: Optional[List[EntityType]] = None
    ) -> List[Dict[str, Any]]:
        """
        混合检索（向量 + 图结构）

        Args:
            query: 查询字符串
            k: 返回结果数量
            entity_types: 实体类型限制

        Returns:
            检索结果列表
        """
        # 使用向量数据库的混合搜索
        hybrid_results = self.vector_db.hybrid_search(
            query=query, n_results=k, entity_types=entity_types
        )

        return hybrid_results

    def _expand_with_neighbors(
        self, results: List[Dict[str, Any]], max_depth: int = 1, max_total: int = 10
    ) -> List[Dict[str, Any]]:
        """
        用邻居实体扩展结果

        Args:
            results: 原始结果列表
            max_depth: 最大深度
            max_total: 结果总数限制

        Returns:
            扩展后的结果列表
        """
        if not results:
            return []

        # 提取实体ID
        entity_ids = [r["id"] for r in results if r["entity_type"] == "entity"]

        if not entity_ids:
            return results

        # 已包含的实体ID集合
        included_ids = set(entity_ids)
        expanded_results = list(results)  # 创建副本

        # 对于每个实体，获取其邻居
        for entity_id in entity_ids:
            # 获取实体邻域
            neighborhood = self.graph_query.find_entity_neighborhood(
                entity_id=entity_id,
                depth=max_depth,
                max_nodes=max(5, max_total - len(expanded_results)),
                filters=None,
            )

            # 添加相关的节点（排除已有的）
            for node in neighborhood.get("nodes", []):
                if node["id"] not in included_ids and not node.get("is_center", False):
                    # 获取实体对象以获取完整数据
                    entity = self.graph_store.get_entity(node["id"])

                    if entity:
                        expanded_results.append(
                            {
                                "id": entity.id,
                                "name": entity.name,
                                "type": entity.entity_type.value,
                                "entity_type": "entity",
                                "properties": entity.properties,
                                "relevance": 0.5,  # 邻居实体默认相关性
                                "neighbor_of": entity_id,  # 标记是哪个实体的邻居
                            }
                        )

                        included_ids.add(node["id"])

            # 检查是否达到总数限制
            if len(expanded_results) >= max_total:
                break

        return expanded_results

    def retrieve_subgraph(
        self, query: str, k: int = 3, max_nodes: int = 20, max_depth: int = 2
    ) -> Dict[str, Any]:
        """
        检索与查询相关的子图

        Args:
            query: 查询字符串
            k: 初始实体数量
            max_nodes: 子图最大节点数
            max_depth: 最大扩展深度

        Returns:
            子图数据
        """
        # 获取初始实体
        initial_results = self.retrieve(query=query, k=k, include_neighbors=False)

        initial_entities = initial_results.get("entities", [])
        entity_ids = [
            entity["id"] for entity in initial_entities if entity["entity_type"] == "entity"
        ]

        if not entity_ids:
            return {
                "query": query,
                "nodes": [],
                "edges": [],
                "metadata": {
                    "node_count": 0,
                    "edge_count": 0,
                    "timestamp": datetime.datetime.now().isoformat(),
                },
            }

        # 构建子图
        nodes = []
        edges = []
        included_nodes = set()
        included_edges = set()

        # 添加初始实体到节点集合
        for entity in initial_entities:
            if entity["entity_type"] == "entity":
                nodes.append(
                    {
                        "id": entity["id"],
                        "label": entity["name"],
                        "type": entity["type"],
                        "properties": entity["properties"],
                        "relevance": entity.get("relevance", 1.0),
                        "is_seed": True,
                    }
                )
                included_nodes.add(entity["id"])

        # 构建工作队列
        work_queue = [(entity_id, 0) for entity_id in entity_ids]  # (entity_id, depth)

        while work_queue and len(included_nodes) < max_nodes:
            # 取出队列中的一项
            current_id, current_depth = work_queue.pop(0)

            # 如果已达到最大深度，跳过
            if current_depth >= max_depth:
                continue

            # 获取实体的关系
            relationships = self.graph_query.get_entity_relationships(
                entity_id=current_id, direction="both"
            )

            if not relationships:
                continue

            # 处理出边关系
            for rel in relationships.get("outgoing_relationships", []):
                rel_id = rel["relationship"]["id"]
                target_id = rel["entity"]["id"]

                # 如果边已处理，跳过
                if rel_id in included_edges:
                    continue

                # 添加边
                edges.append(
                    {
                        "id": rel_id,
                        "source": current_id,
                        "target": target_id,
                        "label": rel["relationship"]["type"],
                        "type": rel["relationship"]["type"],
                        "properties": rel["relationship"]["properties"],
                    }
                )
                included_edges.add(rel_id)

                # 如果目标节点未添加，添加节点并加入队列
                if target_id not in included_nodes:
                    target_entity = self.graph_store.get_entity(target_id)

                    if target_entity:
                        nodes.append(
                            {
                                "id": target_entity.id,
                                "label": target_entity.name,
                                "type": target_entity.entity_type.value,
                                "properties": target_entity.properties,
                                "relevance": 0.0,  # 后续可以计算
                                "is_seed": False,
                                "depth": current_depth + 1,
                            }
                        )
                        included_nodes.add(target_id)

                        # 如果未达到最大深度，加入队列
                        if current_depth + 1 < max_depth:
                            work_queue.append((target_id, current_depth + 1))

                # 检查是否达到节点数限制
                if len(included_nodes) >= max_nodes:
                    break

            # 处理入边关系
            for rel in relationships.get("incoming_relationships", []):
                rel_id = rel["relationship"]["id"]
                source_id = rel["entity"]["id"]

                # 如果边已处理，跳过
                if rel_id in included_edges:
                    continue

                # 添加边
                edges.append(
                    {
                        "id": rel_id,
                        "source": source_id,
                        "target": current_id,
                        "label": rel["relationship"]["type"],
                        "type": rel["relationship"]["type"],
                        "properties": rel["relationship"]["properties"],
                    }
                )
                included_edges.add(rel_id)

                # 如果源节点未添加，添加节点并加入队列
                if source_id not in included_nodes:
                    source_entity = self.graph_store.get_entity(source_id)

                    if source_entity:
                        nodes.append(
                            {
                                "id": source_entity.id,
                                "label": source_entity.name,
                                "type": source_entity.entity_type.value,
                                "properties": source_entity.properties,
                                "relevance": 0.0,  # 后续可以计算
                                "is_seed": False,
                                "depth": current_depth + 1,
                            }
                        )
                        included_nodes.add(source_id)

                        # 如果未达到最大深度，加入队列
                        if current_depth + 1 < max_depth:
                            work_queue.append((source_id, current_depth + 1))

                # 检查是否达到节点数限制
                if len(included_nodes) >= max_nodes:
                    break

            # 检查是否达到节点数限制
            if len(included_nodes) >= max_nodes:
                break

        # 计算页面排名（简化版）
        if nodes:
            # 创建邻接矩阵
            node_indices = {node["id"]: i for i, node in enumerate(nodes)}
            n = len(nodes)

            # 初始化 PageRank
            pagerank = [1.0 / n] * n
            damping = 0.85

            # 简化的 PageRank 实现
            for _ in range(10):  # 10次迭代
                new_pagerank = [(1 - damping) / n] * n

                for edge in edges:
                    source = edge["source"]
                    target = edge["target"]

                    if source in node_indices and target in node_indices:
                        source_idx = node_indices[source]
                        target_idx = node_indices[target]

                        # 计算出度
                        out_degree = sum(1 for e in edges if e["source"] == source)

                        if out_degree > 0:
                            new_pagerank[target_idx] += damping * pagerank[source_idx] / out_degree

                pagerank = new_pagerank

            # 更新节点的相关性
            for i, node in enumerate(nodes):
                if not node.get("is_seed", False):
                    node["relevance"] = pagerank[i]

        return {
            "query": query,
            "nodes": nodes,
            "edges": edges,
            "metadata": {
                "node_count": len(nodes),
                "edge_count": len(edges),
                "timestamp": datetime.datetime.now().isoformat(),
            },
        }

    def entity_search(
        self,
        name: str,
        entity_type: Optional[Union[str, EntityType, SecurityEntityType]] = None,
        exact_match: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        按名称搜索实体

        Args:
            name: 实体名称
            entity_type: 实体类型
            exact_match: 是否精确匹配

        Returns:
            实体列表
        """
        # 处理实体类型
        processed_type = None
        if entity_type:
            processed_types = self._process_entity_types([entity_type])
            if processed_types:
                processed_type = processed_types[0]

        # 查询实体
        if exact_match:
            entities = self.graph_store.find_entities_by_name(name)

            # 按类型过滤
            if processed_type and entities:
                entities = [e for e in entities if e.entity_type == processed_type]
        else:
            # 使用图查询进行模糊搜索
            results = self.graph_query.search_entities(
                query=name, entity_types=[processed_type] if processed_type else None, limit=10
            )

            # 提取实体
            entities = []
            for result in results:
                entity = self.graph_store.get_entity(result["id"])
                if entity:
                    entities.append(entity)

        # 转换为统一格式
        return [
            {
                "id": entity.id,
                "name": entity.name,
                "type": entity.entity_type.value,
                "entity_type": "entity",
                "properties": entity.properties,
                "relevance": 1.0 if exact_match else None,  # 精确匹配使用统一值
            }
            for entity in entities
        ]

    def get_entity_context(self, entity_id: str, include_summary: bool = True) -> Dict[str, Any]:
        """
        获取实体上下文信息

        Args:
            entity_id: 实体ID
            include_summary: 是否包含摘要

        Returns:
            实体上下文信息
        """
        entity = self.graph_store.get_entity(entity_id)

        if not entity:
            return {"error": "实体不存在"}

        # 获取实体关系
        relationships = self.graph_query.get_entity_relationships(entity_id)

        # 获取实体摘要
        summary = None
        if include_summary:
            summary_data = self.graph_query.summarize_entity(entity_id)
            summary = summary_data.get("summary")

        return {
            "entity": {
                "id": entity.id,
                "name": entity.name,
                "type": entity.entity_type.value,
                "properties": entity.properties,
            },
            "relationships": relationships,
            "summary": summary,
        }

    def format_for_llm(
        self, retrieval_results: Dict[str, Any], format_type: str = "text", max_length: int = 4000
    ) -> str:
        """
        将检索结果格式化为LLM可用的格式

        Args:
            retrieval_results: 检索结果
            format_type: 格式类型，"text"或"json"
            max_length: 最大长度

        Returns:
            格式化后的字符串
        """
        if format_type == "json":
            # 简化为JSON字符串
            return json.dumps(retrieval_results, ensure_ascii=False)

        # 默认使用文本格式
        text_parts = []

        # 添加查询信息
        text_parts.append(f"查询: {retrieval_results.get('query', '')}")
        text_parts.append("")

        # 添加实体信息
        entities = retrieval_results.get("entities", [])
        text_parts.append(f"找到 {len(entities)} 个相关实体:")
        text_parts.append("")

        # 按相关性排序实体
        sorted_entities = sorted(entities, key=lambda x: x.get("relevance", 0), reverse=True)

        # 限制实体数量以控制总长度
        entity_budget = min(10, len(sorted_entities))

        for i, entity in enumerate(sorted_entities[:entity_budget]):
            relevance = entity.get("relevance")
            relevance_str = f"(相关性: {relevance:.2f})" if relevance is not None else ""

            text_parts.append(
                f"{i + 1}. {entity.get('name', '未命名')} [{entity.get('type', '未知类型')}] {relevance_str}"
            )

            # 添加属性
            properties = entity.get("properties", {})
            important_props = ["description", "cve_id", "cwe_id", "severity", "affected_versions"]

            # 先添加重要属性
            for prop in important_props:
                if prop in properties and properties[prop]:
                    prop_value = properties[prop]
                    if isinstance(prop_value, list):
                        prop_value = ", ".join(map(str, prop_value))
                    text_parts.append(f"   - {prop}: {prop_value}")

            # 添加其他属性
            other_props = [p for p in properties if p not in important_props]
            for prop in other_props[:3]:  # 限制属性数量
                if properties[prop]:
                    prop_value = properties[prop]
                    if isinstance(prop_value, list):
                        prop_value = ", ".join(map(str, prop_value))
                    text_parts.append(f"   - {prop}: {prop_value}")

            # 如果是邻居实体，显示关系
            if "neighbor_of" in entity:
                text_parts.append(f"   (与实体 {entity['neighbor_of']} 相关)")

            text_parts.append("")

        # 拼接文本并检查长度
        text = "\n".join(text_parts)

        if len(text) > max_length:
            text = text[:max_length] + "\n...(已截断)"

        return text
