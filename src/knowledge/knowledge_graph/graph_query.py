"""
知识图谱查询模块
提供高级查询功能用于从知识图谱中提取信息。
"""

import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from .entity_model import Entity, EntityType, Relationship, RelationshipType
from .graph_store import KnowledgeGraphStore


logger = logging.getLogger(__name__)


class KnowledgeGraphQuery:
    """知识图谱查询器，提供高级查询功能"""

    def __init__(self, graph_store: KnowledgeGraphStore) -> None:
        """
        初始化知识图谱查询器

        Args:
            graph_store: 知识图谱存储
        """
        self.graph_store = graph_store
        self.graph = None
        logger.info("初始化知识图谱查询器")

    def _load_graph(self, refresh: bool = False) -> nx.MultiDiGraph:
        """
        加载图对象

        Args:
            refresh: 是否强制刷新

        Returns:
            NetworkX图对象
        """
        if self.graph is None or refresh:
            self.graph = self.graph_store.get_graph()

        return self.graph

    def find_paths(
        self, source_id: str, target_id: str, max_length: int = 5, max_paths: int = 10
    ) -> List[Dict[str, Any]]:
        """
        查找两个实体之间的路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_length: 最大路径长度
            max_paths: 最大路径数量

        Returns:
            路径列表，每个路径是一个字典，包含nodes, edges, length
        """
        graph = self._load_graph()

        # 检查实体是否存在
        if source_id not in graph.nodes or target_id not in graph.nodes:
            return []

        # 查找所有简单路径
        try:
            paths = list(
                nx.all_simple_paths(graph, source=source_id, target=target_id, cutoff=max_length)
            )
            paths = paths[:max_paths]  # 限制路径数量
        except nx.NetworkXNoPath:
            return []

        # 构建结果
        result_paths = []

        for path in paths:
            # 获取路径上的节点和边
            path_nodes = []
            path_edges = []

            for i in range(len(path) - 1):
                # 获取当前节点和下一个节点
                current_node = path[i]
                next_node = path[i + 1]

                # 获取节点实体
                current_entity = self.graph_store.get_entity(current_node)

                if current_entity:
                    path_nodes.append(
                        {
                            "id": current_entity.id,
                            "name": current_entity.name,
                            "type": current_entity.entity_type.value,
                        }
                    )

                # 获取这两个节点之间的边
                edge_data = graph.get_edge_data(current_node, next_node)

                if edge_data:
                    # 可能有多个边，选择其中一个
                    edge_key = list(edge_data.keys())[0]
                    edge = edge_data[edge_key]

                    # 获取关系对象
                    relationship = self.graph_store.get_relationship(edge_key)

                    if relationship:
                        path_edges.append(
                            {
                                "id": relationship.id,
                                "source": current_node,
                                "target": next_node,
                                "type": relationship.relationship_type.value,
                            }
                        )
                    else:
                        # 如果无法获取关系对象，使用边属性
                        path_edges.append(
                            {
                                "id": edge_key,
                                "source": current_node,
                                "target": next_node,
                                "type": edge.get("relationship_type", "unknown"),
                            }
                        )

            # 添加最后一个节点
            last_entity = self.graph_store.get_entity(path[-1])
            if last_entity:
                path_nodes.append(
                    {
                        "id": last_entity.id,
                        "name": last_entity.name,
                        "type": last_entity.entity_type.value,
                    }
                )

            result_paths.append({"nodes": path_nodes, "edges": path_edges, "length": len(path) - 1})

        return result_paths

    def find_common_connections(
        self, entity_ids: List[str], max_depth: int = 2
    ) -> List[Dict[str, Any]]:
        """
        查找多个实体的共同连接

        Args:
            entity_ids: 实体ID列表
            max_depth: 最大搜索深度

        Returns:
            共同连接列表，每个项是一个字典，包含node_id, entity, connection_paths
        """
        graph = self._load_graph()

        # 检查实体是否都存在
        for entity_id in entity_ids:
            if entity_id not in graph.nodes:
                return []

        if len(entity_ids) < 2:
            return []

        # 对每个实体，获取其邻域（直接连接的节点）
        neighborhoods = {}

        for entity_id in entity_ids:
            # 获取指定深度内的邻居
            neighborhood = set()
            current_nodes = {entity_id}

            for depth in range(1, max_depth + 1):
                next_nodes = set()

                for node in current_nodes:
                    # 获取所有相邻节点
                    neighbors = list(graph.successors(node)) + list(graph.predecessors(node))
                    next_nodes.update(neighbors)

                # 移除已经访问过的节点
                next_nodes -= neighborhood
                next_nodes -= {entity_id}  # 移除起始节点

                # 更新邻域
                neighborhood.update(next_nodes)

                # 更新当前节点集合
                current_nodes = next_nodes

            neighborhoods[entity_id] = neighborhood

        # 找出所有邻域的交集
        common_nodes = set.intersection(*[neighborhoods[eid] for eid in entity_ids])

        # 构建结果
        results = []

        for node_id in common_nodes:
            entity = self.graph_store.get_entity(node_id)

            if not entity:
                continue

            # 对于每个起始实体，查找到共同节点的路径
            connection_paths = {}

            for source_id in entity_ids:
                paths = self.find_paths(source_id, node_id, max_length=max_depth, max_paths=1)
                if paths:
                    connection_paths[source_id] = paths[0]

            results.append(
                {
                    "node_id": node_id,
                    "entity": {
                        "id": entity.id,
                        "name": entity.name,
                        "type": entity.entity_type.value,
                    },
                    "connection_paths": connection_paths,
                }
            )

        return results

    def find_entity_neighborhood(
        self,
        entity_id: str,
        depth: int = 1,
        max_nodes: int = 50,
        filters: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        查找实体的邻域（周围的实体和关系）

        Args:
            entity_id: 实体ID
            depth: 邻域深度
            max_nodes: 最大节点数量
            filters: 过滤条件

        Returns:
            邻域信息字典，包含center_entity, nodes, edges
        """
        graph = self._load_graph()

        # 检查实体是否存在
        if entity_id not in graph.nodes:
            return {"center_entity": None, "nodes": [], "edges": []}

        # 获取中心实体
        center_entity = self.graph_store.get_entity(entity_id)

        if not center_entity:
            return {"center_entity": None, "nodes": [], "edges": []}

        # 获取邻域
        nodes = set([entity_id])
        edges = set()
        current_nodes = set([entity_id])

        for d in range(depth):
            next_nodes = set()

            for node in current_nodes:
                # 获取出边和对应目标节点
                for _, target, key in graph.out_edges(node, keys=True):
                    # 应用过滤条件
                    if filters and not self._apply_edge_filters(key, filters):
                        continue

                    next_nodes.add(target)
                    edges.add((node, target, key))

                    # 检查是否达到最大节点数量
                    if len(nodes) + len(next_nodes) >= max_nodes:
                        break

                # 获取入边和对应源节点
                for source, _, key in graph.in_edges(node, keys=True):
                    # 应用过滤条件
                    if filters and not self._apply_edge_filters(key, filters):
                        continue

                    next_nodes.add(source)
                    edges.add((source, node, key))

                    # 检查是否达到最大节点数量
                    if len(nodes) + len(next_nodes) >= max_nodes:
                        break

                if len(nodes) + len(next_nodes) >= max_nodes:
                    break

            # 更新节点集合
            nodes.update(next_nodes)
            current_nodes = next_nodes

            if len(nodes) >= max_nodes:
                break

        # 构建结果
        node_info = []
        for node_id in nodes:
            entity = self.graph_store.get_entity(node_id)

            if entity:
                node_info.append(
                    {
                        "id": entity.id,
                        "name": entity.name,
                        "type": entity.entity_type.value,
                        "properties": entity.properties,
                        "is_center": entity.id == entity_id,
                    }
                )

        edge_info = []
        for source, target, key in edges:
            relationship = self.graph_store.get_relationship(key)

            if relationship:
                edge_info.append(
                    {
                        "id": relationship.id,
                        "source": source,
                        "target": target,
                        "type": relationship.relationship_type.value,
                        "properties": relationship.properties,
                    }
                )

        return {
            "center_entity": {
                "id": center_entity.id,
                "name": center_entity.name,
                "type": center_entity.entity_type.value,
                "properties": center_entity.properties,
            },
            "nodes": node_info,
            "edges": edge_info,
        }

    def _apply_edge_filters(self, edge_key: str, filters: Dict[str, Any]) -> bool:
        """
        应用边的过滤条件

        Args:
            edge_key: 边的键
            filters: 过滤条件

        Returns:
            是否通过过滤
        """
        relationship = self.graph_store.get_relationship(edge_key)

        if not relationship:
            return False

        # 过滤关系类型
        if "relationship_types" in filters:
            rel_types = filters["relationship_types"]

            if isinstance(rel_types, list):
                # 转换为RelationshipType枚举值列表
                enum_types = []
                for rt in rel_types:
                    if isinstance(rt, str):
                        try:
                            enum_types.append(RelationshipType.from_string(rt))
                        except Exception:
                            pass
                    elif isinstance(rt, RelationshipType):
                        enum_types.append(rt)

                if enum_types and relationship.relationship_type not in enum_types:
                    return False

        # 过滤属性
        if "properties" in filters:
            prop_filters = filters["properties"]

            for key, value in prop_filters.items():
                if key not in relationship.properties:
                    return False

                if relationship.properties[key] != value:
                    return False

        return True

    def search_entities(
        self,
        query: str,
        entity_types: Optional[List[Union[str, EntityType]]] = None,
        properties: Optional[Dict[str, Any]] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        搜索实体

        Args:
            query: 搜索查询
            entity_types: 实体类型列表
            properties: 属性过滤条件
            limit: 结果数量限制

        Returns:
            实体列表
        """
        # 准备实体类型过滤
        entity_type_enums = []

        if entity_types:
            for et in entity_types:
                if isinstance(et, str):
                    try:
                        entity_type_enums.append(EntityType.from_string(et))
                    except Exception:
                        pass
                elif isinstance(et, EntityType):
                    entity_type_enums.append(et)

        # 先获取所有实体
        all_entities = []

        if entity_type_enums:
            # 对每种类型查询
            for entity_type in entity_type_enums:
                entities = self.graph_store.find_entities_by_type(entity_type)
                all_entities.extend(entities)
        else:
            # 查询所有实体
            all_entities = list(self.graph_store.find_entities())

        # 应用查询和属性过滤
        results = []
        query_lower = query.lower()

        for entity in all_entities:
            # 检查名称是否匹配
            if query_lower in entity.name.lower():
                # 检查属性是否匹配
                if properties:
                    property_match = True

                    for key, value in properties.items():
                        if key not in entity.properties:
                            property_match = False
                            break

                        if entity.properties[key] != value:
                            property_match = False
                            break

                    if not property_match:
                        continue

                # 添加到结果
                results.append(
                    {
                        "id": entity.id,
                        "name": entity.name,
                        "type": entity.entity_type.value,
                        "properties": entity.properties,
                    }
                )

                # 检查是否达到限制
                if len(results) >= limit:
                    break

        return results

    def get_entity_relationships(
        self,
        entity_id: str,
        direction: str = "both",
        relationship_types: Optional[List[Union[str, RelationshipType]]] = None,
    ) -> Dict[str, Any]:
        """
        获取实体的关系

        Args:
            entity_id: 实体ID
            direction: 关系方向，"outgoing"(出), "incoming"(入)或"both"(双向)
            relationship_types: 关系类型列表

        Returns:
            关系信息字典，包含entity, outgoing_relationships, incoming_relationships
        """
        graph = self._load_graph()

        # 检查实体是否存在
        if entity_id not in graph.nodes:
            return {"entity": None, "outgoing_relationships": [], "incoming_relationships": []}

        # 获取实体
        entity = self.graph_store.get_entity(entity_id)

        if not entity:
            return {"entity": None, "outgoing_relationships": [], "incoming_relationships": []}

        # 准备关系类型过滤
        rel_type_enums = []

        if relationship_types:
            for rt in relationship_types:
                if isinstance(rt, str):
                    try:
                        rel_type_enums.append(RelationshipType.from_string(rt))
                    except Exception:
                        pass
                elif isinstance(rt, RelationshipType):
                    rel_type_enums.append(rt)

        # 获取关系
        outgoing_rels = []
        incoming_rels = []

        # 出边关系
        if direction in ["outgoing", "both"]:
            for _, target, key in graph.out_edges(entity_id, keys=True):
                relationship = self.graph_store.get_relationship(key)

                if relationship:
                    # 检查关系类型是否匹配
                    if rel_type_enums and relationship.relationship_type not in rel_type_enums:
                        continue

                    target_entity = self.graph_store.get_entity(target)

                    if target_entity:
                        outgoing_rels.append(
                            {
                                "relationship": {
                                    "id": relationship.id,
                                    "type": relationship.relationship_type.value,
                                    "properties": relationship.properties,
                                },
                                "entity": {
                                    "id": target_entity.id,
                                    "name": target_entity.name,
                                    "type": target_entity.entity_type.value,
                                },
                            }
                        )

        # 入边关系
        if direction in ["incoming", "both"]:
            for source, _, key in graph.in_edges(entity_id, keys=True):
                relationship = self.graph_store.get_relationship(key)

                if relationship:
                    # 检查关系类型是否匹配
                    if rel_type_enums and relationship.relationship_type not in rel_type_enums:
                        continue

                    source_entity = self.graph_store.get_entity(source)

                    if source_entity:
                        incoming_rels.append(
                            {
                                "relationship": {
                                    "id": relationship.id,
                                    "type": relationship.relationship_type.value,
                                    "properties": relationship.properties,
                                },
                                "entity": {
                                    "id": source_entity.id,
                                    "name": source_entity.name,
                                    "type": source_entity.entity_type.value,
                                },
                            }
                        )

        return {
            "entity": {
                "id": entity.id,
                "name": entity.name,
                "type": entity.entity_type.value,
                "properties": entity.properties,
            },
            "outgoing_relationships": outgoing_rels,
            "incoming_relationships": incoming_rels,
        }

    def find_similar_entities(
        self, entity_id: str, similarity_threshold: float = 0.3, max_results: int = 10
    ) -> List[Dict[str, Any]]:
        """
        查找相似实体

        Args:
            entity_id: 实体ID
            similarity_threshold: 相似度阈值
            max_results: 最大结果数量

        Returns:
            相似实体列表
        """
        graph = self._load_graph()

        # 检查实体是否存在
        if entity_id not in graph.nodes:
            return []

        # 获取实体
        entity = self.graph_store.get_entity(entity_id)

        if not entity:
            return []

        # 获取所有同类型的实体
        similar_entities = self.graph_store.find_entities_by_type(entity.entity_type)

        # 移除自身
        similar_entities = [e for e in similar_entities if e.id != entity_id]

        if not similar_entities:
            return []

        # 计算相似度
        similarities = []

        # 获取实体的邻居
        entity_neighbors = set(graph.successors(entity_id)).union(
            set(graph.predecessors(entity_id))
        )

        for similar_entity in similar_entities:
            # 获取相似实体的邻居
            similar_neighbors = set(graph.successors(similar_entity.id)).union(
                set(graph.predecessors(similar_entity.id))
            )

            # 计算Jaccard相似度（邻居集合的交集大小除以并集大小）
            if not entity_neighbors and not similar_neighbors:
                continue

            intersection = entity_neighbors.intersection(similar_neighbors)
            union = entity_neighbors.union(similar_neighbors)

            jaccard_sim = len(intersection) / len(union) if union else 0

            # 计算属性相似度
            property_sim = 0.0

            # 获取两个实体的共同属性
            common_props = set(entity.properties.keys()).intersection(
                set(similar_entity.properties.keys())
            )

            if common_props:
                # 计算共同属性的相似度
                prop_matches = 0

                for prop in common_props:
                    if entity.properties[prop] == similar_entity.properties[prop]:
                        prop_matches += 1

                property_sim = prop_matches / len(common_props)

            # 计算名称相似度
            name_sim = 0.0

            entity_name = entity.name.lower()
            similar_name = similar_entity.name.lower()

            if entity_name and similar_name:
                # 词语集合相似度
                entity_words = set(re.findall(r"\w+", entity_name))
                similar_words = set(re.findall(r"\w+", similar_name))

                if entity_words and similar_words:
                    word_intersection = entity_words.intersection(similar_words)
                    word_union = entity_words.union(similar_words)

                    name_sim = len(word_intersection) / len(word_union)

            # 综合相似度
            combined_sim = 0.5 * jaccard_sim + 0.3 * property_sim + 0.2 * name_sim

            if combined_sim >= similarity_threshold:
                similarities.append(
                    {
                        "entity": {
                            "id": similar_entity.id,
                            "name": similar_entity.name,
                            "type": similar_entity.entity_type.value,
                            "properties": similar_entity.properties,
                        },
                        "similarity": combined_sim,
                        "jaccard_similarity": jaccard_sim,
                        "property_similarity": property_sim,
                        "name_similarity": name_sim,
                        "common_neighbors": list(intersection),
                    }
                )

        # 按相似度排序
        similarities.sort(key=lambda x: x["similarity"], reverse=True)

        return similarities[:max_results]

    def summarize_entity(self, entity_id: str) -> Dict[str, Any]:
        """
        生成实体的摘要信息

        Args:
            entity_id: 实体ID

        Returns:
            实体摘要信息
        """
        graph = self._load_graph()

        # 检查实体是否存在
        if entity_id not in graph.nodes:
            return {"entity": None, "summary": "实体不存在"}

        # 获取实体
        entity = self.graph_store.get_entity(entity_id)

        if not entity:
            return {"entity": None, "summary": "实体不存在"}

        # 获取实体的关系
        relationships = self.get_entity_relationships(entity_id)

        # 计算统计信息
        outgoing_count = len(relationships["outgoing_relationships"])
        incoming_count = len(relationships["incoming_relationships"])

        # 按关系类型分组
        outgoing_by_type = {}
        for rel in relationships["outgoing_relationships"]:
            rel_type = rel["relationship"]["type"]
            if rel_type not in outgoing_by_type:
                outgoing_by_type[rel_type] = []
            outgoing_by_type[rel_type].append(rel)

        incoming_by_type = {}
        for rel in relationships["incoming_relationships"]:
            rel_type = rel["relationship"]["type"]
            if rel_type not in incoming_by_type:
                incoming_by_type[rel_type] = []
            incoming_by_type[rel_type].append(rel)

        # 生成摘要文本
        summary_parts = []
        summary_parts.append(f"实体名称：{entity.name}")
        summary_parts.append(f"实体类型：{entity.entity_type.value}")

        # 添加关键属性
        important_props = ["description", "size", "md5", "sha256", "architecture", "version"]
        prop_lines = []

        for prop in important_props:
            if prop in entity.properties:
                value = entity.properties[prop]
                prop_lines.append(f"{prop}: {value}")

        if prop_lines:
            summary_parts.append("主要属性：")
            summary_parts.extend(prop_lines)

        # 添加关系摘要
        summary_parts.append(f"总共有 {outgoing_count} 个出边关系和 {incoming_count} 个入边关系。")

        # 出边关系摘要
        if outgoing_by_type:
            summary_parts.append("出边关系：")
            for rel_type, rels in outgoing_by_type.items():
                entity_names = [r["entity"]["name"] for r in rels]
                # 限制显示数量
                if len(entity_names) > 5:
                    entity_names = entity_names[:5] + [f"...等共 {len(rels)} 个"]
                summary_parts.append(f"- {rel_type}: {', '.join(entity_names)}")

        # 入边关系摘要
        if incoming_by_type:
            summary_parts.append("入边关系：")
            for rel_type, rels in incoming_by_type.items():
                entity_names = [r["entity"]["name"] for r in rels]
                # 限制显示数量
                if len(entity_names) > 5:
                    entity_names = entity_names[:5] + [f"...等共 {len(rels)} 个"]
                summary_parts.append(f"- {rel_type}: {', '.join(entity_names)}")

        return {
            "entity": {
                "id": entity.id,
                "name": entity.name,
                "type": entity.entity_type.value,
                "properties": entity.properties,
            },
            "statistics": {
                "outgoing_relationship_count": outgoing_count,
                "incoming_relationship_count": incoming_count,
                "property_count": len(entity.properties),
                "outgoing_relationship_types": list(outgoing_by_type.keys()),
                "incoming_relationship_types": list(incoming_by_type.keys()),
            },
            "summary": "\n".join(summary_parts),
        }
