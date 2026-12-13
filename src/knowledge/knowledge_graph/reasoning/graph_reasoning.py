"""
图谱推理模块
提供知识图谱推理和关系推导功能。
"""

import logging
import os
from collections import defaultdict
from collections.abc import Generator
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import networkx as nx
import numpy as np

from ...ontology.security_ontology import (
    SecurityEntityType,
    SecurityOntologyManager,
    SecurityRelationshipType,
)
from ..entity_model import Entity, EntityType, Relationship, RelationshipType


logger = logging.getLogger(__name__)


def _edges_between(
    graph: "nx.MultiDiGraph", u_node: Any, v_node: Any
) -> Generator[Tuple[Any, Any, Any, Dict]]:
    """Yield (u, v, key, data) for edges u_node -> v_node in a MultiDiGraph.

    NetworkX edges() accepts only a single nbunch positional arg; the two-node
    form ``graph.edges(u, v, keys=True, data=True)`` raises
    ``TypeError: OutMultiEdgeView.__call__() got multiple values for argument 'data'``
    (v collides with the ``data`` parameter). This filters single-source edges to
    the target instead — the correct way to enumerate parallel edges between two
    nodes. Missing source node yields nothing (graceful).
    """
    if u_node not in graph:
        return
    for u, v, key, data in graph.edges(u_node, keys=True, data=True):
        if v == v_node:
            yield u, v, key, data


class GraphReasoner:
    """图谱推理器，提供知识图谱关系推导和路径分析"""

    def __init__(self, ontology_manager: SecurityOntologyManager = None) -> None:
        """
        初始化图谱推理器

        Args:
            ontology_manager: 安全本体管理器
        """
        self.ontology_manager = ontology_manager or SecurityOntologyManager()

        logger.info("初始化图谱推理器")

    def find_shortest_path(
        self, graph: nx.MultiDiGraph, source_id: str, target_id: str, max_depth: int = 5
    ) -> Optional[List[Dict[str, Any]]]:
        """
        找到两个实体之间的最短路径

        Args:
            graph: NetworkX图
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度

        Returns:
            路径上的节点和边列表
        """
        if source_id not in graph.nodes or target_id not in graph.nodes:
            return None

        try:
            # 查找最短路径
            path = nx.shortest_path(graph, source=source_id, target=target_id, weight=None)
            if not path or len(path) > max_depth + 1:
                return None

            # 构建路径细节
            path_details = []
            for i in range(len(path) - 1):
                source = path[i]
                target = path[i + 1]

                # 获取节点信息
                source_node = graph.nodes[source]

                # 获取边信息
                edge_data = None
                edge_id = None
                for _, _, edge_key, edge in _edges_between(graph, source, target):
                    edge_data = edge
                    edge_id = edge_key
                    break

                path_details.append(
                    {
                        "source": {
                            "id": source,
                            "name": source_node.get("name", ""),
                            "type": source_node.get("entity_type", ""),
                            "properties": source_node.get("properties", {}),
                        },
                        "relationship": (
                            {
                                "id": edge_id,
                                "type": edge_data.get("relationship_type", ""),
                                "properties": edge_data.get("properties", {}),
                            }
                            if edge_data
                            else None
                        ),
                    }
                )

            # 添加最后一个节点
            target_node = graph.nodes[target_id]
            path_details.append(
                {
                    "source": {
                        "id": target_id,
                        "name": target_node.get("name", ""),
                        "type": target_node.get("entity_type", ""),
                        "properties": target_node.get("properties", {}),
                    },
                    "relationship": None,
                }
            )

            return path_details

        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def find_all_paths(
        self, graph: nx.MultiDiGraph, source_id: str, target_id: str, max_depth: int = 3
    ) -> List[List[Dict[str, Any]]]:
        """
        找到两个实体之间的所有路径

        Args:
            graph: NetworkX图
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度

        Returns:
            路径列表，每个路径是节点和边的列表
        """
        if source_id not in graph.nodes or target_id not in graph.nodes:
            return []

        try:
            # 查找所有简单路径
            all_paths = list(
                nx.all_simple_paths(graph, source=source_id, target=target_id, cutoff=max_depth)
            )

            # 构建路径细节
            all_path_details = []
            for path in all_paths:
                path_details = []
                for i in range(len(path) - 1):
                    source = path[i]
                    target = path[i + 1]

                    # 获取节点信息
                    source_node = graph.nodes[source]

                    # 获取边信息
                    edge_data = None
                    edge_id = None
                    for _, _, edge_key, edge in _edges_between(graph, source, target):
                        edge_data = edge
                        edge_id = edge_key
                        break

                    path_details.append(
                        {
                            "source": {
                                "id": source,
                                "name": source_node.get("name", ""),
                                "type": source_node.get("entity_type", ""),
                                "properties": source_node.get("properties", {}),
                            },
                            "relationship": (
                                {
                                    "id": edge_id,
                                    "type": edge_data.get("relationship_type", ""),
                                    "properties": edge_data.get("properties", {}),
                                }
                                if edge_data
                                else None
                            ),
                        }
                    )

                # 添加最后一个节点
                target_node = graph.nodes[path[-1]]
                path_details.append(
                    {
                        "source": {
                            "id": path[-1],
                            "name": target_node.get("name", ""),
                            "type": target_node.get("entity_type", ""),
                            "properties": target_node.get("properties", {}),
                        },
                        "relationship": None,
                    }
                )

                all_path_details.append(path_details)

            return all_path_details

        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []

    def find_connected_components(self, graph: nx.MultiDiGraph) -> List[Set[str]]:
        """
        找到图中的连通组件

        Args:
            graph: NetworkX图

        Returns:
            连通组件列表，每个组件是实体ID集合
        """
        # 将有向图转换为无向图以找到连通组件
        undirected_graph = graph.to_undirected()

        # 找到所有连通组件
        connected_components = list(nx.connected_components(undirected_graph))

        return connected_components

    def calculate_centrality(self, graph: nx.MultiDiGraph) -> Dict[str, float]:
        """
        计算节点的中心性度量

        Args:
            graph: NetworkX图

        Returns:
            节点ID到中心性值的字典
        """
        # 计算度中心性
        degree_centrality = nx.degree_centrality(graph)

        # 计算接近中心性
        try:
            closeness_centrality = nx.closeness_centrality(graph)
        except Exception:
            closeness_centrality = {}

        # 计算介数中心性
        try:
            betweenness_centrality = nx.betweenness_centrality(graph)
        except Exception:
            betweenness_centrality = {}

        # 计算特征向量中心性
        try:
            eigenvector_centrality = nx.eigenvector_centrality(graph, max_iter=100)
        except Exception:
            eigenvector_centrality = {}

        # 综合中心性分数
        combined_centrality = {}
        for node_id in graph.nodes:
            combined_centrality[node_id] = (
                degree_centrality.get(node_id, 0) * 0.3
                + closeness_centrality.get(node_id, 0) * 0.2
                + betweenness_centrality.get(node_id, 0) * 0.3
                + eigenvector_centrality.get(node_id, 0) * 0.2
            )

        return combined_centrality

    def detect_communities(self, graph: nx.MultiDiGraph) -> Dict[str, int]:
        """
        检测社区结构

        Args:
            graph: NetworkX图

        Returns:
            节点ID到社区ID的字典
        """
        try:
            # 将有向图转换为无向图以执行社区检测
            undirected_graph = graph.to_undirected()

            # 使用Louvain算法检测社区
            from community import best_partition

            partition = best_partition(undirected_graph)

            return partition
        except Exception:
            # 如果Louvain算法不可用，使用替代方法
            try:
                # 使用标签传播算法
                from networkx.algorithms import community

                communities_generator = community.label_propagation_communities(undirected_graph)
                communities = list(communities_generator)

                # 转换为节点到社区ID的映射
                community_mapping = {}
                for i, comm in enumerate(communities):
                    for node_id in comm:
                        community_mapping[node_id] = i

                return community_mapping
            except Exception:
                # 如果所有算法都失败，返回空字典
                return {}

    def find_entity_neighborhood(
        self,
        graph: nx.MultiDiGraph,
        entity_id: str,
        depth: int = 1,
        rel_types: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        获取实体的邻域图

        Args:
            graph: NetworkX图
            entity_id: 实体ID
            depth: 邻域深度
            rel_types: 关系类型列表

        Returns:
            邻域图信息
        """
        if entity_id not in graph.nodes:
            return {"nodes": [], "edges": []}

        # 创建邻域子图
        neighborhood = set([entity_id])
        current_nodes = set([entity_id])

        # 按层拓展
        for _ in range(depth):
            next_nodes = set()
            for node_id in current_nodes:
                # 获取出边邻居
                for _, neighbor, edge_key, edge_data in graph.out_edges(
                    node_id, keys=True, data=True
                ):
                    rel_type = edge_data.get("relationship_type", "")
                    if rel_types and rel_type not in rel_types:
                        continue
                    next_nodes.add(neighbor)

                # 获取入边邻居
                for neighbor, _, edge_key, edge_data in graph.in_edges(
                    node_id, keys=True, data=True
                ):
                    rel_type = edge_data.get("relationship_type", "")
                    if rel_types and rel_type not in rel_types:
                        continue
                    next_nodes.add(neighbor)

            # 更新当前层和整体集合
            current_nodes = next_nodes - neighborhood
            neighborhood.update(next_nodes)

            # 如果没有新节点，提前结束
            if not current_nodes:
                break

        # 创建子图
        subgraph = graph.subgraph(neighborhood)

        # 提取节点和边信息
        nodes = []
        for node_id in subgraph.nodes:
            node_data = subgraph.nodes[node_id]
            nodes.append(
                {
                    "id": node_id,
                    "name": node_data.get("name", ""),
                    "type": node_data.get("entity_type", ""),
                    "properties": node_data.get("properties", {}),
                }
            )

        edges = []
        for source, target, edge_key, edge_data in subgraph.edges(keys=True, data=True):
            edges.append(
                {
                    "id": edge_key,
                    "source": source,
                    "target": target,
                    "type": edge_data.get("relationship_type", ""),
                    "properties": edge_data.get("properties", {}),
                }
            )

        return {"nodes": nodes, "edges": edges}

    def infer_new_relationships(
        self, graph: nx.MultiDiGraph, inference_rules: Optional[List[Dict[str, Any]]] = None
    ) -> List[Dict[str, Any]]:
        """
        通过规则推断新的关系

        Args:
            graph: NetworkX图
            inference_rules: 推理规则列表

        Returns:
            新推断出的关系列表
        """
        # 如果没有提供规则，使用默认规则
        if not inference_rules:
            inference_rules = self._get_default_inference_rules()

        inferred_relationships = []

        # 应用每条规则
        for rule in inference_rules:
            rule_type = rule.get("type", "")

            if rule_type == "transitive":
                # 传递性规则
                results = self._apply_transitive_rule(graph, rule)
                inferred_relationships.extend(results)

            elif rule_type == "symmetric":
                # 对称性规则
                results = self._apply_symmetric_rule(graph, rule)
                inferred_relationships.extend(results)

            elif rule_type == "composition":
                # 组合规则
                results = self._apply_composition_rule(graph, rule)
                inferred_relationships.extend(results)

            elif rule_type == "inverse":
                # 反向规则
                results = self._apply_inverse_rule(graph, rule)
                inferred_relationships.extend(results)

            elif rule_type == "subtype":
                # 子类型规则
                results = self._apply_subtype_rule(graph, rule)
                inferred_relationships.extend(results)

        return inferred_relationships

    def _get_default_inference_rules(self) -> List[Dict[str, Any]]:
        """
        获取默认推理规则

        Returns:
            默认推理规则列表
        """
        return [
            # 传递性规则
            {
                "type": "transitive",
                "relationship_type": "contains",
                "inferred_type": "contains",
                "confidence": 0.9,
            },
            {
                "type": "transitive",
                "relationship_type": "depends_on",
                "inferred_type": "depends_on",
                "confidence": 0.8,
            },
            {
                "type": "transitive",
                "relationship_type": "inherits_from",
                "inferred_type": "inherits_from",
                "confidence": 0.9,
            },
            # 对称性规则
            {"type": "symmetric", "relationship_type": "similar_to", "confidence": 1.0},
            {"type": "symmetric", "relationship_type": "connects_to", "confidence": 1.0},
            # 组合规则
            {
                "type": "composition",
                "first_relationship": "implements",
                "second_relationship": "has_vulnerability",
                "inferred_type": "has_vulnerability",
                "confidence": 0.7,
            },
            {
                "type": "composition",
                "first_relationship": "calls",
                "second_relationship": "uses",
                "inferred_type": "uses",
                "confidence": 0.6,
            },
            {
                "type": "composition",
                "first_relationship": "contains",
                "second_relationship": "has_vulnerability",
                "inferred_type": "has_vulnerability",
                "confidence": 0.7,
            },
            # 反向规则
            {
                "type": "inverse",
                "relationship_type": "contains",
                "inverse_type": "defined_in",
                "confidence": 1.0,
            },
            {
                "type": "inverse",
                "relationship_type": "calls",
                "inverse_type": "called_by",
                "confidence": 1.0,
            },
            {
                "type": "inverse",
                "relationship_type": "imports",
                "inverse_type": "imported_by",
                "confidence": 1.0,
            },
            # 子类型规则
            {
                "type": "subtype",
                "entity_type": "vulnerability",
                "relationship_type": "classified_as",
                "target_type": "cwe",
                "propagate_relationships": ["has_vulnerability"],
                "confidence": 0.8,
            },
        ]

    def _apply_transitive_rule(
        self, graph: nx.MultiDiGraph, rule: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        应用传递性规则

        Args:
            graph: NetworkX图
            rule: 规则定义

        Returns:
            推断出的关系列表
        """
        relationship_type = rule.get("relationship_type", "")
        inferred_type = rule.get("inferred_type", relationship_type)
        confidence = rule.get("confidence", 0.8)

        # 查找所有指定类型的关系
        rel_edges = []
        for source, target, edge_key, edge_data in graph.edges(keys=True, data=True):
            if edge_data.get("relationship_type", "") == relationship_type:
                rel_edges.append((source, target, edge_key, edge_data))

        # 构建关系图
        rel_graph = nx.DiGraph()
        for source, target, _, _ in rel_edges:
            rel_graph.add_edge(source, target)

        # 查找传递性关系
        inferred_relationships = []

        # 对每个节点，寻找所有可达的节点
        for source in rel_graph.nodes:
            # 查找所有距离大于1的可达节点（直接相连的已有关系）
            for target in rel_graph.nodes:
                if source == target or rel_graph.has_edge(source, target):
                    continue

                try:
                    # 检查是否存在路径
                    path = nx.shortest_path(rel_graph, source=source, target=target)
                    if len(path) > 2:  # 至少需要中间有一个节点
                        # 推断出新关系
                        inferred_relationships.append(
                            {
                                "source": source,
                                "target": target,
                                "relationship_type": inferred_type,
                                "confidence": confidence,
                                "explanation": f"Transitive inference: {source} -> {' -> '.join(path[1:-1])} -> {target}",
                                "rule_type": "transitive",
                            }
                        )
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    pass

        return inferred_relationships

    def _apply_symmetric_rule(
        self, graph: nx.MultiDiGraph, rule: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        应用对称性规则

        Args:
            graph: NetworkX图
            rule: 规则定义

        Returns:
            推断出的关系列表
        """
        relationship_type = rule.get("relationship_type", "")
        confidence = rule.get("confidence", 1.0)

        # 查找所有指定类型的关系
        rel_edges = []
        for source, target, edge_key, edge_data in graph.edges(keys=True, data=True):
            if edge_data.get("relationship_type", "") == relationship_type:
                rel_edges.append((source, target, edge_key, edge_data))

        # 查找缺失的对称关系
        inferred_relationships = []

        for source, target, _, edge_data in rel_edges:
            # 检查反向关系是否存在
            reverse_exists = False
            for s, t, _, _ in _edges_between(graph, target, source):
                if s == target and t == source:
                    reverse_exists = True
                    break

            if not reverse_exists:
                # 推断出新关系
                inferred_relationships.append(
                    {
                        "source": target,
                        "target": source,
                        "relationship_type": relationship_type,
                        "confidence": confidence,
                        "explanation": f"Symmetric inference: {source} <-> {target}",
                        "rule_type": "symmetric",
                    }
                )

        return inferred_relationships

    def _apply_composition_rule(
        self, graph: nx.MultiDiGraph, rule: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        应用组合规则

        Args:
            graph: NetworkX图
            rule: 规则定义

        Returns:
            推断出的关系列表
        """
        first_relationship = rule.get("first_relationship", "")
        second_relationship = rule.get("second_relationship", "")
        inferred_type = rule.get("inferred_type", "")
        confidence = rule.get("confidence", 0.7)

        # 查找所有指定类型的第一种关系
        first_edges = []
        for source, target, _, edge_data in graph.edges(data=True, keys=True):
            if edge_data.get("relationship_type", "") == first_relationship:
                first_edges.append((source, target))

        # 查找所有指定类型的第二种关系
        second_edges = []
        for source, target, _, edge_data in graph.edges(data=True, keys=True):
            if edge_data.get("relationship_type", "") == second_relationship:
                second_edges.append((source, target))

        # 构建关系链
        inferred_relationships = []

        for first_source, first_target in first_edges:
            for second_source, second_target in second_edges:
                if first_target == second_source:
                    # 检查直接关系是否已存在
                    direct_exists = False
                    for s, t, _, edge_data in _edges_between(graph, first_source, second_target):
                        if (
                            s == first_source
                            and t == second_target
                            and edge_data.get("relationship_type", "") == inferred_type
                        ):
                            direct_exists = True
                            break

                    if not direct_exists:
                        # 推断出新关系
                        inferred_relationships.append(
                            {
                                "source": first_source,
                                "target": second_target,
                                "relationship_type": inferred_type,
                                "confidence": confidence,
                                "explanation": f"Composition inference: {first_source} -[{first_relationship}]-> {first_target} -[{second_relationship}]-> {second_target}",
                                "rule_type": "composition",
                            }
                        )

        return inferred_relationships

    def _apply_inverse_rule(
        self, graph: nx.MultiDiGraph, rule: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        应用反向规则

        Args:
            graph: NetworkX图
            rule: 规则定义

        Returns:
            推断出的关系列表
        """
        relationship_type = rule.get("relationship_type", "")
        inverse_type = rule.get("inverse_type", "")
        confidence = rule.get("confidence", 1.0)

        # 查找所有指定类型的关系
        rel_edges = []
        for source, target, edge_key, edge_data in graph.edges(keys=True, data=True):
            if edge_data.get("relationship_type", "") == relationship_type:
                rel_edges.append((source, target, edge_key, edge_data))

        # 查找缺失的反向关系
        inferred_relationships = []

        for source, target, _, _ in rel_edges:
            # 检查反向关系是否存在
            inverse_exists = False
            for s, t, _, edge_data in _edges_between(graph, target, source):
                if (
                    s == target
                    and t == source
                    and edge_data.get("relationship_type", "") == inverse_type
                ):
                    inverse_exists = True
                    break

            if not inverse_exists:
                # 推断出新关系
                inferred_relationships.append(
                    {
                        "source": target,
                        "target": source,
                        "relationship_type": inverse_type,
                        "confidence": confidence,
                        "explanation": f"Inverse inference: {source} -[{relationship_type}]-> {target} => {target} -[{inverse_type}]-> {source}",
                        "rule_type": "inverse",
                    }
                )

        return inferred_relationships

    def _apply_subtype_rule(
        self, graph: nx.MultiDiGraph, rule: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        应用子类型规则

        Args:
            graph: NetworkX图
            rule: 规则定义

        Returns:
            推断出的关系列表
        """
        entity_type = rule.get("entity_type", "")
        relationship_type = rule.get("relationship_type", "")
        target_type = rule.get("target_type", "")
        propagate_relationships = rule.get("propagate_relationships", [])
        confidence = rule.get("confidence", 0.8)

        # 找到所有指定类型的实体
        entities_of_type = []
        for node_id, node_data in graph.nodes(data=True):
            if node_data.get("entity_type", "") == entity_type:
                entities_of_type.append((node_id, node_data))

        # 找到所有指定类型的目标实体
        targets_of_type = []
        for node_id, node_data in graph.nodes(data=True):
            if node_data.get("entity_type", "") == target_type:
                targets_of_type.append((node_id, node_data))

        # 查找分类关系并推断新关系
        inferred_relationships = []

        for entity_id, _ in entities_of_type:
            classification_targets = []

            # 找到所有分类关系
            for _, target, _, edge_data in graph.out_edges(entity_id, keys=True, data=True):
                if edge_data.get("relationship_type", "") == relationship_type:
                    # 检查目标是否是指定类型
                    target_data = graph.nodes[target]
                    if target_data.get("entity_type", "") == target_type:
                        classification_targets.append(target)

            if classification_targets:
                # 对于每个传播关系类型
                for prop_rel_type in propagate_relationships:
                    # 找到所有指向该实体的指定类型关系
                    for source, _, _, edge_data in graph.in_edges(entity_id, keys=True, data=True):
                        if edge_data.get("relationship_type", "") == prop_rel_type:
                            # 对于每个分类目标，推断新关系
                            for target in classification_targets:
                                # 检查关系是否已存在
                                rel_exists = False
                                for s, t, _, rel_data in _edges_between(graph, source, target):
                                    if (
                                        s == source
                                        and t == target
                                        and rel_data.get("relationship_type", "") == prop_rel_type
                                    ):
                                        rel_exists = True
                                        break

                                if not rel_exists:
                                    # 推断出新关系
                                    inferred_relationships.append(
                                        {
                                            "source": source,
                                            "target": target,
                                            "relationship_type": prop_rel_type,
                                            "confidence": confidence,
                                            "explanation": f"Subtype inference: {source} -[{prop_rel_type}]-> {entity_id} -[{relationship_type}]-> {target}",
                                            "rule_type": "subtype",
                                        }
                                    )

        return inferred_relationships


class GraphQueryEngine:
    """图谱查询引擎，提供复杂的图谱查询能力"""

    def __init__(self, reasoner: GraphReasoner = None) -> None:
        """
        初始化图谱查询引擎

        Args:
            reasoner: 图谱推理器
        """
        self.reasoner = reasoner or GraphReasoner()

        logger.info("初始化图谱查询引擎")

    def query_entities(
        self, graph: nx.MultiDiGraph, conditions: Dict[str, Any], limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        查询满足条件的实体

        Args:
            graph: NetworkX图
            conditions: 查询条件
            limit: 结果数量限制

        Returns:
            满足条件的实体列表
        """
        results = []

        # 遍历所有节点，检查是否满足条件
        for node_id, node_data in graph.nodes(data=True):
            matched = True

            # 检查每个条件
            for key, value in conditions.items():
                # 处理特殊条件
                if key == "entity_type":
                    if node_data.get("entity_type", "") != value:
                        matched = False
                        break
                elif key == "name":
                    if value not in node_data.get("name", ""):
                        matched = False
                        break
                # 处理属性条件
                elif key.startswith("property."):
                    prop_name = key[9:]  # 去掉"property."前缀
                    props = node_data.get("properties", {})
                    if prop_name not in props or props[prop_name] != value:
                        matched = False
                        break
                # 处理关系条件
                elif key.startswith("relationship."):
                    rel_info = key[13:].split(".")
                    if len(rel_info) != 2:
                        continue

                    rel_type, direction = rel_info

                    if direction == "out":
                        # 检查是否有指定类型的出边
                        has_rel = False
                        for _, _, _, edge_data in graph.out_edges(node_id, keys=True, data=True):
                            if edge_data.get("relationship_type", "") == rel_type:
                                has_rel = True
                                break

                        if not has_rel and value:
                            matched = False
                            break
                    elif direction == "in":
                        # 检查是否有指定类型的入边
                        has_rel = False
                        for _, _, _, edge_data in graph.in_edges(node_id, keys=True, data=True):
                            if edge_data.get("relationship_type", "") == rel_type:
                                has_rel = True
                                break

                        if not has_rel and value:
                            matched = False
                            break

            if matched:
                # 添加到结果
                entity_data = {
                    "id": node_id,
                    "name": node_data.get("name", ""),
                    "type": node_data.get("entity_type", ""),
                    "properties": node_data.get("properties", {}),
                }
                results.append(entity_data)

                # 检查是否达到限制
                if len(results) >= limit:
                    break

        return results

    def query_relationships(
        self, graph: nx.MultiDiGraph, conditions: Dict[str, Any], limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        查询满足条件的关系

        Args:
            graph: NetworkX图
            conditions: 查询条件
            limit: 结果数量限制

        Returns:
            满足条件的关系列表
        """
        results = []

        # 遍历所有边，检查是否满足条件
        for source, target, edge_key, edge_data in graph.edges(keys=True, data=True):
            matched = True

            # 检查每个条件
            for key, value in conditions.items():
                # 处理特殊条件
                if key == "relationship_type":
                    if edge_data.get("relationship_type", "") != value:
                        matched = False
                        break
                elif key == "source_id":
                    if source != value:
                        matched = False
                        break
                elif key == "target_id":
                    if target != value:
                        matched = False
                        break
                elif key == "source_type":
                    source_data = graph.nodes[source]
                    if source_data.get("entity_type", "") != value:
                        matched = False
                        break
                elif key == "target_type":
                    target_data = graph.nodes[target]
                    if target_data.get("entity_type", "") != value:
                        matched = False
                        break
                # 处理属性条件
                elif key.startswith("property."):
                    prop_name = key[9:]  # 去掉"property."前缀
                    props = edge_data.get("properties", {})
                    if prop_name not in props or props[prop_name] != value:
                        matched = False
                        break

            if matched:
                # 添加到结果
                source_data = graph.nodes[source]
                target_data = graph.nodes[target]

                rel_data = {
                    "id": edge_key,
                    "source": {
                        "id": source,
                        "name": source_data.get("name", ""),
                        "type": source_data.get("entity_type", ""),
                    },
                    "target": {
                        "id": target,
                        "name": target_data.get("name", ""),
                        "type": target_data.get("entity_type", ""),
                    },
                    "type": edge_data.get("relationship_type", ""),
                    "properties": edge_data.get("properties", {}),
                }
                results.append(rel_data)

                # 检查是否达到限制
                if len(results) >= limit:
                    break

        return results

    def execute_pattern_query(
        self, graph: nx.MultiDiGraph, pattern: List[Dict[str, Any]], limit: int = 100
    ) -> List[Dict[str, List[Dict[str, Any]]]]:
        """
        执行模式查询

        Args:
            graph: NetworkX图
            pattern: 查询模式定义
            limit: 结果数量限制

        Returns:
            匹配结果列表
        """
        if not pattern:
            return []

        # 第一个节点模式
        start_pattern = pattern[0]
        start_var = start_pattern.get("var", "n0")
        start_conditions = start_pattern.get("conditions", {})

        # 查询起始节点
        start_entities = self.query_entities(graph, start_conditions)
        if not start_entities:
            return []

        # 执行模式匹配
        results = []
        for start_entity in start_entities:
            # 初始化匹配状态
            match_state = {start_var: start_entity}

            # 递归匹配剩余模式
            matches = self._match_pattern_recursive(graph, pattern[1:], match_state)
            results.extend(matches)

            # 检查是否达到限制
            if len(results) >= limit:
                results = results[:limit]
                break

        return results

    def _match_pattern_recursive(
        self,
        graph: nx.MultiDiGraph,
        pattern: List[Dict[str, Any]],
        match_state: Dict[str, Dict[str, Any]],
    ) -> List[Dict[str, Dict[str, Any]]]:
        """
        递归匹配模式

        Args:
            graph: NetworkX图
            pattern: 剩余模式定义
            match_state: 当前匹配状态

        Returns:
            匹配结果列表
        """
        # 如果没有剩余模式，返回当前匹配
        if not pattern:
            return [match_state.copy()]

        # 当前模式
        current_pattern = pattern[0]

        # 如果是关系模式
        if "from" in current_pattern and "to" in current_pattern:
            from_var = current_pattern.get("from", "")
            to_var = current_pattern.get("to", "")
            rel_var = current_pattern.get("var", f"r{len(match_state)}")
            rel_conditions = current_pattern.get("conditions", {})

            # 检查源变量是否已匹配
            if from_var not in match_state:
                return []

            from_entity = match_state[from_var]
            from_id = from_entity["id"]

            # 查询符合条件的关系
            rel_conditions["source_id"] = from_id
            relationships = self.query_relationships(graph, rel_conditions)

            # 匹配结果
            matches = []

            for rel in relationships:
                target_id = rel["target"]["id"]

                # 如果目标变量已经匹配，检查是否一致
                if to_var in match_state:
                    if match_state[to_var]["id"] != target_id:
                        continue
                # 否则，获取目标实体
                else:
                    target_entity = None
                    for node_id, node_data in graph.nodes(data=True):
                        if node_id == target_id:
                            target_entity = {
                                "id": node_id,
                                "name": node_data.get("name", ""),
                                "type": node_data.get("entity_type", ""),
                                "properties": node_data.get("properties", {}),
                            }
                            break

                    if not target_entity:
                        continue

                    # 检查目标实体条件
                    to_conditions = current_pattern.get("to_conditions", {})
                    if to_conditions:
                        matched = True
                        for key, value in to_conditions.items():
                            if key == "type":
                                if target_entity["type"] != value:
                                    matched = False
                                    break
                            elif key.startswith("property."):
                                prop_name = key[9:]
                                if (
                                    prop_name not in target_entity["properties"]
                                    or target_entity["properties"][prop_name] != value
                                ):
                                    matched = False
                                    break

                        if not matched:
                            continue

                    # 更新匹配状态
                    new_match_state = match_state.copy()
                    new_match_state[to_var] = target_entity
                    new_match_state[rel_var] = rel

                    # 递归匹配剩余模式
                    sub_matches = self._match_pattern_recursive(graph, pattern[1:], new_match_state)
                    matches.extend(sub_matches)

            return matches
        # 如果是节点模式
        var = current_pattern.get("var", f"n{len(match_state)}")
        conditions = current_pattern.get("conditions", {})

        # 查询符合条件的实体
        entities = self.query_entities(graph, conditions)

        # 匹配结果
        matches = []

        for entity in entities:
            # 如果变量已经匹配，检查是否一致
            if var in match_state:
                if match_state[var]["id"] != entity["id"]:
                    continue
            # 否则，更新匹配状态
            else:
                new_match_state = match_state.copy()
                new_match_state[var] = entity

                # 递归匹配剩余模式
                sub_matches = self._match_pattern_recursive(graph, pattern[1:], new_match_state)
                matches.extend(sub_matches)

        return matches

    def query_subgraph(
        self, graph: nx.MultiDiGraph, pattern: List[Dict[str, Any]], limit: int = 50
    ) -> Dict[str, Any]:
        """
        查询与模式匹配的子图

        Args:
            graph: NetworkX图
            pattern: 查询模式定义
            limit: 结果数量限制

        Returns:
            子图信息
        """
        # 执行模式查询
        matches = self.execute_pattern_query(graph, pattern, limit)
        if not matches:
            return {"nodes": [], "edges": []}

        # 收集所有匹配的节点和边
        node_ids = set()
        edge_ids = set()

        for match in matches:
            for var, item in match.items():
                if "source" in item and "target" in item:
                    # 这是一个关系
                    edge_ids.add(item["id"])
                    node_ids.add(item["source"]["id"])
                    node_ids.add(item["target"]["id"])
                else:
                    # 这是一个实体
                    node_ids.add(item["id"])

        # 构建子图
        nodes = []
        for node_id in node_ids:
            node_data = graph.nodes[node_id]
            nodes.append(
                {
                    "id": node_id,
                    "name": node_data.get("name", ""),
                    "type": node_data.get("entity_type", ""),
                    "properties": node_data.get("properties", {}),
                }
            )

        edges = []
        for source, target, edge_key, edge_data in graph.edges(keys=True, data=True):
            if edge_key in edge_ids or (source in node_ids and target in node_ids):
                edges.append(
                    {
                        "id": edge_key,
                        "source": source,
                        "target": target,
                        "type": edge_data.get("relationship_type", ""),
                        "properties": edge_data.get("properties", {}),
                    }
                )

        return {"nodes": nodes, "edges": edges}

    def execute_cypher_like_query(self, graph: nx.MultiDiGraph, query: str) -> Dict[str, Any]:
        """
        执行类Cypher查询

        Args:
            graph: NetworkX图
            query: 类Cypher查询字符串

        Returns:
            查询结果
        """
        # 这是一个简化的类Cypher查询解析器
        # 支持基本的MATCH、WHERE、RETURN语句

        # 解析查询
        parts = query.split()
        matches = []
        where_clauses = []
        return_vars = []

        # 提取MATCH部分
        for i, part in enumerate(parts):
            if part.upper() == "MATCH":
                match_expression = parts[i + 1]
                # 解析匹配表达式
                # 支持形如(n:Type)-[r:RELATIONSHIP]->(m:Type)的表达式
                matches.append(match_expression)

            elif part.upper() == "WHERE":
                where_expression = parts[i + 1]
                # 解析WHERE子句
                where_clauses.append(where_expression)

            elif part.upper() == "RETURN":
                # 解析RETURN子句
                return_vars = [var.strip() for var in parts[i + 1].split(",")]

        # 构建查询模式
        pattern = []

        # 处理匹配表达式
        for match in matches:
            # 这里只是一个简化示例，实际应该使用正则表达式或解析器
            if "-" in match:
                # 关系模式
                parts = match.split("-")
                if len(parts) >= 3:
                    from_part = parts[0].strip("()")
                    rel_part = parts[1].strip("[]")
                    to_part = parts[2].strip("()")

                    from_var = from_part.split(":")[0] if ":" in from_part else from_part
                    to_var = to_part.split(":")[0] if ":" in to_part else to_part
                    rel_var = rel_part.split(":")[0] if ":" in rel_part else ""

                    pattern.append(
                        {"from": from_var, "to": to_var, "var": rel_var, "conditions": {}}
                    )

                    # 添加类型条件
                    if ":" in from_part:
                        from_type = from_part.split(":")[1]
                        pattern[0]["from_conditions"] = {"type": from_type}

                    if ":" in to_part:
                        to_type = to_part.split(":")[1]
                        pattern[0]["to_conditions"] = {"type": to_type}

                    if ":" in rel_part:
                        rel_type = rel_part.split(":")[1]
                        pattern[0]["conditions"]["relationship_type"] = rel_type
            else:
                # 节点模式
                node_part = match.strip("()")
                node_var = node_part.split(":")[0] if ":" in node_part else node_part

                pattern.append({"var": node_var, "conditions": {}})

                # 添加类型条件
                if ":" in node_part:
                    node_type = node_part.split(":")[1]
                    pattern[0]["conditions"]["entity_type"] = node_type

        # 处理WHERE子句
        for where in where_clauses:
            if "=" in where:
                parts = where.split("=")
                left = parts[0].strip()
                right = parts[1].strip().strip("'\"")

                # 解析条件
                if "." in left:
                    var, prop = left.split(".")
                    for p in pattern:
                        if p.get("var") == var:
                            p["conditions"][f"property.{prop}"] = right
                            break

        # 执行查询
        matches = self.execute_pattern_query(graph, pattern)

        # 提取结果
        results = []
        for match in matches:
            result = {}
            for var in return_vars:
                if var in match:
                    result[var] = match[var]
            results.append(result)

        # 返回查询结果
        return {"results": results, "pattern": pattern, "return_vars": return_vars}
