"""
知识推理引擎模块
提供基于知识图谱的推理和归纳功能。
"""

import itertools
import logging
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from .entity_model import Entity, EntityType, Relationship, RelationshipType
from .graph_store import KnowledgeGraphStore


logger = logging.getLogger(__name__)


class KnowledgeInferenceEngine:
    """知识推理引擎，提供基于知识图谱的推理功能"""

    def __init__(self, graph_store: KnowledgeGraphStore) -> None:
        """
        初始化知识推理引擎

        Args:
            graph_store: 知识图谱存储
        """
        self.graph_store = graph_store
        self.graph = None
        logger.info("初始化知识推理引擎")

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

    def infer_relationships(
        self,
        relationship_type: RelationshipType,
        source_type: Optional[EntityType] = None,
        target_type: Optional[EntityType] = None,
        min_confidence: float = 0.8,
    ) -> List[Dict[str, Any]]:
        """
        推断新的关系

        Args:
            relationship_type: 要推断的关系类型
            source_type: 源实体类型限制
            target_type: 目标实体类型限制
            min_confidence: 最小置信度

        Returns:
            推断关系列表，每个关系是一个字典，包含source_id, target_id, relationship_type, confidence
        """
        graph = self._load_graph()

        # 获取实体
        source_entities = []
        if source_type:
            source_entities = self.graph_store.find_entities_by_type(source_type)
        else:
            source_entities = list(self.graph_store.find_entities())

        target_entities = []
        if target_type:
            target_entities = self.graph_store.find_entities_by_type(target_type)
        else:
            target_entities = list(self.graph_store.find_entities())

        # 使用不同的推理策略
        inferred_relationships = []

        # 根据关系类型选择适当的推理策略
        if relationship_type == RelationshipType.DEPENDS_ON:
            # 对于依赖关系，使用传递性推理
            inferred = self._infer_transitive_relationships(
                relationship_type, source_entities, target_entities, min_confidence
            )
            inferred_relationships.extend(inferred)

        elif relationship_type == RelationshipType.CONTAINS:
            # 对于包含关系，使用层次性推理
            inferred = self._infer_hierarchical_relationships(
                relationship_type, source_entities, target_entities, min_confidence
            )
            inferred_relationships.extend(inferred)

        elif relationship_type == RelationshipType.CALLS:
            # 对于调用关系，使用共现性推理
            inferred = self._infer_call_relationships(
                source_entities, target_entities, min_confidence
            )
            inferred_relationships.extend(inferred)

        elif relationship_type == RelationshipType.HAS_VULNERABILITY:
            # 对于漏洞关系，使用相似性推理
            inferred = self._infer_vulnerability_relationships(
                source_entities, target_entities, min_confidence
            )
            inferred_relationships.extend(inferred)

        else:
            # 对于其他关系类型，使用通用的共同邻居推理
            inferred = self._infer_common_neighbor_relationships(
                relationship_type, source_entities, target_entities, min_confidence
            )
            inferred_relationships.extend(inferred)

        return inferred_relationships

    def _infer_transitive_relationships(
        self,
        relationship_type: RelationshipType,
        source_entities: List[Entity],
        target_entities: List[Entity],
        min_confidence: float,
    ) -> List[Dict[str, Any]]:
        """
        基于传递性推理关系
        如果A依赖B，B依赖C，则A可能依赖C

        Args:
            relationship_type: 关系类型
            source_entities: 源实体列表
            target_entities: 目标实体列表
            min_confidence: 最小置信度

        Returns:
            推断关系列表
        """
        graph = self._load_graph()
        inferred = []

        # 获取所有现有的指定类型的关系
        existing_relationships = self.graph_store.find_relationships(
            relationship_type=relationship_type
        )

        # 构建关系映射
        relation_map = {}
        for rel in existing_relationships:
            if rel.source_id not in relation_map:
                relation_map[rel.source_id] = set()
            relation_map[rel.source_id].add(rel.target_id)

        # 查找传递性关系
        for source in source_entities:
            # 跳过没有出边的实体
            if source.id not in relation_map:
                continue

            # 获取直接依赖
            direct_dependencies = relation_map.get(source.id, set())

            # 查找间接依赖
            indirect_dependencies = set()
            for dep_id in direct_dependencies:
                if dep_id in relation_map:
                    indirect_dependencies.update(relation_map[dep_id])

            # 移除已经直接依赖的，找出新的可能关系
            indirect_dependencies -= direct_dependencies
            if source.id in indirect_dependencies:
                indirect_dependencies.remove(source.id)  # 移除自身

            # 对于每个潜在的新关系，计算置信度并添加
            for target_id in indirect_dependencies:
                target_entity = self.graph_store.get_entity(target_id)
                if not target_entity:
                    continue

                # 检查目标是否在允许的目标实体列表中
                if target_entities and target_entity not in target_entities:
                    continue

                # 计算置信度：基于路径长度和路径数量
                paths = list(
                    nx.all_simple_paths(graph, source=source.id, target=target_id, cutoff=3)
                )

                if not paths:
                    continue

                # 计算置信度：更短的路径和更多的路径数量会增加置信度
                path_lengths = [len(p) for p in paths]
                avg_path_length = sum(path_lengths) / len(path_lengths)
                num_paths = len(paths)

                # 简单的置信度公式：短的路径更可靠
                confidence = 1.0 / avg_path_length * min(1.0, num_paths / 5.0)

                if confidence >= min_confidence:
                    inferred.append(
                        {
                            "source_id": source.id,
                            "target_id": target_id,
                            "relationship_type": relationship_type.value,
                            "confidence": confidence,
                            "evidence": f"传递推理：{len(paths)}条路径，平均长度{avg_path_length:.2f}",
                        }
                    )

        return inferred

    def _infer_hierarchical_relationships(
        self,
        relationship_type: RelationshipType,
        source_entities: List[Entity],
        target_entities: List[Entity],
        min_confidence: float,
    ) -> List[Dict[str, Any]]:
        """
        基于层次性推理关系
        如果A包含B，B包含C，则A包含C

        Args:
            relationship_type: 关系类型
            source_entities: 源实体列表
            target_entities: 目标实体列表
            min_confidence: 最小置信度

        Returns:
            推断关系列表
        """
        inferred = []

        # 获取所有现有的指定类型的关系
        existing_relationships = self.graph_store.find_relationships(
            relationship_type=relationship_type
        )

        # 构建层次关系映射
        hierarchy_map = {}
        for rel in existing_relationships:
            if rel.source_id not in hierarchy_map:
                hierarchy_map[rel.source_id] = set()
            hierarchy_map[rel.source_id].add(rel.target_id)

        # 对每个源实体，查找所有可能的传递性包含关系
        for source in source_entities:
            if source.id not in hierarchy_map:
                continue

            # 获取直接包含的实体
            direct_children = hierarchy_map.get(source.id, set())

            # 获取所有间接包含的实体（递归）
            all_descendants = set()

            def get_all_descendants(
                node_id: str, visited: Set[str], _descendants: Any = all_descendants
            ) -> None:
                """递归获取所有后代"""
                if node_id in visited:
                    return

                visited.add(node_id)
                children = hierarchy_map.get(node_id, set())
                _descendants.update(children)

                for child_id in children:
                    get_all_descendants(child_id, visited)

            get_all_descendants(source.id, set())

            # 移除已经直接包含的，找出新的可能关系
            indirect_descendants = all_descendants - direct_children
            if source.id in indirect_descendants:
                indirect_descendants.remove(source.id)  # 移除自身

            # 对于每个潜在的新关系，计算置信度并添加
            for target_id in indirect_descendants:
                target_entity = self.graph_store.get_entity(target_id)
                if not target_entity:
                    continue

                # 检查目标是否在允许的目标实体列表中
                if target_entities and target_entity not in target_entities:
                    continue

                # 找出源到目标的最短路径长度
                path_length = float("inf")
                for child_id in direct_children:
                    if target_id in hierarchy_map.get(child_id, set()):
                        path_length = 2
                        break

                    # 检查是否存在长度为3的路径
                    for grandchild_id in hierarchy_map.get(child_id, set()):
                        if target_id in hierarchy_map.get(grandchild_id, set()):
                            path_length = min(path_length, 3)

                # 计算置信度：路径越短，置信度越高
                if path_length < float("inf"):
                    confidence = 1.0 / path_length

                    if confidence >= min_confidence:
                        inferred.append(
                            {
                                "source_id": source.id,
                                "target_id": target_id,
                                "relationship_type": relationship_type.value,
                                "confidence": confidence,
                                "evidence": f"层次推理：路径长度为{path_length}",
                            }
                        )

        return inferred

    def _infer_call_relationships(
        self, source_entities: List[Entity], target_entities: List[Entity], min_confidence: float
    ) -> List[Dict[str, Any]]:
        """
        推断函数调用关系
        基于共同调用模式和参数相似性

        Args:
            source_entities: 源实体列表
            target_entities: 目标实体列表
            min_confidence: 最小置信度

        Returns:
            推断关系列表
        """
        graph = self._load_graph()
        inferred = []

        # 过滤只保留函数类型的实体
        source_functions = [e for e in source_entities if e.entity_type == EntityType.FUNCTION]
        target_functions = [e for e in target_entities if e.entity_type == EntityType.FUNCTION]

        if not source_functions or not target_functions:
            return []

        # 获取所有现有的CALLS关系
        existing_calls = self.graph_store.find_relationships(
            relationship_type=RelationshipType.CALLS
        )

        # 构建调用关系映射：函数ID -> 调用的函数ID集合
        outgoing_calls = {}
        incoming_calls = {}

        for rel in existing_calls:
            if rel.source_id not in outgoing_calls:
                outgoing_calls[rel.source_id] = set()
            outgoing_calls[rel.source_id].add(rel.target_id)

            if rel.target_id not in incoming_calls:
                incoming_calls[rel.target_id] = set()
            incoming_calls[rel.target_id].add(rel.source_id)

        # 对每对函数，分析它们的调用模式相似性
        for source in source_functions:
            for target in target_functions:
                # 跳过自调用和已有调用关系
                if source.id == target.id:
                    continue

                if source.id in outgoing_calls and target.id in outgoing_calls[source.id]:
                    continue

                # 获取两个函数的调用集合
                source_calls = outgoing_calls.get(source.id, set())
                target_calls = outgoing_calls.get(target.id, set())

                # 计算共同调用的数量
                common_calls = source_calls.intersection(target_calls)

                # 计算Jaccard相似度
                if not source_calls and not target_calls:
                    continue

                jaccard_sim = (
                    len(common_calls) / len(source_calls.union(target_calls))
                    if source_calls or target_calls
                    else 0
                )

                # 获取被相同函数调用的情况
                source_callers = incoming_calls.get(source.id, set())
                target_callers = incoming_calls.get(target.id, set())

                common_callers = source_callers.intersection(target_callers)
                caller_sim = (
                    len(common_callers) / len(source_callers.union(target_callers))
                    if source_callers or target_callers
                    else 0
                )

                # 综合评分
                confidence = 0.7 * jaccard_sim + 0.3 * caller_sim

                # 如果函数名相似，增加置信度
                source_name = source.name.lower()
                target_name = target.name.lower()

                if source_name in target_name or target_name in source_name:
                    confidence += 0.2

                # 限制最大置信度为1.0
                confidence = min(1.0, confidence)

                if confidence >= min_confidence:
                    evidence = []
                    if common_calls:
                        evidence.append(f"共同调用了{len(common_calls)}个函数")
                    if common_callers:
                        evidence.append(f"被{len(common_callers)}个相同函数调用")
                    if source_name in target_name or target_name in source_name:
                        evidence.append("函数名相似")

                    inferred.append(
                        {
                            "source_id": source.id,
                            "target_id": target.id,
                            "relationship_type": RelationshipType.CALLS.value,
                            "confidence": confidence,
                            "evidence": "，".join(evidence),
                        }
                    )

        return inferred

    def _infer_vulnerability_relationships(
        self, source_entities: List[Entity], target_entities: List[Entity], min_confidence: float
    ) -> List[Dict[str, Any]]:
        """
        推断漏洞关系
        基于相似函数的漏洞和API调用模式

        Args:
            source_entities: 源实体列表
            target_entities: 目标实体列表
            min_confidence: 最小置信度

        Returns:
            推断关系列表
        """
        graph = self._load_graph()
        inferred = []

        # 获取所有漏洞实体
        vulnerabilities = [
            e for e in self.graph_store.find_entities_by_type(EntityType.VULNERABILITY)
        ]

        if not vulnerabilities:
            return []

        # 获取所有已知的漏洞关系
        existing_vuln_relations = self.graph_store.find_relationships(
            relationship_type=RelationshipType.HAS_VULNERABILITY
        )

        # 构建漏洞关系映射：实体ID -> 漏洞ID集合
        entity_vulns = {}
        for rel in existing_vuln_relations:
            if rel.source_id not in entity_vulns:
                entity_vulns[rel.source_id] = set()
            entity_vulns[rel.source_id].add(rel.target_id)

        # 获取所有函数的API调用关系
        api_calls = self.graph_store.find_relationships(relationship_type=RelationshipType.CALLS)

        # 构建函数调用API的映射：函数ID -> API ID集合
        function_apis = {}
        for rel in api_calls:
            source_entity = self.graph_store.get_entity(rel.source_id)
            target_entity = self.graph_store.get_entity(rel.target_id)

            # 仅考虑函数调用API的关系
            if (
                source_entity
                and source_entity.entity_type == EntityType.FUNCTION
                and target_entity
                and target_entity.entity_type == EntityType.API
            ):
                if rel.source_id not in function_apis:
                    function_apis[rel.source_id] = set()
                function_apis[rel.source_id].add(rel.target_id)

        # 对每个源实体（主要关注函数），检查是否可能存在漏洞
        for source in source_entities:
            # 跳过已经有漏洞关联的实体
            if source.id in entity_vulns:
                continue

            # 主要关注函数实体
            if source.entity_type != EntityType.FUNCTION:
                continue

            # 获取该函数调用的API
            source_apis = function_apis.get(source.id, set())

            # 维护可能的漏洞及其置信度
            potential_vulns = {}

            # 计算基于API调用的漏洞可能性
            for func_id, func_vulns in entity_vulns.items():
                # 获取这个有漏洞的函数调用的API
                func_apis = function_apis.get(func_id, set())

                # 计算API调用的相似度
                api_similarity = 0.0
                if source_apis and func_apis:
                    common_apis = source_apis.intersection(func_apis)
                    api_similarity = len(common_apis) / max(len(source_apis), len(func_apis))

                    if api_similarity >= 0.7:  # 只考虑API调用相似度较高的情况
                        # 对该函数的每个漏洞进行评估
                        for vuln_id in func_vulns:
                            if vuln_id not in potential_vulns:
                                potential_vulns[vuln_id] = 0.0
                            potential_vulns[vuln_id] = max(potential_vulns[vuln_id], api_similarity)

            # 对每个潜在漏洞，计算最终置信度并添加到结果
            for vuln_id, base_confidence in potential_vulns.items():
                # 获取漏洞实体
                vuln_entity = self.graph_store.get_entity(vuln_id)
                if not vuln_entity:
                    continue

                # 检查漏洞是否在允许的目标实体列表中
                if target_entities and vuln_entity not in target_entities:
                    continue

                # 获取漏洞类型信息增强置信度
                vuln_type = vuln_entity.properties.get("type", "")

                # 检查函数名和漏洞类型是否匹配
                func_name = source.name.lower()
                type_match = False

                if vuln_type:
                    type_keywords = vuln_type.lower().split()
                    for keyword in type_keywords:
                        if len(keyword) > 3 and keyword in func_name:  # 只考虑有意义的关键词
                            type_match = True
                            break

                # 调整置信度
                confidence = base_confidence
                if type_match:
                    confidence += 0.2

                # 限制最大置信度
                confidence = min(confidence, 1.0)

                if confidence >= min_confidence:
                    evidence = [f"API调用相似度: {base_confidence:.2f}"]
                    if type_match:
                        evidence.append("函数名与漏洞类型匹配")

                    inferred.append(
                        {
                            "source_id": source.id,
                            "target_id": vuln_id,
                            "relationship_type": RelationshipType.HAS_VULNERABILITY.value,
                            "confidence": confidence,
                            "evidence": "，".join(evidence),
                        }
                    )

        return inferred

    def _infer_common_neighbor_relationships(
        self,
        relationship_type: RelationshipType,
        source_entities: List[Entity],
        target_entities: List[Entity],
        min_confidence: float,
    ) -> List[Dict[str, Any]]:
        """
        基于共同邻居推理关系
        如果A和B有许多共同的邻居，则A和B可能有关系

        Args:
            relationship_type: 关系类型
            source_entities: 源实体列表
            target_entities: 目标实体列表
            min_confidence: 最小置信度

        Returns:
            推断关系列表
        """
        graph = self._load_graph()
        inferred = []

        # 获取所有现有的指定类型的关系
        existing_relationships = self.graph_store.find_relationships(
            relationship_type=relationship_type
        )

        # 构建已存在关系的集合，用于去重
        existing_relation_pairs = set()
        for rel in existing_relationships:
            existing_relation_pairs.add((rel.source_id, rel.target_id))

        # 对每对实体，计算共同邻居数量
        for source in source_entities:
            for target in target_entities:
                # 跳过相同实体和已存在的关系
                if source.id == target.id or (source.id, target.id) in existing_relation_pairs:
                    continue

                # 获取邻居
                source_neighbors = set(graph.neighbors(source.id))
                target_neighbors = set(graph.neighbors(target.id))

                # 计算共同邻居
                common_neighbors = source_neighbors.intersection(target_neighbors)

                # 如果没有共同邻居，跳过
                if not common_neighbors:
                    continue

                # 计算Jaccard相似度
                jaccard_sim = len(common_neighbors) / len(source_neighbors.union(target_neighbors))

                # 获取共同邻居的类型和关系类型
                neighbor_types = {}
                for neighbor_id in common_neighbors:
                    neighbor = self.graph_store.get_entity(neighbor_id)
                    if neighbor:
                        entity_type = neighbor.entity_type.value
                        if entity_type not in neighbor_types:
                            neighbor_types[entity_type] = 0
                        neighbor_types[entity_type] += 1

                # 根据共同邻居的类型分布调整置信度
                type_bonus = 0.0
                for type_name, count in neighbor_types.items():
                    type_ratio = count / len(common_neighbors)
                    type_bonus += type_ratio * 0.1  # 每种类型最多增加0.1的置信度

                # 最终置信度
                confidence = jaccard_sim + min(0.3, type_bonus)  # 最多增加0.3

                if confidence >= min_confidence:
                    neighbor_desc = []
                    for type_name, count in neighbor_types.items():
                        neighbor_desc.append(f"{count}个{type_name}")

                    inferred.append(
                        {
                            "source_id": source.id,
                            "target_id": target.id,
                            "relationship_type": relationship_type.value,
                            "confidence": confidence,
                            "evidence": f"共有{len(common_neighbors)}个共同邻居: "
                            + ", ".join(neighbor_desc),
                        }
                    )

        return inferred

    def find_anomalies(self, min_confidence: float = 0.7) -> List[Dict[str, Any]]:
        """
        查找知识图谱中的异常

        Args:
            min_confidence: 最小置信度

        Returns:
            异常列表，每个异常是一个字典，包含entity_id, anomaly_type, confidence, description
        """
        graph = self._load_graph()
        anomalies = []

        # 1. 查找孤立节点（没有任何关系）
        for node in graph.nodes:
            if graph.degree(node) == 0:
                entity = self.graph_store.get_entity(node)
                if entity:
                    anomalies.append(
                        {
                            "entity_id": entity.id,
                            "anomaly_type": "isolated_node",
                            "confidence": 1.0,
                            "description": f"实体 '{entity.name}' ({entity.entity_type.value}) 是孤立节点，没有任何关系",
                        }
                    )

        # 2. 查找异常的连接模式（具有异常数量的连接）
        entity_types = {}
        for entity_type in EntityType:
            entities = self.graph_store.find_entities_by_type(entity_type)
            if entities:
                entity_ids = [e.id for e in entities]
                degrees = [graph.degree(eid) for eid in entity_ids if eid in graph.nodes]

                if degrees:
                    avg_degree = sum(degrees) / len(degrees)
                    std_dev = (sum((d - avg_degree) ** 2 for d in degrees) / len(degrees)) ** 0.5

                    # 记录该类型的统计信息
                    entity_types[entity_type] = {
                        "avg_degree": avg_degree,
                        "std_dev": std_dev,
                        "entities": entities,
                    }

        # 检查每个实体的连接是否异常
        for entity_type, stats in entity_types.items():
            avg_degree = stats["avg_degree"]
            std_dev = stats["std_dev"]
            threshold = max(3 * std_dev, 5)  # 阈值：3个标准差或至少5个连接差异

            for entity in stats["entities"]:
                if entity.id in graph.nodes:
                    degree = graph.degree(entity.id)

                    # 检查是否异常高的连接数
                    if degree > avg_degree + threshold and degree >= 10:
                        confidence = min(1.0, (degree - avg_degree) / threshold)
                        if confidence >= min_confidence:
                            anomalies.append(
                                {
                                    "entity_id": entity.id,
                                    "anomaly_type": "high_connectivity",
                                    "confidence": confidence,
                                    "description": f"实体 '{entity.name}' 有异常多的连接：{degree}，而同类型平均值为{avg_degree:.2f}",
                                }
                            )

                    # 检查是否异常低的连接数（但不是孤立节点）
                    elif 0 < degree < avg_degree - threshold and avg_degree > threshold:
                        confidence = min(1.0, (avg_degree - degree) / threshold)
                        if confidence >= min_confidence:
                            anomalies.append(
                                {
                                    "entity_id": entity.id,
                                    "anomaly_type": "low_connectivity",
                                    "confidence": confidence,
                                    "description": f"实体 '{entity.name}' 有异常少的连接：{degree}，而同类型平均值为{avg_degree:.2f}",
                                }
                            )

        # 3. 查找循环依赖（针对DEPENDS_ON关系）
        depends_on_relationships = self.graph_store.find_relationships(
            relationship_type=RelationshipType.DEPENDS_ON
        )

        # 构建依赖图
        dependency_graph = nx.DiGraph()
        for rel in depends_on_relationships:
            dependency_graph.add_edge(rel.source_id, rel.target_id)

        # 查找循环
        try:
            cycles = list(nx.simple_cycles(dependency_graph))
            for cycle in cycles:
                if len(cycle) >= 2:  # 至少两个节点形成循环
                    # 获取循环中的实体名称
                    entity_names = []
                    for entity_id in cycle:
                        entity = self.graph_store.get_entity(entity_id)
                        if entity:
                            entity_names.append(f"'{entity.name}'")
                        else:
                            entity_names.append(f"ID:{entity_id}")

                    anomalies.append(
                        {
                            "entity_ids": cycle,
                            "anomaly_type": "cyclic_dependency",
                            "confidence": 1.0,
                            "description": "发现循环依赖："
                            + " → ".join(entity_names)
                            + f" → {entity_names[0]}",
                        }
                    )
        except Exception:
            # 忽略可能的NetworkX异常
            pass

        # 4. 查找漏洞关联异常
        vulnerabilities = self.graph_store.find_entities_by_type(EntityType.VULNERABILITY)
        functions = self.graph_store.find_entities_by_type(EntityType.FUNCTION)

        if vulnerabilities and functions:
            # 获取有漏洞的函数
            vuln_relationships = self.graph_store.find_relationships(
                relationship_type=RelationshipType.HAS_VULNERABILITY
            )
            vulnerable_funcs = set()

            for rel in vuln_relationships:
                source = self.graph_store.get_entity(rel.source_id)
                if source and source.entity_type == EntityType.FUNCTION:
                    vulnerable_funcs.add(rel.source_id)

            # 获取函数调用关系
            call_relationships = self.graph_store.find_relationships(
                relationship_type=RelationshipType.CALLS
            )

            # 构建函数调用关系映射
            func_calls = {}
            for rel in call_relationships:
                source = self.graph_store.get_entity(rel.source_id)
                target = self.graph_store.get_entity(rel.target_id)

                if (
                    source
                    and source.entity_type == EntityType.FUNCTION
                    and target
                    and target.entity_type == EntityType.FUNCTION
                ):
                    if rel.source_id not in func_calls:
                        func_calls[rel.source_id] = set()
                    func_calls[rel.source_id].add(rel.target_id)

            # 检查调用有漏洞函数但自身没有漏洞标记的函数
            for func in functions:
                # 跳过已有漏洞的函数
                if func.id in vulnerable_funcs:
                    continue

                # 获取该函数调用的函数
                called_funcs = func_calls.get(func.id, set())

                # 计算调用的漏洞函数比例
                vuln_calls = called_funcs.intersection(vulnerable_funcs)

                if vuln_calls:
                    # 计算异常程度
                    vuln_ratio = len(vuln_calls) / len(called_funcs) if called_funcs else 0

                    if vuln_ratio >= 0.5:  # 如果调用的函数中有超过一半是有漏洞的
                        confidence = vuln_ratio

                        if confidence >= min_confidence:
                            # 获取漏洞函数名称
                            vuln_func_names = []
                            for vuln_func_id in vuln_calls:
                                vuln_func = self.graph_store.get_entity(vuln_func_id)
                                if vuln_func:
                                    vuln_func_names.append(f"'{vuln_func.name}'")

                            anomalies.append(
                                {
                                    "entity_id": func.id,
                                    "anomaly_type": "potential_vulnerability",
                                    "confidence": confidence,
                                    "description": f"函数 '{func.name}' 可能存在漏洞，因为它调用了以下有漏洞的函数: "
                                    + ", ".join(vuln_func_names),
                                }
                            )

        return anomalies

    def apply_inferred_relationships(
        self, inferred_relationships: List[Dict[str, Any]], min_confidence: float = 0.9
    ) -> int:
        """
        将推断的关系应用到知识图谱

        Args:
            inferred_relationships: 推断关系列表
            min_confidence: 最小置信度阈值

        Returns:
            应用的关系数量
        """
        applied_count = 0

        for rel_info in inferred_relationships:
            confidence = rel_info.get("confidence", 0.0)

            if confidence >= min_confidence:
                source_id = rel_info.get("source_id")
                target_id = rel_info.get("target_id")
                rel_type_str = rel_info.get("relationship_type")

                if not (source_id and target_id and rel_type_str):
                    continue

                # 确保实体存在
                source_entity = self.graph_store.get_entity(source_id)
                target_entity = self.graph_store.get_entity(target_id)

                if not (source_entity and target_entity):
                    continue

                # 创建关系
                try:
                    rel_id = self.graph_store.add_relationship(
                        source_id=source_id,
                        target_id=target_id,
                        relationship_type=rel_type_str,
                        properties={
                            "confidence": confidence,
                            "inferred": True,
                            "evidence": rel_info.get("evidence", ""),
                            "inference_time": self._get_current_time(),
                        },
                    )

                    applied_count += 1
                    logger.info(
                        f"应用推断关系: {source_entity.name} -> {target_entity.name} ({rel_type_str}), 置信度: {confidence:.2f}"
                    )

                except Exception as e:
                    logger.error(f"应用推断关系时出错: {e}")

        return applied_count

    def _get_current_time(self) -> str:
        """获取当前时间字符串"""
        from datetime import datetime

        return datetime.now().isoformat()
