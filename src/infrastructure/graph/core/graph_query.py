"""
图查询模块

提供高级图查询功能，包括路径查询、模式匹配和语义查询。
与关系管理器协同工作，提供全面的知识图谱查询能力。
"""

import json
import logging
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入实体和关系模型
from .entity_model import EntityModel, EntityType
from .relation_manager import RelationManager, RelationQuery
from .relation_model import RelationModel, RelationType
from .vector_storage import SearchResult, VectorStorageManager


# 配置日志
logger = logging.getLogger(__name__)


class GraphQuery:
    """
    图查询

    提供对知识图谱的高级查询功能，包括路径查询、模式匹配和语义查询。
    """

    def __init__(
        self,
        relation_manager: Optional[RelationManager] = None,
        vector_storage: Optional[VectorStorageManager] = None,
    ):
        """
        初始化图查询

        Args:
            relation_manager: 关系管理器（如果为None，则创建新实例）
            vector_storage: 向量存储管理器（如果为None，则创建新实例）
        """
        # 初始化管理器
        self.relation_manager = relation_manager or RelationManager()
        self.vector_storage = vector_storage or VectorStorageManager()

        logger.info("图查询模块初始化完成")

    def find_path(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 3,
        relation_types: Optional[List[Union[RelationType, str]]] = None,
    ) -> List[List[Dict[str, Any]]]:
        """
        查找两个实体之间的路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度
            relation_types: 关系类型列表

        Returns:
            路径列表，每个路径是一个关系字典的列表
        """
        try:
            # 转换关系类型
            rel_types = None
            if relation_types:
                rel_types = []
                for rt in relation_types:
                    if isinstance(rt, str):
                        try:
                            rel_types.append(RelationType(rt))
                        except ValueError:
                            logger.warning(f"无效的关系类型: {rt}")
                    else:
                        rel_types.append(rt)

            # 调用关系管理器查找路径
            path_relations = self.relation_manager.find_path(
                source_id, target_id, max_depth, rel_types
            )

            # 转换为字典格式
            paths = []
            for path in path_relations:
                path_dicts = [relation.to_dict() for relation in path]
                paths.append(path_dicts)

            logger.info(f"从 {source_id} 到 {target_id} 找到 {len(paths)} 条路径")
            return paths

        except Exception as e:
            logger.error(f"查找路径时出错: {e}")
            return []

    def get_neighbors(
        self,
        entity_id: str,
        direction: str = "both",
        relation_types: Optional[List[Union[RelationType, str]]] = None,
        max_results: int = 100,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        获取实体的邻居

        Args:
            entity_id: 实体ID
            direction: 关系方向，"outgoing"（实体作为源）、"incoming"（实体作为目标）或"both"（两者）
            relation_types: 关系类型列表
            max_results: 最大结果数量

        Returns:
            邻居信息，按关系方向分组
        """
        try:
            # 转换关系类型
            rel_types = None
            if relation_types:
                rel_types = []
                for rt in relation_types:
                    if isinstance(rt, str):
                        try:
                            rel_types.append(RelationType(rt))
                        except ValueError:
                            logger.warning(f"无效的关系类型: {rt}")
                    else:
                        rel_types.append(rt)

            # 调用关系管理器获取关系
            relations = self.relation_manager.get_entity_relations(entity_id, direction, rel_types)

            # 限制结果数量
            relations = relations[:max_results]

            # 按方向分组
            outgoing = []
            incoming = []

            for relation in relations:
                relation_dict = relation.to_dict()

                if relation.source_id == entity_id:
                    outgoing.append(relation_dict)
                else:
                    incoming.append(relation_dict)

            result = {
                "entity_id": entity_id,
                "total": len(relations),
                "outgoing": outgoing,
                "incoming": incoming,
            }

            logger.info(f"获取实体 {entity_id} 的邻居: {len(relations)} 个")
            return result

        except Exception as e:
            logger.error(f"获取邻居时出错: {e}")
            return {"entity_id": entity_id, "total": 0, "outgoing": [], "incoming": []}

    def match_pattern(
        self, pattern: Dict[str, Any], max_results: int = 100
    ) -> List[Dict[str, Any]]:
        """
        模式匹配查询

        Args:
            pattern: 查询模式，例如：
                {
                    "source": {"entity_type": "vulnerability"},
                    "relation": {"relation_type": "affects"},
                    "target": {"entity_type": "code_component"}
                }
            max_results: 最大结果数量

        Returns:
            匹配的子图列表
        """
        try:
            # 获取源和目标过滤条件
            source_filter = pattern.get("source", {})
            relation_filter = pattern.get("relation", {})
            target_filter = pattern.get("target", {})

            # 构建关系查询
            query = RelationQuery()

            # 添加关系类型条件
            if "relation_type" in relation_filter:
                rel_type = relation_filter["relation_type"]
                try:
                    if isinstance(rel_type, str):
                        rel_type = RelationType(rel_type)
                    query.relation_types = [rel_type]
                except ValueError:
                    logger.warning(f"无效的关系类型: {rel_type}")

            # 添加其他关系条件
            if "directed" in relation_filter:
                query.directed = relation_filter["directed"]

            if "min_confidence" in relation_filter:
                query.min_confidence = relation_filter["min_confidence"]

            if "max_confidence" in relation_filter:
                query.max_confidence = relation_filter["max_confidence"]

            if "min_weight" in relation_filter:
                query.min_weight = relation_filter["min_weight"]

            if "max_weight" in relation_filter:
                query.max_weight = relation_filter["max_weight"]

            if "provenance" in relation_filter:
                query.provenance = relation_filter["provenance"]

            # 添加属性过滤条件
            if "attributes" in relation_filter:
                query.attribute_filters = relation_filter["attributes"]

            # 查询关系
            relations = self.relation_manager.query_relations(query)

            # 过滤源和目标实体
            results = []
            count = 0

            for relation in relations:
                # 检查是否达到最大结果数
                if count >= max_results:
                    break

                # 获取源和目标实体
                source_id = relation.source_id
                target_id = relation.target_id

                # 检查源和目标实体是否匹配过滤条件
                # 注意：这里需要扩展，添加实体获取和检查逻辑

                # 添加到结果
                result = {
                    "relation": relation.to_dict(),
                    "source_id": source_id,
                    "target_id": target_id,
                }

                results.append(result)
                count += 1

            logger.info(f"模式匹配查询找到 {len(results)} 个结果")
            return results

        except Exception as e:
            logger.error(f"模式匹配查询时出错: {e}")
            return []

    def semantic_search(
        self,
        query: str,
        entity_types: Optional[List[Union[EntityType, str]]] = None,
        relation_types: Optional[List[Union[RelationType, str]]] = None,
        limit: int = 10,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        语义搜索

        Args:
            query: 查询文本
            entity_types: 实体类型列表
            relation_types: 关系类型列表
            limit: 结果数量

        Returns:
            匹配的实体和关系
        """
        try:
            # 检查向量存储是否可用
            if not self.vector_storage.is_available():
                logger.warning("向量存储不可用，无法执行语义搜索")
                return {"entities": [], "relations": []}

            # 构建过滤条件
            entity_filter = None
            if entity_types:
                entity_type_values = []
                for et in entity_types:
                    if isinstance(et, str):
                        entity_type_values.append(et)
                    else:
                        entity_type_values.append(et.value)

                entity_filter = {"entity_type": {"$in": entity_type_values}}

            # 执行语义搜索
            entity_results = self.vector_storage.search(
                query=query, filter=entity_filter, n_results=limit
            )

            # 转换实体结果
            entities = []
            for result in entity_results:
                entity_dict = {"id": result.id, "score": result.score, "metadata": result.metadata}

                if result.content:
                    entity_dict["content"] = result.content

                entities.append(entity_dict)

            # 实现关系的语义搜索
            # 对每个找到的实体，查询其关联的关系
            relations = []

            # 限制查询深度，最多到5层
            max_depth = min(2, 5)  # 默认深度2，最大不超过5

            for entity in entities:
                try:
                    entity_id = entity.get("id")
                    if not entity_id:
                        continue

                    # 查询该实体的关联关系
                    entity_relations = self.relation_manager.get_entity_relations(
                        entity_id,
                        direction="both",
                        relation_types=relation_types if relation_types else None,
                    )

                    # 限制关系结果数量
                    entity_relations = entity_relations[:limit]

                    for relation in entity_relations:
                        try:
                            # 构建关系结果格式
                            relation_dict = {
                                "source": relation.source_id,
                                "target": relation.target_id,
                                "type": relation.relation_type.value,
                                "score": 0.9,  # 基于匹配实体的关系，给予较高分数
                                "properties": {
                                    "confidence": (
                                        relation.confidence
                                        if hasattr(relation, "confidence")
                                        else 0.8
                                    ),
                                    "weight": (
                                        relation.weight if hasattr(relation, "weight") else 1.0
                                    ),
                                    "provenance": (
                                        relation.provenance
                                        if hasattr(relation, "provenance")
                                        else None
                                    ),
                                },
                            }

                            relations.append(relation_dict)
                        except Exception as e:
                            logger.warning(f"处理关系时出错: {e}, 跳过此关系")
                            continue

                except Exception as e:
                    logger.warning(f"获取实体 {entity_id} 的关系时出错: {e}")
                    continue

            result = {"entities": entities, "relations": relations}

            logger.info(f"语义搜索 '{query}' 找到 {len(entities)} 个实体和 {len(relations)} 个关系")
            return result

        except Exception as e:
            logger.error(f"语义搜索时出错: {e}")
            return {"entities": [], "relations": []}

    def explore_subgraph(
        self, center_id: str, max_depth: int = 2, max_nodes: int = 50
    ) -> Dict[str, Any]:
        """
        探索子图

        从中心实体出发，探索周围的实体和关系，构建子图。

        Args:
            center_id: 中心实体ID
            max_depth: 最大深度
            max_nodes: 最大节点数

        Returns:
            子图信息
        """
        try:
            # 初始化结果
            nodes = {}  # ID -> 节点信息
            edges = {}  # ID -> 边信息

            # 待访问队列：(实体ID，当前深度)
            queue = [(center_id, 0)]

            # 已访问集合
            visited = {center_id}

            # BFS遍历
            while queue and len(nodes) < max_nodes:
                current_id, depth = queue.pop(0)

                # 添加当前节点
                # 注意：这里需要扩展，添加实体获取逻辑
                nodes[current_id] = {"id": current_id, "depth": depth}

                # 如果达到最大深度，不再继续
                if depth >= max_depth:
                    continue

                # 获取相邻关系
                relations = self.relation_manager.get_entity_relations(current_id, direction="both")

                for relation in relations:
                    # 添加关系
                    relation_id = relation.id
                    edges[relation_id] = relation.to_dict()

                    # 确定下一个实体
                    next_id = (
                        relation.target_id
                        if relation.source_id == current_id
                        else relation.source_id
                    )

                    # 如果已访问，跳过
                    if next_id in visited:
                        continue

                    # 如果节点数超过限制，停止
                    if len(nodes) >= max_nodes:
                        break

                    # 添加到队列
                    queue.append((next_id, depth + 1))
                    visited.add(next_id)

            result = {
                "center_id": center_id,
                "nodes": list(nodes.values()),
                "edges": list(edges.values()),
                "total_nodes": len(nodes),
                "total_edges": len(edges),
            }

            logger.info(
                f"探索子图 (中心: {center_id}, 深度: {max_depth}) 找到 {len(nodes)} 个节点和 {len(edges)} 条边"
            )
            return result

        except Exception as e:
            logger.error(f"探索子图时出错: {e}")
            return {
                "center_id": center_id,
                "nodes": [],
                "edges": [],
                "total_nodes": 0,
                "total_edges": 0,
            }

    def find_entity_connections(self, entity_ids: List[str], max_depth: int = 2) -> Dict[str, Any]:
        """
        查找多个实体之间的连接

        Args:
            entity_ids: 实体ID列表
            max_depth: 最大深度

        Returns:
            连接信息
        """
        try:
            if len(entity_ids) < 2:
                logger.warning("需要至少两个实体来查找连接")
                return {"connections": [], "total": 0}

            # 初始化结果
            connections = []

            # 查找每对实体之间的路径
            for i in range(len(entity_ids)):
                for j in range(i + 1, len(entity_ids)):
                    source_id = entity_ids[i]
                    target_id = entity_ids[j]

                    # 查找路径
                    paths = self.find_path(source_id, target_id, max_depth)

                    # 添加到结果
                    if paths:
                        connection = {
                            "source_id": source_id,
                            "target_id": target_id,
                            "paths": paths,
                            "path_count": len(paths),
                        }
                        connections.append(connection)

            result = {"connections": connections, "total": len(connections)}

            logger.info(f"找到 {len(entity_ids)} 个实体之间的 {len(connections)} 个连接")
            return result

        except Exception as e:
            logger.error(f"查找实体连接时出错: {e}")
            return {"connections": [], "total": 0}

    def related_entities(
        self,
        entity_id: str,
        relation_type: Optional[Union[RelationType, str]] = None,
        entity_type: Optional[Union[EntityType, str]] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """
        查找与指定实体相关的实体

        Args:
            entity_id: 实体ID
            relation_type: 关系类型
            entity_type: 实体类型
            limit: 结果数量限制

        Returns:
            相关实体列表
        """
        try:
            # 转换关系类型
            rel_types = None
            if relation_type:
                if isinstance(relation_type, str):
                    try:
                        rel_types = [RelationType(relation_type)]
                    except ValueError:
                        logger.warning(f"无效的关系类型: {relation_type}")
                else:
                    rel_types = [relation_type]

            # 获取关系
            relations = self.relation_manager.get_entity_relations(
                entity_id, direction="both", relation_types=rel_types
            )

            # 限制结果数量
            relations = relations[:limit]

            # 收集相关实体
            related = []

            for relation in relations:
                # 确定相关实体ID
                related_id = (
                    relation.target_id if relation.source_id == entity_id else relation.source_id
                )

                # 获取关系类型和方向
                rel_type = relation.relation_type.value
                direction = "outgoing" if relation.source_id == entity_id else "incoming"

                # 添加到结果
                # 注意：这里需要扩展，添加实体类型检查
                item = {
                    "entity_id": related_id,
                    "relation": relation.to_dict(),
                    "relation_type": rel_type,
                    "direction": direction,
                }

                related.append(item)

            logger.info(f"找到与实体 {entity_id} 相关的 {len(related)} 个实体")
            return related

        except Exception as e:
            logger.error(f"查找相关实体时出错: {e}")
            return []

    def get_common_neighbors(
        self,
        entity_ids: List[str],
        relation_types: Optional[List[Union[RelationType, str]]] = None,
        min_connections: int = 1,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        获取多个实体的共同邻居

        Args:
            entity_ids: 实体ID列表
            relation_types: 关系类型列表
            min_connections: 最小连接数（与多少个输入实体有连接）

        Returns:
            共同邻居信息
        """
        try:
            if not entity_ids:
                logger.warning("实体ID列表为空")
                return {"common_neighbors": []}

            # 转换关系类型
            rel_types = None
            if relation_types:
                rel_types = []
                for rt in relation_types:
                    if isinstance(rt, str):
                        try:
                            rel_types.append(RelationType(rt))
                        except ValueError:
                            logger.warning(f"无效的关系类型: {rt}")
                    else:
                        rel_types.append(rt)

            # 获取每个实体的邻居
            neighbor_sets = {}  # 实体ID -> 邻居ID集合
            neighbor_relations = {}  # 邻居ID -> 与它连接的输入实体ID列表

            for entity_id in entity_ids:
                # 获取关系
                relations = self.relation_manager.get_entity_relations(
                    entity_id, direction="both", relation_types=rel_types
                )

                # 收集邻居
                neighbors = set()

                for relation in relations:
                    # 确定邻居ID
                    neighbor_id = (
                        relation.target_id
                        if relation.source_id == entity_id
                        else relation.source_id
                    )

                    # 添加到邻居集合
                    neighbors.add(neighbor_id)

                    # 添加到邻居关系
                    if neighbor_id not in neighbor_relations:
                        neighbor_relations[neighbor_id] = []
                    neighbor_relations[neighbor_id].append(entity_id)

                # 存储邻居集合
                neighbor_sets[entity_id] = neighbors

            # 找出共同邻居
            common_neighbors = []

            for neighbor_id, connected_entities in neighbor_relations.items():
                # 检查连接数是否达到最小要求
                if len(connected_entities) >= min_connections:
                    # 添加到结果
                    neighbor_info = {
                        "id": neighbor_id,
                        "connected_entities": connected_entities,
                        "connection_count": len(connected_entities),
                    }

                    common_neighbors.append(neighbor_info)

            # 按连接数排序
            common_neighbors.sort(key=lambda x: x["connection_count"], reverse=True)

            result = {"common_neighbors": common_neighbors, "total": len(common_neighbors)}

            logger.info(f"找到 {len(entity_ids)} 个实体的 {len(common_neighbors)} 个共同邻居")
            return result

        except Exception as e:
            logger.error(f"获取共同邻居时出错: {e}")
            return {"common_neighbors": [], "total": 0}

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取图统计信息

        Returns:
            统计信息
        """
        try:
            # 获取关系数量
            relation_count = self.relation_manager.get_relation_count()

            # 获取关系类型分布
            type_distribution = {}

            for type_value, relation_ids in self.relation_manager.type_index.items():
                type_distribution[type_value] = len(relation_ids)

            # 计算连通性统计
            # 这里简化处理，只统计源和目标实体数量
            source_entities = len(self.relation_manager.source_index)
            target_entities = len(self.relation_manager.target_index)

            # 组合结果
            result = {
                "relation_count": relation_count,
                "entity_count": {
                    "source_entities": source_entities,
                    "target_entities": target_entities,
                },
                "relation_type_distribution": type_distribution,
            }

            return result

        except Exception as e:
            logger.error(f"获取图统计信息时出错: {e}")
            return {"error": str(e)}

    def close(self) -> None:
        """关闭图查询"""
        # 关闭关系管理器
        if hasattr(self.relation_manager, "close"):
            self.relation_manager.close()

        logger.info("图查询模块已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建图查询
    query = GraphQuery()

    # 查找路径
    paths = query.find_path("entity1", "entity2", max_depth=3)
    print(f"找到 {len(paths)} 条路径")

    # 获取邻居
    neighbors = query.get_neighbors("entity1")
    print(f"找到 {neighbors['total']} 个邻居")

    # 关闭
    query.close()
