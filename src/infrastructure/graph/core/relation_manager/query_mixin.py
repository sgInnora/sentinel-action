"""
查询操作Mixin

提供关系查询、路径查找和实体关系检索的功能。
"""

import logging
import time
from typing import Any, Dict, List, Optional


try:
    from neo4j import Transaction
except ImportError:

    class Transaction:
        pass


from ..relation_model import RelationModel, RelationType
from .models import RelationQuery, RelationStorage


logger = logging.getLogger(__name__)


class QueryMixin:
    """查询操作混入类"""

    # 以下属性由RelationManager提供
    storage_type: RelationStorage
    relations: dict
    source_index: dict
    target_index: dict
    type_index: dict
    lock: object
    graph_db: object
    performance_metrics: dict

    def query_relations(self, query: RelationQuery, use_cache: bool = True) -> List[RelationModel]:
        """
        查询关系

        Args:
            query: 查询条件
            use_cache: 是否使用缓存（默认为True）

        Returns:
            匹配的关系列表
        """
        # 记录开始时间
        start_time = time.time()

        try:
            # 生成查询缓存键
            cache_key = None
            if use_cache:
                cache_key = f"query:{hash(str(query.to_dict()))}"

                # 尝试从缓存中获取结果（如果有）
                if hasattr(self, "_query_cache") and cache_key in self._query_cache:
                    cached_result, cache_time = self._query_cache[cache_key]
                    # 检查缓存是否超过10秒（简单的缓存过期策略）
                    if time.time() - cache_time < 10.0:
                        return cached_result

            # 使用锁保护共享资源
            with self.lock:
                # 优先使用图数据库查询（如果可用）
                if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                    results = self._query_relations_in_graph_db(query)
                else:
                    # 否则使用内存查询
                    results = self._query_relations_in_memory(query)

                # 应用分页（如果指定）
                if query.offset is not None or query.limit is not None:
                    offset = query.offset or 0
                    if query.limit is not None:
                        results = results[offset : offset + query.limit]
                    else:
                        results = results[offset:]

                # 应用排序（如果指定）
                if query.order_by is not None:
                    reverse = query.order_direction.lower() == "desc"

                    # 支持基本排序字段
                    if query.order_by == "created_at":
                        results.sort(key=lambda r: r.created_at, reverse=reverse)
                    elif query.order_by == "updated_at":
                        results.sort(key=lambda r: r.updated_at, reverse=reverse)
                    elif query.order_by == "weight":
                        results.sort(key=lambda r: r.weight, reverse=reverse)
                    elif query.order_by == "confidence":
                        results.sort(key=lambda r: r.confidence, reverse=reverse)
                    # 支持自定义属性排序
                    elif "." in query.order_by and query.order_by.startswith("attr."):
                        attr_name = query.order_by.split(".", 1)[1]
                        results.sort(
                            key=lambda r: (
                                r.get_attribute(attr_name)
                                if r.get_attribute(attr_name) is not None
                                else ""
                            ),
                            reverse=reverse,
                        )

            # 缓存结果
            if use_cache and cache_key is not None:
                if not hasattr(self, "_query_cache"):
                    self._query_cache = {}
                self._query_cache[cache_key] = (results, time.time())

                # 如果缓存大小超过100项，移除最旧的项
                if len(self._query_cache) > 100:
                    oldest_key = min(
                        self._query_cache.keys(), key=lambda k: self._query_cache[k][1]
                    )
                    del self._query_cache[oldest_key]

            # 更新性能指标
            elapsed_time = time.time() - start_time
            self.performance_metrics["query_relation_count"] += 1
            self.performance_metrics["query_relation_time"] += elapsed_time

            return results

        except Exception as e:
            logger.error(f"查询关系时出错: {e}")
            return []

    def _query_relations_in_memory(self, query: RelationQuery) -> List[RelationModel]:
        """在内存中查询关系"""
        # 确定初始关系ID集合
        candidate_ids = set()

        # 如果指定了源实体ID
        if query.source_id is not None:
            if query.source_id in self.source_index:
                # 如果这是第一个条件，使用源实体索引
                if not candidate_ids:
                    candidate_ids = self.source_index[query.source_id].copy()
                # 否则取交集
                else:
                    candidate_ids &= self.source_index[query.source_id]
            else:
                # 如果源实体没有关系，返回空列表
                return []

        # 如果指定了目标实体ID
        if query.target_id is not None:
            if query.target_id in self.target_index:
                # 如果这是第一个条件，使用目标实体索引
                if not candidate_ids:
                    candidate_ids = self.target_index[query.target_id].copy()
                # 否则取交集
                else:
                    candidate_ids &= self.target_index[query.target_id]
            else:
                # 如果目标实体没有关系，返回空列表
                return []

        # 如果指定了关系类型
        if query.relation_types is not None:
            type_ids = set()
            for relation_type in query.relation_types:
                type_value = (
                    relation_type.value
                    if isinstance(relation_type, RelationType)
                    else relation_type
                )
                if type_value in self.type_index:
                    type_ids |= self.type_index[type_value]

            # 如果这是第一个条件，使用类型索引
            if not candidate_ids:
                candidate_ids = type_ids
            # 否则取交集
            else:
                candidate_ids &= type_ids

        # 如果没有指定任何索引条件，使用所有关系
        if not candidate_ids and not (query.source_id or query.target_id or query.relation_types):
            candidate_ids = set(self.relations.keys())

        # 根据其他条件进一步过滤
        result = []
        for relation_id in candidate_ids:
            relation = self.relations[relation_id]

            # 检查是否满足所有条件
            if not self._relation_matches_query(relation, query):
                continue

            result.append(relation)

        return result

    def _relation_matches_query(self, relation: RelationModel, query: RelationQuery) -> bool:
        """检查关系是否匹配查询条件"""
        # 检查最小置信度
        if query.min_confidence is not None and relation.confidence < query.min_confidence:
            return False

        # 检查最大置信度
        if query.max_confidence is not None and relation.confidence > query.max_confidence:
            return False

        # 检查最小权重
        if query.min_weight is not None and relation.weight < query.min_weight:
            return False

        # 检查最大权重
        if query.max_weight is not None and relation.weight > query.max_weight:
            return False

        # 检查是否有向
        if query.directed is not None and relation.directed != query.directed:
            return False

        # 检查来源
        if query.provenance is not None and relation.provenance != query.provenance:
            return False

        # 检查创建时间
        if query.created_after is not None and relation.created_at < query.created_after:
            return False

        if query.created_before is not None and relation.created_at > query.created_before:
            return False

        # 检查更新时间
        if query.updated_after is not None and relation.updated_at < query.updated_after:
            return False

        if query.updated_before is not None and relation.updated_at > query.updated_before:
            return False

        # 检查属性过滤条件
        for attr_name, attr_value in query.attribute_filters.items():
            relation_attr_value = relation.get_attribute(attr_name)

            # 如果属性不存在或值不匹配
            if relation_attr_value is None or relation_attr_value != attr_value:
                return False

        return True

    def _query_relations_in_graph_db(self, query: RelationQuery) -> List[RelationModel]:
        """在图数据库中查询关系"""
        if self.graph_db is None:
            return []

        try:
            # 构建Cypher查询
            cypher_match = "MATCH (source)-[r:RELATES]->(target)"
            cypher_where = []
            cypher_params = {}

            # 源实体ID
            if query.source_id is not None:
                cypher_where.append("source.id = $source_id")
                cypher_params["source_id"] = query.source_id

            # 目标实体ID
            if query.target_id is not None:
                cypher_where.append("target.id = $target_id")
                cypher_params["target_id"] = query.target_id

            # 关系ID
            if query.relation_types is not None:
                relation_type_values = [
                    rt.value if isinstance(rt, RelationType) else rt for rt in query.relation_types
                ]
                cypher_where.append("r.id IN $relation_types")
                cypher_params["relation_types"] = relation_type_values

            # 最小置信度
            if query.min_confidence is not None:
                cypher_where.append("r.confidence >= $min_confidence")
                cypher_params["min_confidence"] = query.min_confidence

            # 最大置信度
            if query.max_confidence is not None:
                cypher_where.append("r.confidence <= $max_confidence")
                cypher_params["max_confidence"] = query.max_confidence

            # 最小权重
            if query.min_weight is not None:
                cypher_where.append("r.weight >= $min_weight")
                cypher_params["min_weight"] = query.min_weight

            # 最大权重
            if query.max_weight is not None:
                cypher_where.append("r.weight <= $max_weight")
                cypher_params["max_weight"] = query.max_weight

            # 是否有向
            if query.directed is not None:
                cypher_where.append("r.directed = $directed")
                cypher_params["directed"] = query.directed

            # 来源
            if query.provenance is not None:
                cypher_where.append("r.provenance = $provenance")
                cypher_params["provenance"] = query.provenance

            # 创建时间
            if query.created_after is not None:
                cypher_where.append("r.created_at >= $created_after")
                cypher_params["created_after"] = query.created_after

            if query.created_before is not None:
                cypher_where.append("r.created_at <= $created_before")
                cypher_params["created_before"] = query.created_before

            # 更新时间
            if query.updated_after is not None:
                cypher_where.append("r.updated_at >= $updated_after")
                cypher_params["updated_after"] = query.updated_after

            if query.updated_before is not None:
                cypher_where.append("r.updated_at <= $updated_before")
                cypher_params["updated_before"] = query.updated_before

            # 属性过滤条件
            for i, (attr_name, attr_value) in enumerate(query.attribute_filters.items()):
                cypher_where.append(f"r.{attr_name} = $attr_value_{i}")
                cypher_params[f"attr_value_{i}"] = attr_value

            # 构建完整查询
            cypher_query = cypher_match
            if cypher_where:
                cypher_query += " WHERE " + " AND ".join(cypher_where)
            cypher_query += " RETURN r, source.id AS source_id, target.id AS target_id"

            # 执行查询
            with self.graph_db.session() as session:
                result = session.run(cypher_query, cypher_params)

                # 转换结果为关系对象
                relations = []
                for record in result:
                    relation_data = dict(record["r"])
                    relation_data["source_id"] = record["source_id"]
                    relation_data["target_id"] = record["target_id"]

                    try:
                        relation = RelationModel.from_dict(relation_data)
                        relations.append(relation)
                    except Exception as e:
                        logger.error(f"从图数据库结果创建关系时出错：{e}")

                return relations

        except Exception as e:
            logger.error(f"在图数据库中查询关系时出错：{e}")
            return []

    def get_entity_relations(
        self,
        entity_id: str,
        direction: str = "both",
        relation_types: Optional[List[RelationType]] = None,
    ) -> List[RelationModel]:
        """
        获取实体的关系

        Args:
            entity_id: 实体ID
            direction: 关系方向，"outgoing"（实体作为源）、"incoming"（实体作为目标）或"both"（两者）
            relation_types: 关系类型列表（可选）

        Returns:
            关系列表
        """
        query = RelationQuery()

        # 设置方向
        if direction == "outgoing":
            query.source_id = entity_id
        elif direction == "incoming":
            query.target_id = entity_id
        else:  # "both"
            # 需要两次查询
            outgoing_query = RelationQuery(source_id=entity_id, relation_types=relation_types)
            incoming_query = RelationQuery(target_id=entity_id, relation_types=relation_types)

            outgoing_relations = self._query_relations_in_memory(outgoing_query)
            incoming_relations = self._query_relations_in_memory(incoming_query)

            return outgoing_relations + incoming_relations

        # 设置关系类型
        query.relation_types = relation_types

        return self._query_relations_in_memory(query)

    def find_path(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 3,
        relation_types: Optional[List[RelationType]] = None,
    ) -> List[List[RelationModel]]:
        """
        查找两个实体之间的路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度
            relation_types: 关系类型列表

        Returns:
            路径列表，每个路径是一个关系序列
        """
        # 使用图数据库（如果可用）
        if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
            return self._find_path_in_graph_db(source_id, target_id, max_depth, relation_types)

        # 否则使用内存实现（BFS）
        return self._find_path_in_memory(source_id, target_id, max_depth, relation_types)

    def _find_path_in_memory(
        self,
        source_id: str,
        target_id: str,
        max_depth: int,
        relation_types: Optional[List[RelationType]] = None,
    ) -> List[List[RelationModel]]:
        """在内存中查找路径（使用BFS）"""
        if source_id == target_id:
            return [[]]  # 空路径

        # 转换关系类型为值
        relation_type_values = None
        if relation_types:
            relation_type_values = [
                rt.value if isinstance(rt, RelationType) else rt for rt in relation_types
            ]

        # 已访问实体
        visited = {source_id}

        # 队列：(当前实体ID，路径)
        queue = [(source_id, [])]

        # 结果路径
        paths = []

        while queue:
            current_id, path = queue.pop(0)

            # 如果达到最大深度，跳过
            if len(path) >= max_depth:
                continue

            # 获取当前实体的出向关系
            outgoing_relation_ids = self.source_index.get(current_id, set())

            for relation_id in outgoing_relation_ids:
                relation = self.relations[relation_id]

                # 检查关系类型
                if (
                    relation_type_values
                    and relation.relation_type.value not in relation_type_values
                ):
                    continue

                # 下一个实体
                next_id = relation.target_id

                # 检查是否到达目标
                if next_id == target_id:
                    paths.append(path + [relation])
                    continue

                # 如果已访问，跳过
                if next_id in visited:
                    continue

                # 标记为已访问
                visited.add(next_id)

                # 添加到队列
                queue.append((next_id, path + [relation]))

        return paths

    def _find_path_in_graph_db(
        self,
        source_id: str,
        target_id: str,
        max_depth: int,
        relation_types: Optional[List[RelationType]] = None,
    ) -> List[List[RelationModel]]:
        """在图数据库中查找路径"""
        if self.graph_db is None:
            return []

        try:
            # 构建Cypher查询
            cypher_query = """
            MATCH path = shortestPath((source {{id: $source_id}})-[*1..{max_depth}]->(target {{id: $target_id}}))
            RETURN [r IN relationships(path) | r] AS relations
            """

            params = {"source_id": source_id, "target_id": target_id}

            # 如果指定了关系类型，添加条件
            if relation_types:
                relation_type_values = [
                    rt.value if isinstance(rt, RelationType) else rt for rt in relation_types
                ]
                cypher_query = """
                MATCH path = shortestPath((source {{id: $source_id}})-[*1..{max_depth}]->(target {{id: $target_id}}))
                WHERE ALL(r IN relationships(path) WHERE r.relation_type IN $relation_types)
                RETURN [r IN relationships(path) | r] AS relations
                """
                params["relation_types"] = relation_type_values

            # 执行查询
            with self.graph_db.session() as session:
                result = session.run(cypher_query, params)

                # 转换结果为关系对象
                paths = []
                for record in result:
                    path = []
                    for relation_data in record["relations"]:
                        try:
                            relation = RelationModel.from_dict(dict(relation_data))
                            path.append(relation)
                        except Exception as e:
                            logger.error(f"从图数据库结果创建关系时出错：{e}")

                    if path:
                        paths.append(path)

                return paths

        except Exception as e:
            logger.error(f"在图数据库中查找路径时出错：{e}")
            return []
