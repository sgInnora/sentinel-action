"""
知识图谱查询API模块
----------------

提供高级知识图谱查询API，支持实体检索、关系查询、语义搜索、路径查询等功能。
设计为同时支持REST API和Python API模式，可灵活集成到各种应用场景。
"""

import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from datetime import datetime
from enum import Enum, StrEnum
from functools import lru_cache
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入知识图谱组件
from .entity_model import Entity, EntityType, Relationship
from .entity_model import RelationshipType as RelationType
from .graph_query import KnowledgeGraphQuery as GraphQuery
from .vector_integration.vector_db_integration import VectorDBIntegration


# 配置日志
logger = logging.getLogger(__name__)


# 枚举类型定义
class QueryMode(StrEnum):
    """查询模式枚举"""

    EXACT = "exact"  # 精确匹配
    CONTAINS = "contains"  # 包含匹配
    REGEX = "regex"  # 正则表达式匹配
    SEMANTIC = "semantic"  # 语义匹配
    HYBRID = "hybrid"  # 混合匹配（语义+关键词）


class SortOrder(StrEnum):
    """排序顺序枚举"""

    ASC = "asc"  # 升序
    DESC = "desc"  # 降序


class RelationDirection(StrEnum):
    """关系方向枚举"""

    OUTGOING = "outgoing"  # 出方向
    INCOMING = "incoming"  # 入方向
    BOTH = "both"  # 双向


# 查询结果类
class QueryResult:
    """查询结果类"""

    def __init__(
        self,
        data: Any,
        query_time: float = 0.0,
        total_count: int = 0,
        page: int = 1,
        page_size: int = 100,
        total_pages: int = 1,
        query_info: Dict[str, Any] = None,
    ):
        """
        初始化查询结果

        Args:
            data: 查询结果数据
            query_time: 查询耗时（秒）
            total_count: 总结果数
            page: 当前页码
            page_size: 每页大小
            total_pages: 总页数
            query_info: 查询信息
        """
        self.data = data
        self.query_time = query_time
        self.total_count = total_count
        self.page = page
        self.page_size = page_size
        self.total_pages = total_pages
        self.query_info = query_info or {}
        self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        result = {
            "data": self._convert_data_to_dict(self.data),
            "metadata": {
                "query_time_ms": round(self.query_time * 1000, 2),
                "total_count": self.total_count,
                "page": self.page,
                "page_size": self.page_size,
                "total_pages": self.total_pages,
                "timestamp": self.timestamp,
            },
        }

        if self.query_info:
            result["metadata"]["query_info"] = self.query_info

        return result

    def _convert_data_to_dict(self, data: Any) -> Any:
        """
        将数据转换为可序列化的字典表示

        Args:
            data: 数据

        Returns:
            可序列化的数据
        """
        if isinstance(data, list):
            return [self._convert_data_to_dict(item) for item in data]
        if isinstance(data, dict):
            return {k: self._convert_data_to_dict(v) for k, v in data.items()}
        if hasattr(data, "to_dict") and callable(data.to_dict):
            return data.to_dict()
        if isinstance(data, tuple) and len(data) == 2:
            # 处理(实体/关系, 分数)形式的元组
            item, score = data
            if hasattr(item, "to_dict") and callable(item.to_dict):
                item_dict = item.to_dict()
                item_dict["_score"] = score
                return item_dict
            return {"item": item, "score": score}
        return data


class KnowledgeGraphQueryAPI:
    """知识图谱查询API"""

    def __init__(
        self,
        graph_query: GraphQuery,
        vector_db_integration: Optional[VectorDBIntegration] = None,
        cache_size: int = 128,
    ):
        """
        初始化知识图谱查询API

        Args:
            graph_query: 图查询
            vector_db_integration: 向量数据库集成
            cache_size: 缓存大小
        """
        self.graph_query = graph_query
        self.vector_db_integration = vector_db_integration
        self.cache_size = cache_size

        # 初始化统计信息
        self.stats = {
            "total_queries": 0,
            "query_types": {},
            "avg_query_time": 0.0,
            "cache_hits": 0,
            "cache_misses": 0,
            "started_at": datetime.now().isoformat(),
        }

        # 初始化缓存和锁
        self._cache = {}
        self._stats_lock = threading.Lock()

        logger.info("知识图谱查询API已初始化")

    def _update_stats(self, query_type: str, query_time: float, is_cache_hit: bool = False) -> None:
        """
        更新统计信息

        Args:
            query_type: 查询类型
            query_time: 查询时间
            is_cache_hit: 是否缓存命中
        """
        with self._stats_lock:
            self.stats["total_queries"] += 1
            self.stats["query_types"][query_type] = self.stats["query_types"].get(query_type, 0) + 1

            # 更新平均查询时间
            prev_avg = self.stats["avg_query_time"]
            prev_count = self.stats["total_queries"] - 1

            if prev_count > 0:
                self.stats["avg_query_time"] = (prev_avg * prev_count + query_time) / self.stats[
                    "total_queries"
                ]
            else:
                self.stats["avg_query_time"] = query_time

            # 更新缓存命中率
            if is_cache_hit:
                self.stats["cache_hits"] += 1
            else:
                self.stats["cache_misses"] += 1

    def _get_from_cache(self, cache_key: str) -> Optional[QueryResult]:
        """
        从缓存获取查询结果

        Args:
            cache_key: 缓存键

        Returns:
            查询结果或None
        """
        # 检查缓存
        if cache_key in self._cache:
            return self._cache[cache_key]

        return None

    def _add_to_cache(self, cache_key: str, result: QueryResult) -> None:
        """
        添加查询结果到缓存

        Args:
            cache_key: 缓存键
            result: 查询结果
        """
        # 如果缓存已满，删除最旧的项
        if len(self._cache) >= self.cache_size:
            oldest_key = next(iter(self._cache))
            del self._cache[oldest_key]

        # 添加到缓存
        self._cache[cache_key] = result

    def _create_cache_key(self, method: str, params: Dict[str, Any]) -> str:
        """
        创建缓存键

        Args:
            method: 方法名
            params: 参数字典

        Returns:
            缓存键
        """
        # 创建包含方法和参数的字典
        key_dict = {"method": method, "params": params}

        # 转换为JSON字符串
        return json.dumps(key_dict, sort_keys=True)

    def get_entity(self, entity_id: str, use_cache: bool = True) -> QueryResult:
        """
        获取实体

        Args:
            entity_id: 实体ID
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "get_entity"

        # 创建缓存键
        cache_key = self._create_cache_key(query_type, {"entity_id": entity_id})

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 查询实体
            entities = self.graph_query.graph_store.find_entities(id=entity_id)

            if entities:
                result = QueryResult(
                    data=entities[0],
                    query_time=time.time() - start_time,
                    total_count=1,
                    query_info={"entity_id": entity_id},
                )
            else:
                result = QueryResult(
                    data=None,
                    query_time=time.time() - start_time,
                    total_count=0,
                    query_info={"entity_id": entity_id},
                )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"获取实体时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data=None,
                query_time=time.time() - start_time,
                total_count=0,
                query_info={"entity_id": entity_id, "error": str(e)},
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def find_entities(
        self,
        filters: Dict[str, Any] = None,
        sort_by: str = "name",
        sort_order: SortOrder = SortOrder.ASC,
        page: int = 1,
        page_size: int = 100,
        use_cache: bool = True,
    ) -> QueryResult:
        """
        查找实体

        Args:
            filters: 过滤条件
            sort_by: 排序字段
            sort_order: 排序顺序
            page: 页码
            page_size: 每页大小
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "find_entities"

        # 创建缓存键
        cache_params = {
            "filters": filters,
            "sort_by": sort_by,
            "sort_order": sort_order.value,
            "page": page,
            "page_size": page_size,
        }
        cache_key = self._create_cache_key(query_type, cache_params)

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 准备查询参数
            kwargs = filters or {}

            # 查询实体
            all_entities = self.graph_query.graph_store.find_entities(**kwargs)

            # 记录总数
            total_count = len(all_entities)
            total_pages = (total_count + page_size - 1) // page_size if total_count > 0 else 1

            # 排序
            if sort_by == "name":
                all_entities.sort(key=lambda e: e.name, reverse=(sort_order == SortOrder.DESC))
            elif sort_by == "created_at":
                all_entities.sort(
                    key=lambda e: e.created_at, reverse=(sort_order == SortOrder.DESC)
                )

            # 分页
            start_idx = (page - 1) * page_size
            end_idx = start_idx + page_size
            entities = all_entities[start_idx:end_idx]

            # 创建查询结果
            result = QueryResult(
                data=entities,
                query_time=time.time() - start_time,
                total_count=total_count,
                page=page,
                page_size=page_size,
                total_pages=total_pages,
                query_info={"filters": filters, "sort_by": sort_by, "sort_order": sort_order.value},
            )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"查找实体时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data=[],
                query_time=time.time() - start_time,
                total_count=0,
                page=page,
                page_size=page_size,
                total_pages=0,
                query_info={
                    "filters": filters,
                    "sort_by": sort_by,
                    "sort_order": sort_order.value,
                    "error": str(e),
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def get_relationship(self, relationship_id: str, use_cache: bool = True) -> QueryResult:
        """
        获取关系

        Args:
            relationship_id: 关系ID
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "get_relationship"

        # 创建缓存键
        cache_key = self._create_cache_key(query_type, {"relationship_id": relationship_id})

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 查询关系
            relationships = self.graph_query.graph_store.find_relationships(id=relationship_id)

            if relationships:
                result = QueryResult(
                    data=relationships[0],
                    query_time=time.time() - start_time,
                    total_count=1,
                    query_info={"relationship_id": relationship_id},
                )
            else:
                result = QueryResult(
                    data=None,
                    query_time=time.time() - start_time,
                    total_count=0,
                    query_info={"relationship_id": relationship_id},
                )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"获取关系时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data=None,
                query_time=time.time() - start_time,
                total_count=0,
                query_info={"relationship_id": relationship_id, "error": str(e)},
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def find_relationships(
        self,
        filters: Dict[str, Any] = None,
        sort_by: str = "created_at",
        sort_order: SortOrder = SortOrder.DESC,
        page: int = 1,
        page_size: int = 100,
        use_cache: bool = True,
    ) -> QueryResult:
        """
        查找关系

        Args:
            filters: 过滤条件
            sort_by: 排序字段
            sort_order: 排序顺序
            page: 页码
            page_size: 每页大小
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "find_relationships"

        # 创建缓存键
        cache_params = {
            "filters": filters,
            "sort_by": sort_by,
            "sort_order": sort_order.value,
            "page": page,
            "page_size": page_size,
        }
        cache_key = self._create_cache_key(query_type, cache_params)

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 准备查询参数
            kwargs = filters or {}

            # 查询关系
            all_relationships = self.graph_query.graph_store.find_relationships(**kwargs)

            # 记录总数
            total_count = len(all_relationships)
            total_pages = (total_count + page_size - 1) // page_size if total_count > 0 else 1

            # 排序
            if sort_by == "created_at":
                all_relationships.sort(
                    key=lambda r: r.created_at, reverse=(sort_order == SortOrder.DESC)
                )
            elif sort_by == "relationship_type":
                all_relationships.sort(
                    key=lambda r: r.relationship_type.value, reverse=(sort_order == SortOrder.DESC)
                )

            # 分页
            start_idx = (page - 1) * page_size
            end_idx = start_idx + page_size
            relationships = all_relationships[start_idx:end_idx]

            # 创建查询结果
            result = QueryResult(
                data=relationships,
                query_time=time.time() - start_time,
                total_count=total_count,
                page=page,
                page_size=page_size,
                total_pages=total_pages,
                query_info={"filters": filters, "sort_by": sort_by, "sort_order": sort_order.value},
            )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"查找关系时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data=[],
                query_time=time.time() - start_time,
                total_count=0,
                page=page,
                page_size=page_size,
                total_pages=0,
                query_info={
                    "filters": filters,
                    "sort_by": sort_by,
                    "sort_order": sort_order.value,
                    "error": str(e),
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def get_entity_neighborhood(
        self,
        entity_id: str,
        depth: int = 1,
        relation_types: List[Union[RelationType, str]] = None,
        direction: RelationDirection = RelationDirection.BOTH,
        use_cache: bool = True,
    ) -> QueryResult:
        """
        获取实体邻域

        Args:
            entity_id: 实体ID
            depth: 深度
            relation_types: 关系类型列表
            direction: 关系方向
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "get_entity_neighborhood"

        # 将关系类型转换为统一格式
        rel_types = None
        if relation_types:
            rel_types = []
            for rt in relation_types:
                if isinstance(rt, str):
                    try:
                        rel_types.append(RelationType(rt))
                    except ValueError:
                        logger.warning(f"无效的关系类型: {rt}")
                        continue
                else:
                    rel_types.append(rt)

        # 创建缓存键
        cache_params = {
            "entity_id": entity_id,
            "depth": depth,
            "relation_types": [rt.value for rt in rel_types] if rel_types else None,
            "direction": direction.value,
        }
        cache_key = self._create_cache_key(query_type, cache_params)

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 获取实体邻域
            neighborhood = self.graph_query.explore_subgraph(entity_id, depth)

            # 按需过滤关系类型和方向
            if rel_types or direction != RelationDirection.BOTH:
                filtered_edges = []

                for edge in neighborhood.get("edges", []):
                    # 检查关系类型
                    if rel_types and edge.get("type") not in [rt.value for rt in rel_types]:
                        continue

                    # 检查方向
                    if direction == RelationDirection.OUTGOING and edge.get("source") != entity_id:
                        continue

                    if direction == RelationDirection.INCOMING and edge.get("target") != entity_id:
                        continue

                    filtered_edges.append(edge)

                # 更新边
                neighborhood["edges"] = filtered_edges

                # 根据边更新节点
                node_ids = {edge.get("source") for edge in filtered_edges}
                node_ids.update({edge.get("target") for edge in filtered_edges})
                node_ids.add(entity_id)  # 确保中心节点被包含

                filtered_nodes = [
                    node for node in neighborhood.get("nodes", []) if node.get("id") in node_ids
                ]
                neighborhood["nodes"] = filtered_nodes

                # 更新计数
                neighborhood["total_nodes"] = len(filtered_nodes)
                neighborhood["total_edges"] = len(filtered_edges)

            # 创建查询结果
            result = QueryResult(
                data=neighborhood,
                query_time=time.time() - start_time,
                total_count=1,
                query_info={
                    "entity_id": entity_id,
                    "depth": depth,
                    "relation_types": [rt.value for rt in rel_types] if rel_types else None,
                    "direction": direction.value,
                },
            )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"获取实体邻域时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data={"nodes": [], "edges": [], "total_nodes": 0, "total_edges": 0},
                query_time=time.time() - start_time,
                total_count=0,
                query_info={
                    "entity_id": entity_id,
                    "depth": depth,
                    "relation_types": [rt.value for rt in rel_types] if rel_types else None,
                    "direction": direction.value,
                    "error": str(e),
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def find_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 3,
        relation_types: List[Union[RelationType, str]] = None,
        use_cache: bool = True,
    ) -> QueryResult:
        """
        查找路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度
            relation_types: 关系类型列表
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "find_paths"

        # 将关系类型转换为统一格式
        rel_types = None
        if relation_types:
            rel_types = []
            for rt in relation_types:
                if isinstance(rt, str):
                    try:
                        rel_types.append(RelationType(rt))
                    except ValueError:
                        logger.warning(f"无效的关系类型: {rt}")
                        continue
                else:
                    rel_types.append(rt)

        # 创建缓存键
        cache_params = {
            "source_id": source_id,
            "target_id": target_id,
            "max_depth": max_depth,
            "relation_types": [rt.value for rt in rel_types] if rel_types else None,
        }
        cache_key = self._create_cache_key(query_type, cache_params)

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 查找路径
            paths = self.graph_query.find_path(source_id, target_id, max_depth, rel_types)

            # 创建查询结果
            result = QueryResult(
                data=paths,
                query_time=time.time() - start_time,
                total_count=len(paths),
                query_info={
                    "source_id": source_id,
                    "target_id": target_id,
                    "max_depth": max_depth,
                    "relation_types": [rt.value for rt in rel_types] if rel_types else None,
                },
            )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"查找路径时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data=[],
                query_time=time.time() - start_time,
                total_count=0,
                query_info={
                    "source_id": source_id,
                    "target_id": target_id,
                    "max_depth": max_depth,
                    "relation_types": [rt.value for rt in rel_types] if rel_types else None,
                    "error": str(e),
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def semantic_search(
        self,
        query: str,
        entity_types: List[Union[EntityType, str]] = None,
        limit: int = 10,
        use_cache: bool = True,
    ) -> QueryResult:
        """
        语义搜索

        Args:
            query: 查询字符串
            entity_types: 实体类型列表
            limit: 结果数量限制
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "semantic_search"

        # 确保向量数据库集成可用
        if not self.vector_db_integration:
            error_msg = "向量数据库集成不可用，无法执行语义搜索"
            logger.error(error_msg)

            # 创建错误结果
            result = QueryResult(
                data=[],
                query_time=time.time() - start_time,
                total_count=0,
                query_info={
                    "query": query,
                    "entity_types": (
                        [et.value if isinstance(et, EntityType) else et for et in entity_types]
                        if entity_types
                        else None
                    ),
                    "limit": limit,
                    "error": error_msg,
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        # 将实体类型转换为统一格式
        entity_type_list = None
        if entity_types:
            entity_type_list = []
            for et in entity_types:
                if isinstance(et, str):
                    try:
                        entity_type_list.append(EntityType(et))
                    except ValueError:
                        logger.warning(f"无效的实体类型: {et}")
                        continue
                else:
                    entity_type_list.append(et)

        # 创建缓存键
        cache_params = {
            "query": query,
            "entity_types": [et.value for et in entity_type_list] if entity_type_list else None,
            "limit": limit,
        }
        cache_key = self._create_cache_key(query_type, cache_params)

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 执行语义搜索
            similar_entities = self.vector_db_integration.semantic_search(
                query, entity_type_list, limit
            )

            # 创建查询结果
            result = QueryResult(
                data=similar_entities,
                query_time=time.time() - start_time,
                total_count=len(similar_entities),
                query_info={
                    "query": query,
                    "entity_types": (
                        [et.value for et in entity_type_list] if entity_type_list else None
                    ),
                    "limit": limit,
                },
            )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"语义搜索时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data=[],
                query_time=time.time() - start_time,
                total_count=0,
                query_info={
                    "query": query,
                    "entity_types": (
                        [et.value for et in entity_type_list] if entity_type_list else None
                    ),
                    "limit": limit,
                    "error": str(e),
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def hybrid_search(
        self,
        query: str,
        keyword_filters: Dict[str, Any] = None,
        entity_types: List[Union[EntityType, str]] = None,
        limit: int = 10,
        use_cache: bool = True,
    ) -> QueryResult:
        """
        混合搜索（语义搜索+关键词过滤）

        Args:
            query: 查询字符串
            keyword_filters: 关键词过滤条件
            entity_types: 实体类型列表
            limit: 结果数量限制
            use_cache: 是否使用缓存

        Returns:
            查询结果
        """
        start_time = time.time()
        query_type = "hybrid_search"

        # 确保向量数据库集成可用
        if not self.vector_db_integration:
            error_msg = "向量数据库集成不可用，无法执行混合搜索"
            logger.error(error_msg)

            # 创建错误结果
            result = QueryResult(
                data=[],
                query_time=time.time() - start_time,
                total_count=0,
                query_info={
                    "query": query,
                    "keyword_filters": keyword_filters,
                    "entity_types": (
                        [et.value if isinstance(et, EntityType) else et for et in entity_types]
                        if entity_types
                        else None
                    ),
                    "limit": limit,
                    "error": error_msg,
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        # 将实体类型转换为统一格式
        entity_type_list = None
        if entity_types:
            entity_type_list = []
            for et in entity_types:
                if isinstance(et, str):
                    try:
                        entity_type_list.append(EntityType(et))
                    except ValueError:
                        logger.warning(f"无效的实体类型: {et}")
                        continue
                else:
                    entity_type_list.append(et)

        # 创建缓存键
        cache_params = {
            "query": query,
            "keyword_filters": keyword_filters,
            "entity_types": [et.value for et in entity_type_list] if entity_type_list else None,
            "limit": limit,
        }
        cache_key = self._create_cache_key(query_type, cache_params)

        # 检查缓存
        if use_cache:
            cached_result = self._get_from_cache(cache_key)
            if cached_result:
                self._update_stats(query_type, 0.0, True)
                return cached_result

        try:
            # 执行混合搜索
            search_results = self.vector_db_integration.hybrid_search(
                query, keyword_filters, entity_type_list, limit
            )

            # 创建查询结果
            result = QueryResult(
                data=search_results,
                query_time=time.time() - start_time,
                total_count=len(search_results),
                query_info={
                    "query": query,
                    "keyword_filters": keyword_filters,
                    "entity_types": (
                        [et.value for et in entity_type_list] if entity_type_list else None
                    ),
                    "limit": limit,
                },
            )

            # 添加到缓存
            if use_cache:
                self._add_to_cache(cache_key, result)

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

        except Exception as e:
            logger.error(f"混合搜索时出错: {e}")

            # 创建错误结果
            result = QueryResult(
                data=[],
                query_time=time.time() - start_time,
                total_count=0,
                query_info={
                    "query": query,
                    "keyword_filters": keyword_filters,
                    "entity_types": (
                        [et.value for et in entity_type_list] if entity_type_list else None
                    ),
                    "limit": limit,
                    "error": str(e),
                },
            )

            # 更新统计信息
            self._update_stats(query_type, result.query_time)

            return result

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        # 计算缓存命中率
        cache_hits = self.stats["cache_hits"]
        cache_misses = self.stats["cache_misses"]
        total_queries = cache_hits + cache_misses

        cache_hit_ratio = cache_hits / total_queries if total_queries > 0 else 0

        # 准备统计信息
        stats = {
            "total_queries": self.stats["total_queries"],
            "query_types": self.stats["query_types"],
            "avg_query_time_ms": round(self.stats["avg_query_time"] * 1000, 2),
            "cache_size": len(self._cache),
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "cache_hit_ratio": round(cache_hit_ratio * 100, 2),
            "started_at": self.stats["started_at"],
            "current_time": datetime.now().isoformat(),
        }

        # 如果有向量数据库集成，添加其统计信息
        if self.vector_db_integration:
            try:
                vector_metrics = self.vector_db_integration.get_metrics()
                stats["vector_db"] = vector_metrics
            except Exception as e:
                logger.error(f"获取向量数据库统计信息时出错: {e}")

        return stats

    def clear_cache(self) -> None:
        """清除缓存"""
        self._cache.clear()
        logger.info("查询缓存已清除")

        # 如果有向量数据库集成，也清除其缓存
        if self.vector_db_integration:
            try:
                self.vector_db_integration.clear_cache()
                logger.info("向量数据库缓存已清除")
            except Exception as e:
                logger.error(f"清除向量数据库缓存时出错: {e}")

    def close(self) -> None:
        """关闭API"""
        # 关闭向量数据库集成
        if self.vector_db_integration:
            try:
                self.vector_db_integration.close()
                logger.info("向量数据库集成已关闭")
            except Exception as e:
                logger.error(f"关闭向量数据库集成时出错: {e}")

        # 清除缓存
        self.clear_cache()
        logger.info("知识图谱查询API已关闭")
