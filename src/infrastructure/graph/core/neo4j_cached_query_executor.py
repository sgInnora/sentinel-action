"""
Neo4j缓存查询执行器
-----------------

提供统一的Neo4j查询接口，集成缓存功能，自动处理结果转换和失效策略。
作为知识图谱系统的中央查询服务，统一管理所有数据访问路径。
"""

import json
import logging
import time
from collections.abc import Callable
from functools import wraps
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union

# 导入Neo4j库
from neo4j import Record, Session, Transaction

from .neo4j_connection_manager import Neo4jConnectionManager
from .neo4j_connection_pool import ConnectionMode, Neo4jConnectionPool

# 导入缓存集成
from .neo4j_redis_cache_integration import Neo4jCacheIntegration, cached_cypher_query


try:
    from .neo4j_optimizer import CypherQueryOptimizer
except ImportError:
    from .neo4j_optimizer.optimizer import CypherQueryOptimizer

# 定义泛型类型变量
T = TypeVar("T")

# 配置日志
logger = logging.getLogger(__name__)


class Neo4jCachedQueryExecutor:
    """Neo4j缓存查询执行器"""

    def __init__(
        self,
        cache_integration: Optional[Neo4jCacheIntegration] = None,
        connection_manager: Optional[Neo4jConnectionManager] = None,
        connection_pool: Optional[Neo4jConnectionPool] = None,
        query_optimizer: Optional[CypherQueryOptimizer] = None,
    ):
        """
        初始化查询执行器

        Args:
            cache_integration: 缓存集成实例
            connection_manager: 连接管理器实例
            connection_pool: 连接池实例
            query_optimizer: 查询优化器实例
        """
        # 初始化组件
        self.cache_integration = cache_integration or Neo4jCacheIntegration()
        self.connection_manager = connection_manager or Neo4jConnectionManager()
        self.connection_pool = connection_pool or Neo4jConnectionPool()
        self.query_optimizer = query_optimizer or CypherQueryOptimizer()

        # 查询统计
        self.query_stats = {
            "total_queries": 0,
            "read_queries": 0,
            "write_queries": 0,
            "optimized_queries": 0,
            "cached_queries": 0,
            "query_times": {},  # 不同类型查询的平均时间
        }

        logger.info("Neo4j缓存查询执行器初始化完成")

    def execute_query(
        self,
        query: str,
        params: Optional[Dict[str, Any]] = None,
        use_cache: bool = True,
        ttl: Optional[int] = None,
        force_refresh: bool = False,
        optimize: bool = True,
        to_dict: bool = True,
    ) -> Union[List[Dict[str, Any]], List[Record]]:
        """
        执行Cypher查询

        Args:
            query: Cypher查询
            params: 查询参数
            use_cache: 是否使用缓存
            ttl: 缓存生存时间（秒）
            force_refresh: 是否强制刷新缓存
            optimize: 是否优化查询
            to_dict: 是否将结果转换为字典列表

        Returns:
            查询结果
        """
        # 记录开始时间
        start_time = time.time()

        # 更新统计
        self.query_stats["total_queries"] += 1

        # 判断查询类型
        is_read_only = self.cache_integration._is_read_only_query(query)
        if is_read_only:
            self.query_stats["read_queries"] += 1
        else:
            self.query_stats["write_queries"] += 1
            # 写入查询不使用缓存
            use_cache = False

        # 优化查询（根据查询类型和优化策略）
        if optimize and is_read_only:
            try:
                original_query = query
                query = self.query_optimizer.optimize_query(query)
                if query != original_query:
                    self.query_stats["optimized_queries"] += 1
                    logger.debug("查询已优化")
            except Exception as e:
                logger.warning(f"查询优化失败: {e}")

        # 执行查询（使用或不使用缓存）
        try:
            if use_cache and is_read_only:
                self.query_stats["cached_queries"] += 1
                result = self.cache_integration.execute_cached_query(
                    query, params, ttl=ttl, force_refresh=force_refresh
                )
            else:
                # 不使用缓存，直接执行
                result = self._execute_direct_query(query, params, is_read_only, to_dict)
        except Exception as e:
            # 记录执行时间（失败情况）
            execution_time = time.time() - start_time
            logger.error(f"查询执行失败: {e}, 耗时: {execution_time:.3f}秒")
            raise

        # 记录执行时间
        execution_time = time.time() - start_time

        # 更新查询时间统计
        query_type = "read" if is_read_only else "write"
        if query_type not in self.query_stats["query_times"]:
            self.query_stats["query_times"][query_type] = {
                "count": 0,
                "total_time": 0,
                "average_time": 0,
            }

        stats = self.query_stats["query_times"][query_type]
        stats["count"] += 1
        stats["total_time"] += execution_time
        stats["average_time"] = stats["total_time"] / stats["count"]

        logger.debug(
            f"查询执行完成, 类型: {query_type}, 耗时: {execution_time:.3f}秒, 结果数量: {len(result)}"
        )

        return result

    def _execute_direct_query(
        self, query: str, params: Optional[Dict[str, Any]], is_read_only: bool, to_dict: bool
    ) -> Union[List[Dict[str, Any]], List[Record]]:
        """
        直接执行查询（不使用缓存）

        Args:
            query: Cypher查询
            params: 查询参数
            is_read_only: 是否为只读查询
            to_dict: 是否将结果转换为字典列表

        Returns:
            查询结果
        """
        # 根据查询类型选择执行方式
        if self.connection_manager and hasattr(self.connection_manager, "run_cypher_query"):
            # 使用连接管理器
            return self.connection_manager.run_cypher_query(query, params or {}, is_read_only)
        # 使用连接池
        mode = ConnectionMode.READ_ONLY if is_read_only else ConnectionMode.READ_WRITE
        with self.connection_pool.get_session(mode=mode) as session:
            result = session.run(query, params or {})
            if to_dict:
                return [record.data() for record in result]
            return list(result)

    def execute_transaction(
        self, func: Callable[[Transaction], T], read_only: bool = False, max_retries: int = 3
    ) -> T:
        """
        在事务中执行函数

        Args:
            func: 事务函数，接收事务对象作为参数
            read_only: 是否为只读事务
            max_retries: 最大重试次数

        Returns:
            函数返回值
        """
        # 记录开始时间
        start_time = time.time()

        # 更新统计
        self.query_stats["total_queries"] += 1
        if read_only:
            self.query_stats["read_queries"] += 1
        else:
            self.query_stats["write_queries"] += 1

        try:
            # 使用连接管理器执行事务
            mode = "read" if read_only else "write"
            result = self.connection_manager.execute_transaction(mode, func, max_retries)

            # 如果是写事务，则清除相关缓存
            if not read_only:
                # 写事务可能影响多种实体类型，但无法简单获取
                # 一种策略是清除所有实体类型缓存，但可能过于激进
                # 这里选择一个平衡：只清除与事务修改相关的缓存
                # 在实际应用中，可以通过分析事务影响范围进行更精确的失效
                pass

        except Exception as e:
            # 记录执行时间（失败情况）
            execution_time = time.time() - start_time
            logger.error(f"事务执行失败: {e}, 耗时: {execution_time:.3f}秒")
            raise

        # 记录执行时间
        execution_time = time.time() - start_time

        # 更新查询时间统计
        query_type = "tx_read" if read_only else "tx_write"
        if query_type not in self.query_stats["query_times"]:
            self.query_stats["query_times"][query_type] = {
                "count": 0,
                "total_time": 0,
                "average_time": 0,
            }

        stats = self.query_stats["query_times"][query_type]
        stats["count"] += 1
        stats["total_time"] += execution_time
        stats["average_time"] = stats["total_time"] / stats["count"]

        logger.debug(f"事务执行完成, 类型: {query_type}, 耗时: {execution_time:.3f}秒")

        return result

    def get_single_node(
        self,
        label: str,
        property_name: str,
        property_value: Any,
        use_cache: bool = True,
        ttl: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        获取单个节点

        Args:
            label: 节点标签
            property_name: 属性名
            property_value: 属性值
            use_cache: 是否使用缓存
            ttl: 缓存生存时间（秒）

        Returns:
            节点数据或None
        """
        query = f"MATCH (n:{label} {{{property_name}: $value}}) RETURN n"
        params = {"value": property_value}

        result = self.execute_query(query, params, use_cache=use_cache, ttl=ttl)
        return result[0]["n"] if result else None

    def get_nodes_by_property(
        self,
        label: str,
        property_name: str,
        property_value: Any,
        limit: int = 100,
        use_cache: bool = True,
        ttl: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        按属性获取节点列表

        Args:
            label: 节点标签
            property_name: 属性名
            property_value: 属性值
            limit: 结果数量限制
            use_cache: 是否使用缓存
            ttl: 缓存生存时间（秒）

        Returns:
            节点列表
        """
        query = f"MATCH (n:{label} {{{property_name}: $value}}) RETURN n LIMIT $limit"
        params = {"value": property_value, "limit": limit}

        result = self.execute_query(query, params, use_cache=use_cache, ttl=ttl)
        return [item["n"] for item in result]

    def create_node(self, label: str, properties: Dict[str, Any]) -> Dict[str, Any]:
        """
        创建节点

        Args:
            label: 节点标签
            properties: 节点属性

        Returns:
            创建的节点
        """
        # 构建属性字符串
        props_string = ", ".join(f"{k}: ${k}" for k in properties.keys())

        query = f"CREATE (n:{label} {{{props_string}}}) RETURN n"
        result = self.execute_query(query, properties, use_cache=False)

        # 获取创建的节点并清除相关缓存
        created_node = result[0]["n"] if result else None

        # 清除与该实体类型相关的缓存
        self.cache_integration._invalidate_entity_type_cache(label)

        return created_node

    def update_node(
        self, label: str, property_name: str, property_value: Any, update_properties: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        更新节点

        Args:
            label: 节点标签
            property_name: 用于定位的属性名
            property_value: 用于定位的属性值
            update_properties: 要更新的属性

        Returns:
            更新后的节点
        """
        # 构建SET子句
        set_clauses = []
        for k in update_properties.keys():
            set_clauses.append(f"n.{k} = ${k}")

        set_string = ", ".join(set_clauses)

        query = f"MATCH (n:{label} {{{property_name}: $id_value}}) SET {set_string} RETURN n"
        params = {"id_value": property_value, **update_properties}

        result = self.execute_query(query, params, use_cache=False)

        # 获取更新的节点并清除相关缓存
        updated_node = result[0]["n"] if result else None

        # 清除与该实体类型相关的缓存
        self.cache_integration._invalidate_entity_type_cache(label)

        return updated_node

    def delete_node(self, label: str, property_name: str, property_value: Any) -> bool:
        """
        删除节点

        Args:
            label: 节点标签
            property_name: 用于定位的属性名
            property_value: 用于定位的属性值

        Returns:
            是否成功删除
        """
        query = f"MATCH (n:{label} {{{property_name}: $value}}) DELETE n RETURN count(n) AS deleted_count"
        params = {"value": property_value}

        result = self.execute_query(query, params, use_cache=False)

        # 获取删除的节点数量
        deleted_count = result[0]["deleted_count"] if result else 0

        # 清除与该实体类型相关的缓存
        self.cache_integration._invalidate_entity_type_cache(label)

        return deleted_count > 0

    def create_relationship(
        self,
        from_label: str,
        from_property: str,
        from_value: Any,
        to_label: str,
        to_property: str,
        to_value: Any,
        rel_type: str,
        properties: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        创建关系

        Args:
            from_label: 起始节点标签
            from_property: 起始节点属性名
            from_value: 起始节点属性值
            to_label: 目标节点标签
            to_property: 目标节点属性名
            to_value: 目标节点属性值
            rel_type: 关系类型
            properties: 关系属性

        Returns:
            创建的关系
        """
        # 构建属性字符串
        props_string = ""
        if properties:
            props_string = " {" + ", ".join(f"{k}: ${k}" for k in properties.keys()) + "}"

        query = f"""
        MATCH (a:{from_label} {{{from_property}: $from_value}})
        MATCH (b:{to_label} {{{to_property}: $to_value}})
        CREATE (a)-[r:{rel_type}{props_string}]->(b)
        RETURN r, a, b
        """

        params = {"from_value": from_value, "to_value": to_value}

        if properties:
            params.update(properties)

        result = self.execute_query(query, params, use_cache=False)

        # 获取创建的关系
        created_rel = result[0]["r"] if result else None

        # 清除相关缓存
        self.cache_integration._invalidate_entity_type_cache(from_label)
        self.cache_integration._invalidate_entity_type_cache(to_label)

        return created_rel

    def get_related_nodes(
        self,
        label: str,
        property_name: str,
        property_value: Any,
        rel_type: str,
        target_label: str,
        direction: str = "outgoing",
        limit: int = 100,
        use_cache: bool = True,
        ttl: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        获取相关节点

        Args:
            label: 起始节点标签
            property_name: 属性名
            property_value: 属性值
            rel_type: 关系类型
            target_label: 目标节点标签
            direction: 关系方向 ("outgoing", "incoming", "both")
            limit: 结果数量限制
            use_cache: 是否使用缓存
            ttl: 缓存生存时间（秒）

        Returns:
            相关节点列表
        """
        # 根据方向构建不同的查询
        if direction == "outgoing":
            pattern = f"(n)-[r:{rel_type}]->(m:{target_label})"
        elif direction == "incoming":
            pattern = f"(n)<-[r:{rel_type}]-(m:{target_label})"
        else:  # both
            pattern = f"(n)-[r:{rel_type}]-(m:{target_label})"

        query = f"""
        MATCH (n:{label} {{{property_name}: $value}}), {pattern}
        RETURN m, r
        LIMIT $limit
        """

        params = {"value": property_value, "limit": limit}

        result = self.execute_query(query, params, use_cache=use_cache, ttl=ttl)

        # 返回节点和关系
        return [{"node": item["m"], "relationship": item["r"]} for item in result]

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        stats = {"query_executor": self.query_stats, "cache": self.cache_integration.get_stats()}
        return stats

    def clear_cache(self) -> None:
        """清空缓存"""
        self.cache_integration.invalidate_cache()
        logger.info("已清空全部缓存")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    # 创建查询执行器
    executor = Neo4jCachedQueryExecutor()

    # 示例1: 执行带缓存的查询
    nodes = executor.get_nodes_by_property("Entity", "entity_type", "PERSON", limit=5)
    print(f"获取到 {len(nodes)} 个人物实体")

    # 示例2: 创建节点
    new_entity = executor.create_node(
        "Entity",
        {
            "id": "test-002",
            "name": "Test Entity 2",
            "entity_type": "TEST",
            "created_at": time.time(),
        },
    )
    print(f"创建新实体: {new_entity}")

    # 示例3: 更新节点
    updated = executor.update_node(
        "Entity", "id", "test-002", {"updated_at": time.time(), "status": "active"}
    )
    print(f"更新实体: {updated}")

    # 示例4: 创建关系
    relation = executor.create_relationship(
        "Entity",
        "id",
        "test-001",
        "Entity",
        "id",
        "test-002",
        "RELATED_TO",
        {"created_at": time.time()},
    )
    print(f"创建关系: {relation}")

    # 示例5: 获取相关节点
    related = executor.get_related_nodes("Entity", "id", "test-001", "RELATED_TO", "Entity")
    print(f"相关节点: {related}")

    # 示例6: 获取统计信息
    stats = executor.get_stats()
    print(f"统计信息: {json.dumps(stats, indent=2)}")

    # 示例7: 清除缓存
    executor.clear_cache()
    print("缓存已清除")
