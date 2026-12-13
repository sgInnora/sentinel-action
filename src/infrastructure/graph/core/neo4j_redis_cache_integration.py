"""
Neo4j Redis缓存集成模块
----------------------

将Redis二级缓存与Neo4j连接池集成，提供统一的缓存查询接口，
并处理缓存失效和分布式环境下的一致性。实现多级缓存策略，
提高知识图谱系统性能和扩展性。
"""

import hashlib
import json
import logging
import threading
import time
from collections.abc import Callable
from functools import wraps
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

# 导入配置
from ..config.cache_config import CacheConfig
from .cache_factory import get_redis_cache, get_tiered_cache

# 导入Neo4j连接管理模块
from .neo4j_connection_manager import Neo4jConnectionManager
from .neo4j_connection_pool import ConnectionMode, Neo4jConnectionPool
from .redis_cache import RedisCache, TieredCache


# 配置日志
logger = logging.getLogger(__name__)


class Neo4jCacheIntegration:
    """Neo4j缓存集成管理器"""

    _instance = None
    _lock = threading.RLock()

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        """单例模式实现"""
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(
        self,
        connection_pool: Optional[Neo4jConnectionPool] = None,
        connection_manager: Optional[Neo4jConnectionManager] = None,
        tiered_cache: Optional[TieredCache] = None,
        config: Optional[CacheConfig] = None,
    ):
        """
        初始化Neo4j缓存集成

        Args:
            connection_pool: Neo4j连接池实例
            connection_manager: Neo4j连接管理器实例
            tiered_cache: 多级缓存实例
            config: 缓存配置
        """
        # 避免重复初始化
        with self._lock:
            if self._initialized:
                return

            # 保存连接池和连接管理器
            self.connection_pool = connection_pool or Neo4jConnectionPool()
            self.connection_manager = connection_manager or Neo4jConnectionManager()

            # 加载缓存配置
            self.config = config or CacheConfig()

            # 创建或使用多级缓存
            self.tiered_cache = tiered_cache or get_tiered_cache(self.config)

            # 缓存统计
            self.stats = {
                "cached_queries": 0,
                "cache_hits": 0,
                "cache_misses": 0,
                "invalidations": 0,
            }

            # 查询类型分类和标记
            self.read_only_prefixes = ["MATCH", "RETURN", "WITH", "UNWIND", "CALL", "SHOW"]

            # 修改查询前缀（会触发缓存失效）
            self.write_prefixes = ["CREATE", "MERGE", "SET", "DELETE", "REMOVE", "DROP"]

            self._initialized = True
            logger.info("Neo4j缓存集成初始化完成")

    def _generate_cache_key(self, query: str, params: Dict[str, Any]) -> str:
        """
        为查询生成缓存键

        Args:
            query: Cypher查询
            params: 查询参数

        Returns:
            缓存键
        """
        # 标准化查询（移除多余空格）
        normalized_query = " ".join(query.split())

        # 序列化参数并排序键，确保相同参数生成相同键
        if params:
            params_str = json.dumps(params, sort_keys=True)
        else:
            params_str = "{}"

        # 连接查询和参数，并生成哈希
        key_data = f"{normalized_query}:{params_str}"
        return hashlib.md5(key_data.encode("utf-8")).hexdigest()  # nosec B324

    def _is_read_only_query(self, query: str) -> bool:
        """
        判断查询是否为只读查询

        Args:
            query: Cypher查询

        Returns:
            是否为只读查询
        """
        # 标准化查询（转为大写，去除注释和多余空格）
        normalized_query = " ".join(query.upper().split())

        # 检查是否含有写操作前缀
        for prefix in self.write_prefixes:
            if normalized_query.startswith(prefix) or f" {prefix} " in normalized_query:
                return False

        return True

    def _get_entity_types_from_query(self, query: str) -> List[str]:
        """
        从查询中提取实体类型，用于失效相关缓存

        Args:
            query: Cypher查询

        Returns:
            查询涉及的实体类型列表
        """
        # 简单实现：提取查询中的标签名称
        # 实际场景中可能需要更复杂的解析
        entity_types = []

        # 查找所有形如(n:Type)或(:Type)的模式
        import re

        matches = re.findall(r"\(\s*\w*\s*:\s*([A-Za-z0-9_]+)\s*\)", query)
        entity_types.extend(matches)

        # 查找MERGE、CREATE等语句中的标签
        label_patterns = [
            r"MERGE\s*\(\s*\w*\s*:\s*([A-Za-z0-9_]+)\s*\)",
            r"CREATE\s*\(\s*\w*\s*:\s*([A-Za-z0-9_]+)\s*\)",
            r"MATCH\s*\(\s*\w*\s*:\s*([A-Za-z0-9_]+)\s*\)",
        ]

        for pattern in label_patterns:
            matches = re.findall(pattern, query, re.IGNORECASE)
            entity_types.extend(matches)

        # 去重
        return list(set(entity_types))

    def execute_cached_query(
        self,
        query: str,
        params: Optional[Dict[str, Any]] = None,
        ttl: Optional[int] = None,
        force_refresh: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        执行带缓存的查询

        Args:
            query: Cypher查询
            params: 查询参数
            ttl: 缓存生存时间（秒）
            force_refresh: 是否强制刷新缓存

        Returns:
            查询结果
        """
        # 默认参数
        params = params or {}
        ttl = ttl or self.config.default_ttl

        # 判断是否为只读查询
        is_read_only = self._is_read_only_query(query)

        # 写入查询不缓存，直接执行
        if not is_read_only:
            result = self._execute_query(query, params, is_read_only)

            # 执行完写入查询后，获取相关实体类型并失效相关缓存
            entity_types = self._get_entity_types_from_query(query)
            for entity_type in entity_types:
                logger.debug(f"写入操作后失效实体类型缓存: {entity_type}")
                self._invalidate_entity_type_cache(entity_type)

            return result

        # 生成缓存键
        cache_key = self._generate_cache_key(query, params)

        # 更新缓存统计
        self.stats["cached_queries"] += 1

        # 如果不强制刷新，尝试从缓存获取
        if not force_refresh:
            cached_result = self.tiered_cache.get(cache_key)
            if cached_result is not None:
                self.stats["cache_hits"] += 1
                logger.debug(f"缓存命中: {cache_key[:8]}...")
                return cached_result

        # 缓存未命中或强制刷新
        self.stats["cache_misses"] += 1
        logger.debug(f"缓存未命中，执行查询: {cache_key[:8]}...")

        # 执行查询
        result = self._execute_query(query, params, is_read_only)

        # 缓存结果
        self.tiered_cache.put(cache_key, result, ttl=ttl)
        logger.debug(f"查询结果已缓存: {cache_key[:8]}..., TTL={ttl}秒")

        # 记录实体类型与缓存键的关系，便于后续失效
        entity_types = self._get_entity_types_from_query(query)
        if entity_types:
            self._register_cache_entity_types(cache_key, entity_types)

        return result

    def _execute_query(
        self, query: str, params: Dict[str, Any], is_read_only: bool
    ) -> List[Dict[str, Any]]:
        """
        执行Neo4j查询

        Args:
            query: Cypher查询
            params: 查询参数
            is_read_only: 是否为只读查询

        Returns:
            查询结果
        """
        # 根据查询类型选择执行模式
        if self.connection_manager and hasattr(self.connection_manager, "run_cypher_query"):
            # 优先使用连接管理器
            return self.connection_manager.run_cypher_query(query, params, is_read_only)
        # 使用连接池
        mode = ConnectionMode.READ_ONLY if is_read_only else ConnectionMode.READ_WRITE
        with self.connection_pool.get_session(mode=mode) as session:
            result = session.run(query, params)
            return [record.data() for record in result]

    def _register_cache_entity_types(self, cache_key: str, entity_types: List[str]) -> None:
        """
        注册缓存键与实体类型的关系

        Args:
            cache_key: 缓存键
            entity_types: 实体类型列表
        """
        # 这里可以使用Redis存储这种关系，但简单起见，我们使用内存映射
        # 实际项目中，应该使用Redis的Set来存储这种映射关系
        for entity_type in entity_types:
            # 将实体类型作为键，缓存键作为值存入Redis Set
            if self.tiered_cache.redis_enabled:
                redis_cache = self.tiered_cache.redis_cache
                set_key = f"entity_type:{entity_type}"
                try:
                    redis_cache.redis.sadd(set_key, cache_key)
                    # 设置集合的过期时间，确保映射不会无限增长
                    redis_cache.redis.expire(set_key, self.config.entity_type_mapping_ttl)
                except Exception as e:
                    logger.error(f"注册缓存实体类型映射失败: {e}")

    def _invalidate_entity_type_cache(self, entity_type: str) -> int:
        """
        失效与特定实体类型相关的所有缓存

        Args:
            entity_type: 实体类型

        Returns:
            失效的缓存条目数
        """
        if not self.tiered_cache.redis_enabled:
            logger.warning("Redis缓存未启用，无法进行基于实体类型的缓存失效")
            return 0

        try:
            redis_cache = self.tiered_cache.redis_cache
            set_key = f"entity_type:{entity_type}"

            # 获取该实体类型对应的所有缓存键
            cache_keys = redis_cache.redis.smembers(set_key)

            # 失效计数
            invalidated_count = 0

            # 逐个失效缓存
            for cache_key in cache_keys:
                try:
                    cache_key_str = cache_key.decode("utf-8")
                    self.tiered_cache.invalidate(cache_key_str)
                    invalidated_count += 1
                except Exception as e:
                    logger.error(f"失效缓存键失败 {cache_key}: {e}")

            # 清空集合
            redis_cache.redis.delete(set_key)

            # 更新统计
            self.stats["invalidations"] += invalidated_count

            logger.info(f"已失效实体类型 {entity_type} 相关的 {invalidated_count} 个缓存条目")
            return invalidated_count

        except Exception as e:
            logger.error(f"失效实体类型缓存失败 {entity_type}: {e}")
            return 0

    def invalidate_cache(self, pattern: Optional[str] = None) -> int:
        """
        按模式失效缓存

        Args:
            pattern: 缓存键模式，None表示清空所有缓存

        Returns:
            失效的缓存条目数
        """
        if pattern:
            count = self.tiered_cache.invalidate_pattern(pattern)
        else:
            self.tiered_cache.clear()
            count = -1  # 表示全部清空

        # 更新统计
        self.stats["invalidations"] += max(0, count)

        return count

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息
        """
        stats = self.stats.copy()

        # 计算命中率
        total_queries = stats["cache_hits"] + stats["cache_misses"]
        if total_queries > 0:
            stats["hit_ratio"] = stats["cache_hits"] / total_queries
        else:
            stats["hit_ratio"] = 0

        # 获取底层缓存统计
        tiered_stats = self.tiered_cache.get_stats()
        stats["tiered_cache"] = tiered_stats

        return stats

    def warm_up_cache(self, queries: List[Dict[str, Any]]) -> None:
        """
        预热缓存，执行一系列常用查询

        Args:
            queries: 查询列表，每个查询是包含query、params和ttl的字典
        """
        logger.info(f"开始预热缓存, 查询数量: {len(queries)}")

        for i, query_info in enumerate(queries):
            query = query_info.get("query")
            params = query_info.get("params", {})
            ttl = query_info.get("ttl", self.config.default_ttl)

            try:
                # 强制刷新缓存，确保最新数据
                self.execute_cached_query(query, params, ttl, force_refresh=True)
                logger.debug(f"预热缓存进度: {i + 1}/{len(queries)}")
            except Exception as e:
                logger.error(f"预热查询失败: {e}, 查询: {query}")

        logger.info(f"缓存预热完成, 预热 {len(queries)} 个查询")


def cached_cypher_query(ttl: Optional[int] = None, force_refresh: bool = False) -> Any:
    """
    Cypher查询缓存装饰器

    Args:
        ttl: 缓存生存时间（秒）
        force_refresh: 是否强制刷新缓存

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 获取查询和参数
            # 注：这里假设被装饰的函数第一个参数是查询，第二个是参数
            # 实际使用时可能需要调整
            if len(args) >= 2:
                query, params = args[0], args[1]
            else:
                query = args[0] if args else kwargs.get("query")
                params = kwargs.get("params", {})

            # 获取缓存集成实例
            cache_integration = Neo4jCacheIntegration()

            # 如果不应该缓存，直接执行原函数
            if not cache_integration._is_read_only_query(query):
                return func(*args, **kwargs)

            # 否则使用缓存
            return cache_integration.execute_cached_query(
                query, params, ttl=ttl, force_refresh=force_refresh
            )

        return wrapper

    return decorator


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    # 创建缓存集成实例
    cache_integration = Neo4jCacheIntegration()

    # 示例1: 执行带缓存的查询
    query = "MATCH (n:Entity) RETURN n LIMIT 10"
    result = cache_integration.execute_cached_query(query)
    print(f"查询结果: {result}")

    # 示例2: 再次执行同样的查询（应该从缓存获取）
    result2 = cache_integration.execute_cached_query(query)
    print(f"缓存命中，结果: {result2}")

    # 示例3: 执行写入查询
    write_query = "CREATE (n:Entity {id: 'test-001', name: 'Test Entity'}) RETURN n"
    write_result = cache_integration.execute_cached_query(write_query)
    print(f"写入结果: {write_result}")

    # 示例4: 获取缓存统计
    stats = cache_integration.get_stats()
    print(f"缓存统计: {stats}")

    # 示例5: 使用装饰器
    @cached_cypher_query(ttl=300)
    def get_entities(query: Any, params: Optional[Any] = None) -> Any:
        # 这里通常是执行实际查询的代码
        # 但装饰器会拦截并使用缓存
        manager = Neo4jConnectionManager()
        return manager.run_cypher_query(query, params)

    entities = get_entities("MATCH (n:Entity) RETURN n LIMIT 5")
    print(f"装饰器缓存结果: {entities}")
