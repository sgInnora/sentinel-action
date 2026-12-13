"""
Neo4j查询优化器核心模块

整合所有Mixin模块，提供完整的Neo4j查询优化功能。
"""

import collections
import datetime
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

from .execution_mixin import ExecutionMixin
from .optimization_mixin import OptimizationMixin
from .profiling_mixin import ProfilingMixin


logger = logging.getLogger(__name__)

# 尝试导入Neo4j
try:
    from neo4j import GraphDatabase, Query, Result, Session, Transaction
    from neo4j.exceptions import ClientError, DatabaseError, TransientError

    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False


class Neo4jOptimizer(OptimizationMixin, ExecutionMixin, ProfilingMixin):
    """
    Neo4j查询优化器

    提供Cypher查询优化、索引管理、查询执行分析、批量操作和性能监控等功能。
    支持多级缓存策略、参数化查询模板和高级统计分析，大幅提升查询性能和
    资源利用效率。具有自适应索引推荐和查询优化功能。
    """

    def __init__(
        self, graph_db: Optional[Any] = None, config: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        初始化Neo4j查询优化器

        Args:
            graph_db: Neo4j图数据库驱动实例
            config: 配置参数，支持以下选项:
                - enable_cache: 是否启用缓存 (默认: True)
                - cache_size: 缓存大小 (默认: 1000)
                - default_limit: 默认查询限制 (默认: 1000)
                - max_concurrent_queries: 最大并发查询数 (默认: 10)
                - enable_profiling: 是否启用查询分析 (默认: False)
                - query_timeout: 查询超时时间 (秒) (默认: 60)
                - cache_ttl: 缓存有效期 (秒) (默认: 3600)
                - enable_auto_optimization: 自动优化 (默认: True)
                - verbose_logging: 详细日志 (默认: False)
        """
        self.graph_db = graph_db
        self.config = config or {}

        # 查询模板缓存
        self.query_templates = {}
        self.parameterized_templates = {}

        # 缓存设置
        self.enable_cache = self.config.get("enable_cache", True)
        self.cache_size = self.config.get("cache_size", 1000)
        self.cache_ttl = self.config.get("cache_ttl", 3600)  # 缓存有效期(秒)

        # 多级缓存
        self.query_cache = {}  # 查询结果缓存 (一级缓存)
        self.plan_cache = {}  # 查询计划缓存 (二级缓存)
        self.pattern_cache = {}  # 查询模式缓存 (三级缓存)
        self.cache_timestamps = {}  # 缓存时间戳

        # 查询统计和性能监控
        self.query_stats = {}
        self.perf_metrics = {
            "total_queries": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "total_execution_time": 0.0,
            "avg_execution_time": 0.0,
            "slowest_query": {"query": "", "time": 0.0, "timestamp": ""},
            "fastest_query": {"query": "", "time": float("inf"), "timestamp": ""},
            "recent_queries": collections.deque(maxlen=100),  # 最近100个查询
        }

        # 并发控制
        self.max_concurrent_queries = self.config.get("max_concurrent_queries", 10)
        self._executor = ThreadPoolExecutor(max_workers=self.max_concurrent_queries)
        self._query_lock = threading.RLock()

        # 性能分析
        self.enable_profiling = self.config.get("enable_profiling", False)
        self.profile_data = collections.defaultdict(list)  # 查询性能分析数据

        # 查询超时
        self.query_timeout = self.config.get("query_timeout", 60)  # 秒

        # 自动优化设置
        self.enable_auto_optimization = self.config.get("enable_auto_optimization", True)

        # 自适应索引推荐
        self.property_access_stats = collections.defaultdict(int)  # 属性访问统计
        self.label_stats = collections.defaultdict(int)  # 标签使用统计

        # 查询模式分析
        self.query_patterns = collections.defaultdict(int)  # 查询模式统计

        # 详细日志
        self.verbose_logging = self.config.get("verbose_logging", False)

        # 初始化数据库和索引
        if NEO4J_AVAILABLE and self.graph_db:
            self._setup_indices()

        # 启动缓存清理线程
        self._start_cache_cleanup()

    def set_graph_db(self, graph_db: Any) -> None:
        """
        设置Neo4j图数据库驱动

        Args:
            graph_db: Neo4j图数据库驱动实例
        """
        self.graph_db = graph_db

        if NEO4J_AVAILABLE and self.graph_db:
            self._setup_indices()

    def _setup_indices(self) -> None:
        """设置必要的索引"""
        if not self.graph_db:
            return

        try:
            # 检查并创建实体ID索引
            with self.graph_db.session() as session:
                # 检查是否存在ID索引
                result = session.run(
                    """
                CALL db.indexes()
                YIELD name, labelsOrTypes, properties
                WHERE properties = ["id"]
                RETURN count(*) AS count
                """
                )

                has_id_index = result.single()["count"] > 0

                # 如果不存在，创建索引
                if not has_id_index:
                    session.run("CREATE INDEX entity_id_index FOR (n) ON (n.id)")
                    logger.info("已创建实体ID索引")

                # 检查关系ID索引
                result = session.run(
                    """
                CALL db.indexes()
                YIELD name, labelsOrTypes, properties
                WHERE labelsOrTypes = ["RELATES"] AND properties = ["id"]
                RETURN count(*) AS count
                """
                )

                has_relation_id_index = result.single()["count"] > 0

                # 如果不存在，创建索引
                if not has_relation_id_index:
                    session.run("CREATE INDEX relation_id_index FOR ()-[r:RELATES]-() ON (r.id)")
                    logger.info("已创建关系ID索引")

                # 检查关系类型索引
                result = session.run(
                    """
                CALL db.indexes()
                YIELD name, labelsOrTypes, properties
                WHERE labelsOrTypes = ["RELATES"] AND properties = ["relation_type"]
                RETURN count(*) AS count
                """
                )

                has_relation_type_index = result.single()["count"] > 0

                # 如果不存在，创建索引
                if not has_relation_type_index:
                    session.run(
                        "CREATE INDEX relation_type_index FOR ()-[r:RELATES]-() ON (r.relation_type)"
                    )
                    logger.info("已创建关系类型索引")

                logger.info("索引设置完成")

        except Exception as e:
            logger.error(f"设置索引时出错: {e}")

    def _start_cache_cleanup(self) -> None:
        """
        启动缓存清理线程

        定期清理过期的缓存条目，防止内存泄漏和缓存过期问题
        """
        if not self.enable_cache:
            return

        def cleanup_task() -> None:
            """缓存清理任务"""
            logger.debug("启动缓存清理任务")

            while self.enable_cache:
                try:
                    # 获取当前时间
                    now = time.time()

                    # 清理过期缓存
                    with self._query_lock:
                        expired_keys = []

                        # 检查每个缓存项
                        for key, timestamp in list(self.cache_timestamps.items()):
                            if now - timestamp > self.cache_ttl:
                                expired_keys.append(key)

                        # 删除过期缓存
                        for key in expired_keys:
                            if key in self.query_cache:
                                del self.query_cache[key]
                            if key in self.plan_cache:
                                del self.plan_cache[key]
                            if key in self.pattern_cache:
                                del self.pattern_cache[key]
                            if key in self.cache_timestamps:
                                del self.cache_timestamps[key]

                        if expired_keys and self.verbose_logging:
                            logger.debug(f"已清理{len(expired_keys)}个过期缓存项")

                except Exception as e:
                    logger.error(f"缓存清理任务出错: {e}")

                # 每30分钟运行一次清理
                time.sleep(1800)

        # 创建并启动线程
        cleanup_thread = threading.Thread(target=cleanup_task, daemon=True)
        cleanup_thread.start()
        logger.debug("缓存清理线程已启动")

    def optimize_query(
        self, query: str, parameters: Optional[Dict[str, Any]] = None, optimization_level: int = 2
    ) -> str:
        """
        优化Cypher查询

        Args:
            query: 原始Cypher查询
            parameters: 查询参数
            optimization_level: 优化级别 (1=基本, 2=标准, 3=高级)

        Returns:
            优化后的Cypher查询
        """
        if not query:
            return query

        # 检查查询模式缓存
        if self.enable_cache:
            pattern_key = self._extract_query_pattern(query)
            if pattern_key in self.pattern_cache:
                # 更新查询模式统计
                self.query_patterns[pattern_key] += 1

                if self.verbose_logging:
                    logger.debug(f"使用查询模式缓存: {pattern_key}")

        # 复制查询
        optimized_query = query

        # 基本优化 (所有级别)
        # 添加索引提示
        optimized_query = self._add_index_hints(optimized_query, parameters)

        # 优化过滤条件
        optimized_query = self._optimize_filters(optimized_query)

        if optimization_level >= 2:
            # 标准优化
            # 优化返回结果
            optimized_query = self._optimize_returns(optimized_query)

            # 添加查询限制
            optimized_query = self._add_query_limits(optimized_query)

            # 优化排序操作
            optimized_query = self._optimize_order_by(optimized_query)

            # 优化聚合函数
            optimized_query = self._optimize_aggregations(optimized_query)

        if optimization_level >= 3:
            # 高级优化
            # 拆分复杂查询为多个WITH子句
            optimized_query = self._split_complex_query(optimized_query)

            # 优化路径查询
            optimized_query = self._optimize_path_queries(optimized_query)

            # 并行模式暗示
            optimized_query = self._add_parallel_hints(optimized_query)

            # 应用查询重写规则
            optimized_query = self._apply_rewrite_rules(optimized_query, parameters)

        # 如果启用了详细日志，记录优化前后的差异
        if self.verbose_logging and query != optimized_query:
            logger.debug(f"查询优化: 原始={query} -> 优化后={optimized_query}")

        # 更新查询模式缓存
        if self.enable_cache:
            pattern_key = self._extract_query_pattern(query)
            self.pattern_cache[pattern_key] = True
            self.cache_timestamps[pattern_key] = time.time()

        return optimized_query
