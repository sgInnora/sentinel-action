"""
知识图谱系统模块
提供知识图谱的完整功能集成。
"""

import datetime
import json
import logging
import os
import time
from functools import wraps
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from .knowledge_graph.entity_model import (
    Entity,
    EntityType,
    KnowledgeEntityManager,
    Relationship,
    RelationshipType,
)
from .knowledge_graph.extractors import KnowledgeExtractionPipeline
from .knowledge_graph.graph_store import KnowledgeGraphStore
from .knowledge_graph.hot_cold_data_manager import HotColdDataManager
from .knowledge_graph.memory_optimizer import GraphMemoryOptimizer
from .knowledge_graph.neo4j_integration import Neo4jConfig, Neo4jGraphStore
from .knowledge_graph.query_cache import CacheKey, KnowledgeGraphQueryCache, cached_query
from .knowledge_graph.reasoning import GraphQueryEngine, GraphReasoner
from .knowledge_graph.security_advisor import SecurityAdvisor, SecurityRecommendationEngine
from .knowledge_graph.vector_integration import ChromaAdapter, GraphVectorIntegration
from .knowledge_graph.visualization import GraphClusterVisualizer, GraphVisualizer
from .ontology.security_ontology import SecurityOntologyManager


logger = logging.getLogger(__name__)


class KnowledgeGraphSystem:
    """知识图谱系统，集成所有知识图谱相关功能"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化知识图谱系统

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # 初始化各组件
        self.ontology_manager = SecurityOntologyManager()

        # 创建图谱存储
        self._init_graph_store()

        # 创建知识提取管道
        self.extraction_pipeline = KnowledgeExtractionPipeline(self.ontology_manager)
        self.extraction_pipeline.create_default_pipeline()

        # 创建向量数据库集成
        self._init_vector_integration()

        # 创建推理引擎
        self.reasoner = GraphReasoner(self.ontology_manager)
        self.query_engine = GraphQueryEngine(self.reasoner)

        # 创建可视化器
        self.visualizer = GraphVisualizer()
        self.cluster_visualizer = GraphClusterVisualizer(self.visualizer)

        # 创建安全建议生成器
        self.security_advisor = SecurityAdvisor(self.reasoner, self.ontology_manager)
        self.recommendation_engine = SecurityRecommendationEngine(self.ontology_manager)

        # 初始化查询缓存
        self._init_query_cache()

        # 初始化内存优化器
        self._init_memory_optimizer()

        # 初始化热冷数据管理器
        self._init_hot_cold_data_manager()

        logger.info("初始化知识图谱系统")

    def _init_graph_store(self) -> None:
        """初始化图谱存储"""
        store_type = self.config.get("graph_store", {}).get("type", "sqlite")

        if store_type == "neo4j":
            # 使用Neo4j存储
            neo4j_config = Neo4jConfig()
            neo4j_config.uri = self.config.get("graph_store", {}).get("uri", neo4j_config.uri)
            neo4j_config.user = self.config.get("graph_store", {}).get("user", neo4j_config.user)
            neo4j_config.password = self.config.get("graph_store", {}).get(
                "password", neo4j_config.password
            )
            neo4j_config.database = self.config.get("graph_store", {}).get(
                "database", neo4j_config.database
            )

            self.graph_store = neo4j_config.create_store()
        else:
            # 使用SQLite存储
            db_path = self.config.get("graph_store", {}).get("db_path", "knowledge_graph.db")
            self.graph_store = KnowledgeGraphStore("sqlite", db_path)

    def _init_vector_integration(self) -> None:
        """初始化向量数据库集成"""
        vector_db_type = self.config.get("vector_db", {}).get("type", "chroma")

        if vector_db_type == "chroma":
            # 使用Chroma向量数据库
            persist_directory = self.config.get("vector_db", {}).get(
                "persist_directory", "chroma_db"
            )
            embedding_model = self.config.get("vector_db", {}).get(
                "embedding_model", "all-MiniLM-L6-v2"
            )

            chroma_adapter = ChromaAdapter(
                persist_directory=persist_directory, embedding_model=embedding_model
            )

            self.vector_integration = GraphVectorIntegration(chroma_adapter)
        else:
            # 默认使用内存向量存储（仅用于测试）
            self.vector_integration = None
            logger.warning("Vector database integration not initialized")

    def _init_query_cache(self) -> None:
        """初始化查询缓存"""
        cache_config = self.config.get("query_cache", {})

        # 获取缓存配置参数
        max_size = cache_config.get("max_size", 100 * 1024 * 1024)  # 默认100MB
        default_ttl = cache_config.get("default_ttl", 3600)  # 默认1小时
        policy_type = cache_config.get("policy_type", "lru")  # 默认LRU策略

        # 缓存持久化文件路径
        persistence_filepath = None
        if cache_config.get("enable_persistence", False):
            cache_dir = cache_config.get("cache_dir", "cache")
            if not os.path.exists(cache_dir):
                os.makedirs(cache_dir, exist_ok=True)
            persistence_filepath = os.path.join(cache_dir, "kg_query_cache.pkl")

        # 创建缓存实例
        self.query_cache = KnowledgeGraphQueryCache(
            max_size=max_size,
            default_ttl=default_ttl,
            policy_type=policy_type,
            persistence_filepath=persistence_filepath,
        )

        logger.info(
            f"初始化知识图谱查询缓存：策略={policy_type}, 大小={max_size / (1024 * 1024):.2f}MB, TTL={default_ttl}秒"
        )

    def _init_memory_optimizer(self) -> None:
        """初始化内存优化器"""
        memory_config = self.config.get("memory_optimizer", {})

        # 获取内存优化配置
        enable_memory_tracking = memory_config.get("enable_memory_tracking", True)
        enable_compression = memory_config.get("enable_compression", True)
        enable_smart_index = memory_config.get("enable_smart_index", True)
        enable_layered_cache = memory_config.get("enable_layered_cache", True)

        # 创建内存优化器
        self.memory_optimizer = GraphMemoryOptimizer(
            self,
            config={
                "enable_memory_tracking": enable_memory_tracking,
                "enable_compression": enable_compression,
                "enable_smart_index": enable_smart_index,
                "enable_layered_cache": enable_layered_cache,
            },
        )

        logger.info("初始化知识图谱内存优化器")

    def _init_hot_cold_data_manager(self) -> None:
        """初始化热冷数据管理器"""
        hot_cold_config = self.config.get("hot_cold_data", {})

        # 获取热冷数据配置
        storage_base_path = hot_cold_config.get(
            "storage_base_path", os.path.join(os.getcwd(), "knowledge_data")
        )

        # 热点数据参数
        hot_node_window_size = hot_cold_config.get("hot_node_window_size", 1000)
        hot_node_threshold = hot_cold_config.get("hot_node_threshold", 10)
        hot_relation_window_size = hot_cold_config.get("hot_relation_window_size", 500)

        # 数据温度参数
        temperature_hot_threshold = hot_cold_config.get("temperature_hot_threshold", 10)
        temperature_warm_threshold = hot_cold_config.get("temperature_warm_threshold", 3)
        temperature_recency_window = hot_cold_config.get("temperature_recency_window", 86400)  # 1天

        # 迁移和过期参数
        migration_interval = hot_cold_config.get("migration_interval", 3600)  # 1小时
        expiration_age = hot_cold_config.get("expiration_age", 30 * 86400)  # 30天

        # 缓存预加载参数
        preload_batch_size = hot_cold_config.get("preload_batch_size", 50)
        preload_interval = hot_cold_config.get("preload_interval", 60)  # 1分钟

        # 创建热冷数据管理器
        self.hot_cold_manager = HotColdDataManager(
            self,
            config={
                "storage_base_path": storage_base_path,
                "hot_node_window_size": hot_node_window_size,
                "hot_node_threshold": hot_node_threshold,
                "hot_relation_window_size": hot_relation_window_size,
                "temperature_hot_threshold": temperature_hot_threshold,
                "temperature_warm_threshold": temperature_warm_threshold,
                "temperature_recency_window": temperature_recency_window,
                "migration_interval": migration_interval,
                "expiration_age": expiration_age,
                "preload_batch_size": preload_batch_size,
                "preload_interval": preload_interval,
                # 后台迁移/预加载是生产行为，必须显式打开：默认值关闭，避免每个构造实例的
                # 单元测试各留一个轮询线程（历史上累积到进程被杀）。
                "enable_background_tasks": True,
                "hot_cache_size": 2000,
            },
        )

        logger.info("初始化知识图谱热冷数据管理器")

    def extract_knowledge(
        self, source_data: Any, data_type: str
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从数据源提取知识

        Args:
            source_data: 源数据
            data_type: 数据类型

        Returns:
            提取的实体和关系
        """
        return self.extraction_pipeline.extract(data_type, source_data)

    def add_entities_and_relationships(
        self, entities: List[Entity], relationships: List[Relationship]
    ) -> bool:
        """
        添加实体和关系到知识图谱

        Args:
            entities: 实体列表
            relationships: 关系列表

        Returns:
            是否成功添加
        """
        try:
            # 添加实体
            for entity in entities:
                self.graph_store.add_entity(entity)

                # 同步到向量数据库
                if self.vector_integration:
                    self.vector_integration.store_entity_vector(entity)

                # 同步到热冷数据管理器
                if hasattr(self, "hot_cold_manager"):
                    self.hot_cold_manager.add_entity(entity)

            # 添加关系
            for relationship in relationships:
                self.graph_store.add_relationship(relationship)

                # 同步到向量数据库
                if self.vector_integration:
                    self.vector_integration.store_relationship_vector(relationship)

                # 同步到热冷数据管理器
                if hasattr(self, "hot_cold_manager"):
                    self.hot_cold_manager.add_relationship(relationship)

            # 修改后清除相关缓存
            self._invalidate_related_caches()

            return True
        except Exception as e:
            logger.error(f"添加实体和关系失败: {e}")
            return False

    def _invalidate_related_caches(self) -> None:
        """清除相关缓存，当图谱结构发生变化时调用"""
        # 清除查询缓存
        self.query_cache.invalidate_pattern("query:")
        # 清除路径缓存
        self.query_cache.invalidate_pattern("path:")
        # 清除邻域缓存
        self.query_cache.invalidate_pattern("neighborhood:")
        # 清除Cypher查询缓存
        self.query_cache.invalidate_pattern("cypher:")

        logger.debug("清除相关查询缓存")

    def get_graph(self) -> nx.MultiDiGraph:
        """
        获取知识图谱

        Returns:
            NetworkX图
        """
        return self.graph_store.get_graph()

    def find_entities(self, **kwargs: Any) -> List[Entity]:
        """
        查找实体

        Args:
            **kwargs: 查询参数

        Returns:
            实体列表
        """
        entities = self.graph_store.find_entities(**kwargs)

        # 记录访问到热冷数据管理器，以便优化缓存和数据温度
        if hasattr(self, "hot_cold_manager"):
            for entity in entities:
                self.hot_cold_manager.handle_entity_access(entity.id)

        return entities

    def find_relationships(self, **kwargs: Any) -> List[Relationship]:
        """
        查找关系

        Args:
            **kwargs: 查询参数

        Returns:
            关系列表
        """
        relationships = self.graph_store.find_relationships(**kwargs)

        # 记录访问到热冷数据管理器，以便优化缓存和数据温度
        if hasattr(self, "hot_cold_manager"):
            for relationship in relationships:
                self.hot_cold_manager.handle_relationship_access(
                    relationship.id,
                    relationship.source_id,
                    relationship.target_id,
                    relationship.relationship_type,
                )

        return relationships

    def find_paths(
        self, source_id: str, target_id: str, max_depth: int = 3
    ) -> List[List[Dict[str, Any]]]:
        """
        查找路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度

        Returns:
            路径列表
        """
        # 记录节点访问到热冷数据管理器
        if hasattr(self, "hot_cold_manager"):
            self.hot_cold_manager.handle_entity_access(source_id)
            self.hot_cold_manager.handle_entity_access(target_id)

        # 生成缓存键
        cache_key = CacheKey.from_path(source_id, target_id, max_depth)

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行查询
        graph = self.get_graph()
        result = self.reasoner.find_all_paths(graph, source_id, target_id, max_depth)

        # 获取优化的TTL（如果启用了热冷数据管理）
        ttl = None
        if hasattr(self, "hot_cold_manager"):
            ttl = self.hot_cold_manager.get_optimized_ttl(cache_key, self.query_cache.default_ttl)

        # 存入缓存
        self.query_cache.put(
            cache_key,
            result,
            ttl=ttl,
            metadata={"source_id": source_id, "target_id": target_id, "max_depth": max_depth},
        )

        return result

    def find_similar_entities(
        self,
        entity_or_query: Union[Entity, str],
        entity_type: Optional[EntityType] = None,
        limit: int = 10,
    ) -> List[Tuple[Entity, float]]:
        """
        查找相似实体

        Args:
            entity_or_query: 实体对象或查询字符串
            entity_type: 实体类型
            limit: 结果数量限制

        Returns:
            实体与相似度的元组列表
        """
        if not self.vector_integration:
            logger.warning("Vector integration not available")
            return []

        if isinstance(entity_or_query, str):
            # 文本查询
            query_vector = self.vector_integration.vector_db.text_to_vector(entity_or_query)
            return self.vector_integration.find_similar_entities(query_vector, entity_type, limit)
        # 实体查询
        return self.vector_integration.find_similar_entities(entity_or_query, entity_type, limit)

    def query_graph(self, conditions: Dict[str, Any], limit: int = 100) -> List[Dict[str, Any]]:
        """
        查询知识图谱

        Args:
            conditions: 查询条件
            limit: 结果数量限制

        Returns:
            查询结果
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("query", {"conditions": conditions, "limit": limit})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行查询
        graph = self.get_graph()
        result = self.query_engine.query_entities(graph, conditions, limit)

        # 存入缓存
        self.query_cache.put(cache_key, result, metadata={"conditions": conditions, "limit": limit})

        return result

    def execute_pattern_query(
        self, pattern: List[Dict[str, Any]], limit: int = 100
    ) -> List[Dict[str, List[Dict[str, Any]]]]:
        """
        执行模式查询

        Args:
            pattern: 查询模式
            limit: 结果数量限制

        Returns:
            查询结果
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("pattern", {"pattern": pattern, "limit": limit})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行查询
        graph = self.get_graph()
        result = self.query_engine.execute_pattern_query(graph, pattern, limit)

        # 存入缓存
        self.query_cache.put(cache_key, result, metadata={"pattern": pattern, "limit": limit})

        return result

    def infer_new_relationships(self) -> List[Dict[str, Any]]:
        """
        推断新的关系

        Returns:
            推断出的关系列表
        """
        graph = self.get_graph()
        result = self.reasoner.infer_new_relationships(graph)

        # 推断新关系会改变图谱，清除相关缓存
        if result:
            self._invalidate_related_caches()

        return result

    def generate_visualization(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]], format: str = "html"
    ) -> str:
        """
        生成可视化

        Args:
            nodes: 节点列表
            edges: 边列表
            format: 输出格式 (html, react, d3, cytoscape, graphml)

        Returns:
            可视化内容
        """
        # 生成缓存键
        cache_key = CacheKey.from_query(
            "visualization",
            {
                "nodes_count": len(nodes),
                "edges_count": len(edges),
                "format": format,
                "hash": hash(str(nodes) + str(edges)),
            },
        )

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行可视化生成
        if format == "html":
            result = self.visualizer.generate_html_visualization(nodes, edges)
        elif format == "react":
            result = self.visualizer.generate_react_visualization_component(nodes, edges)
        elif format == "d3":
            result = json.dumps(self.visualizer.generate_d3_json(nodes, edges))
        elif format == "cytoscape":
            result = json.dumps(self.visualizer.generate_cytoscape_json(nodes, edges))
        elif format == "graphml":
            result = self.visualizer.generate_graph_ml(nodes, edges)
        else:
            raise ValueError(f"Unsupported visualization format: {format}")

        # 存入缓存
        self.query_cache.put(
            cache_key,
            result,
            metadata={"format": format, "nodes_count": len(nodes), "edges_count": len(edges)},
        )

        return result

    def visualize_clusters(self, clusters: Dict[str, int]) -> str:
        """
        生成聚类可视化

        Args:
            clusters: 节点ID到聚类ID的映射

        Returns:
            HTML可视化
        """
        # 生成缓存键
        cache_key = CacheKey.from_query(
            "clusters",
            {
                "clusters_count": len(set(clusters.values())),
                "nodes_count": len(clusters),
                "hash": hash(str(clusters)),
            },
        )

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行可视化生成
        graph = self.get_graph()
        result = self.cluster_visualizer.visualize_clusters(graph, clusters)

        # 存入缓存
        self.query_cache.put(
            cache_key,
            result,
            metadata={"clusters_count": len(set(clusters.values())), "nodes_count": len(clusters)},
        )

        return result

    def generate_security_recommendations(
        self, entity_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        生成安全建议

        Args:
            entity_id: 实体ID，None则分析所有实体

        Returns:
            安全建议列表
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("security_recommendations", {"entity_id": entity_id})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行生成
        graph = self.get_graph()
        result = self.security_advisor.generate_vulnerability_recommendations(graph, entity_id)

        # 存入缓存
        self.query_cache.put(
            cache_key,
            result,
            metadata={"entity_id": entity_id, "recommendations_count": len(result)},
        )

        return result

    def generate_security_report(self, entity_id: Optional[str] = None) -> Dict[str, Any]:
        """
        生成安全报告

        Args:
            entity_id: 实体ID，None则生成整体报告

        Returns:
            安全报告
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("security_report", {"entity_id": entity_id})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行生成
        graph = self.get_graph()
        result = self.security_advisor.generate_security_report(graph, entity_id)

        # 存入缓存
        self.query_cache.put(
            cache_key,
            result,
            metadata={
                "entity_id": entity_id,
                "report_timestamp": datetime.datetime.now().isoformat(),
            },
        )

        return result

    def save_graph(self, filepath: Optional[str] = None) -> bool:
        """
        保存图谱

        Args:
            filepath: 文件路径，None则使用默认路径

        Returns:
            是否成功保存
        """
        try:
            self.graph_store.save()

            # 导出为JSON文件（如果指定了路径）
            if filepath:
                self.graph_store.export_to_json(filepath)

            return True
        except Exception as e:
            logger.error(f"保存图谱失败: {e}")
            return False

    def load_graph(self, filepath: Optional[str] = None) -> bool:
        """
        加载图谱

        Args:
            filepath: 文件路径，None则使用默认路径

        Returns:
            是否成功加载
        """
        try:
            if filepath:
                # 从文件加载
                self.graph_store.import_from_json(filepath)
            else:
                # 从存储加载
                self.graph_store.load()

            # 加载图谱后清除所有缓存
            self.query_cache.clear()

            return True
        except Exception as e:
            logger.error(f"加载图谱失败: {e}")
            return False

    def update_graph_from_vector_db(
        self, query: str, threshold: float = 0.7
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从向量数据库更新知识图谱

        Args:
            query: 查询字符串
            threshold: 相似度阈值

        Returns:
            新添加的实体和关系列表
        """
        if not self.vector_integration:
            logger.warning("Vector integration not available")
            return [], []

        entities, relationships = self.vector_integration.update_graph_from_vectors(
            query, threshold
        )

        # 添加到图谱
        self.add_entities_and_relationships(entities, relationships)

        return entities, relationships

    def enhance_vector_db_from_graph(self) -> bool:
        """
        用知识图谱数据增强向量数据库

        Returns:
            是否成功增强
        """
        if not self.vector_integration:
            logger.warning("Vector integration not available")
            return False

        # 获取所有实体和关系
        entities = list(self.graph_store.entity_manager.entities.values())
        relationships = list(self.graph_store.entity_manager.relationships.values())

        # 增强向量数据库
        return self.vector_integration.enhance_graph_with_vectors(entities, relationships)

    def analyze_entity_centrality(self) -> Dict[str, float]:
        """
        分析实体中心性

        Returns:
            实体ID到中心性值的字典
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("centrality", {})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行分析
        graph = self.get_graph()
        result = self.reasoner.calculate_centrality(graph)

        # 存入缓存
        self.query_cache.put(cache_key, result, metadata={"nodes_count": len(result)})

        return result

    def detect_communities(self) -> Dict[str, int]:
        """
        检测社区结构

        Returns:
            节点ID到社区ID的字典
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("communities", {})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行检测
        graph = self.get_graph()
        result = self.reasoner.detect_communities(graph)

        # 存入缓存
        self.query_cache.put(
            cache_key,
            result,
            metadata={"nodes_count": len(result), "communities_count": len(set(result.values()))},
        )

        return result

    def get_entity_neighborhood(
        self, entity_id: str, depth: int = 1, rel_types: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        获取实体邻域

        Args:
            entity_id: 实体ID
            depth: 邻域深度
            rel_types: 关系类型列表

        Returns:
            邻域图信息
        """
        # 记录节点访问到热冷数据管理器
        if hasattr(self, "hot_cold_manager"):
            self.hot_cold_manager.handle_entity_access(entity_id)

        # 生成缓存键
        cache_key = CacheKey.from_neighborhood(entity_id, depth, rel_types)

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行查询
        graph = self.get_graph()
        result = self.reasoner.find_entity_neighborhood(graph, entity_id, depth, rel_types)

        # 获取优化的TTL（如果启用了热冷数据管理）
        ttl = None
        if hasattr(self, "hot_cold_manager"):
            ttl = self.hot_cold_manager.get_optimized_ttl(cache_key, self.query_cache.default_ttl)

            # 记录邻域中的所有节点和关系
            if "nodes" in result:
                for node in result["nodes"]:
                    node_id = node.get("id")
                    if node_id:
                        self.hot_cold_manager.handle_entity_access(node_id)

            if "edges" in result:
                for edge in result["edges"]:
                    source_id = edge.get("source")
                    target_id = edge.get("target")
                    relation_type = edge.get("type")
                    if source_id and target_id and relation_type:
                        self.hot_cold_manager.handle_relationship_access(
                            edge.get("id", f"{source_id}_{target_id}_{relation_type}"),
                            source_id,
                            target_id,
                            relation_type,
                        )

        # 存入缓存
        self.query_cache.put(
            cache_key,
            result,
            ttl=ttl,
            metadata={
                "entity_id": entity_id,
                "depth": depth,
                "rel_types": rel_types,
                "nodes_count": len(result.get("nodes", [])),
                "edges_count": len(result.get("edges", [])),
            },
        )

        return result

    def execute_cypher_query(self, query: str, params: Dict[str, Any] = None) -> List[Dict]:
        """
        执行Cypher查询（仅支持Neo4j存储）

        Args:
            query: Cypher查询
            params: 查询参数

        Returns:
            查询结果
        """
        if not isinstance(self.graph_store, Neo4jGraphStore):
            raise TypeError("Cypher queries are only supported with Neo4j storage")

        # 生成缓存键
        cache_key = CacheKey.from_cypher(query, params or {})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行查询
        result = self.graph_store.run_cypher_query(query, params or {})

        # 只缓存查询类型的Cypher（不缓存修改类型的查询）
        if query.strip().lower().startswith("match"):
            self.query_cache.put(
                cache_key, result, metadata={"query_type": "read", "results_count": len(result)}
            )

        return result

    def execute_cypher_like_query(self, query: str) -> Dict[str, Any]:
        """
        执行类Cypher查询

        Args:
            query: 类Cypher查询字符串

        Returns:
            查询结果
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("cypher_like", {"query": query})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 执行查询
        graph = self.get_graph()
        result = self.query_engine.execute_cypher_like_query(graph, query)

        # 存入缓存
        self.query_cache.put(cache_key, result, metadata={"query": query})

        return result

    def integrate_from_binary_analysis(
        self, analysis_result: Dict[str, Any]
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从二进制分析结果集成知识

        Args:
            analysis_result: 二进制分析结果

        Returns:
            提取的实体和关系
        """
        # 提取知识
        entities, relationships = self.extract_knowledge(analysis_result, "binary_analysis")

        # 添加到知识图谱
        self.add_entities_and_relationships(entities, relationships)

        return entities, relationships

    def integrate_from_vulnerability_report(
        self, report_data: Dict[str, Any]
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从漏洞报告集成知识

        Args:
            report_data: 漏洞报告数据

        Returns:
            提取的实体和关系
        """
        # 提取知识
        entities, relationships = self.extract_knowledge(report_data, "vulnerability_report")

        # 添加到知识图谱
        self.add_entities_and_relationships(entities, relationships)

        return entities, relationships

    def integrate_from_security_pattern(
        self, pattern_data: Dict[str, Any]
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从安全模式集成知识

        Args:
            pattern_data: 安全模式数据

        Returns:
            提取的实体和关系
        """
        # 提取知识
        entities, relationships = self.extract_knowledge(pattern_data, "security_pattern")

        # 添加到知识图谱
        self.add_entities_and_relationships(entities, relationships)

        return entities, relationships

    def integrate_knowledge_batch(
        self, data_items: List[Tuple[str, Any]]
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        批量集成知识

        Args:
            data_items: 数据项列表，每项为(数据类型, 源数据)元组

        Returns:
            提取的实体和关系
        """
        # 批量提取知识
        entities, relationships = self.extraction_pipeline.extract_batch(data_items)

        # 添加到知识图谱
        self.add_entities_and_relationships(entities, relationships)

        return entities, relationships

    def get_visualization_data(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        获取可视化数据

        Returns:
            节点列表和边列表的元组
        """
        # 生成缓存键
        cache_key = CacheKey.from_query("visualization_data", {})

        # 尝试从缓存获取
        cached_result = self.query_cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        # 获取数据
        graph = self.get_graph()

        nodes = []
        for node_id, node_data in graph.nodes(data=True):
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
            edges.append(
                {
                    "id": edge_key,
                    "source": source,
                    "target": target,
                    "type": edge_data.get("relationship_type", ""),
                    "properties": edge_data.get("properties", {}),
                }
            )

        result = (nodes, edges)

        # 存入缓存
        self.query_cache.put(
            cache_key, result, metadata={"nodes_count": len(nodes), "edges_count": len(edges)}
        )

        return result

    def get_cache_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            缓存统计信息
        """
        return self.query_cache.get_stats()

    def clear_cache(self) -> None:
        """清空缓存"""
        self.query_cache.clear()
        logger.info("已清空知识图谱查询缓存")

    def optimize_memory_usage(self) -> Dict[str, Any]:
        """
        优化内存使用

        Returns:
            优化结果
        """
        result = self.memory_optimizer.optimize_knowledge_graph()

        # 如果启用了热冷数据管理，也优化热冷数据
        if hasattr(self, "hot_cold_manager"):
            hot_cold_result = self.optimize_hot_cold_data()
            result["hot_cold_optimization"] = hot_cold_result

        return result

    def optimize_query_performance(self) -> Dict[str, Any]:
        """
        优化查询性能

        Returns:
            优化结果
        """
        result = self.memory_optimizer.optimize_query_processing()

        # 如果启用了热冷数据管理，为热点数据优化索引
        if hasattr(self, "hot_cold_manager"):
            index_result = self.hot_cold_manager.optimize_index_for_hot_data()
            result["hot_data_index_optimization"] = index_result

        return result

    def get_memory_stats(self) -> Dict[str, Any]:
        """
        获取内存使用统计

        Returns:
            内存统计信息
        """
        stats = self.memory_optimizer.get_optimization_stats()

        # 如果启用了热冷数据管理，添加热冷数据统计
        if hasattr(self, "hot_cold_manager"):
            stats["hot_cold_data_stats"] = self.hot_cold_manager.get_stats()

        return stats

    def clear_memory_caches(self) -> None:
        """清空内存缓存"""
        self.memory_optimizer.clear_optimization_caches()

        # 如果启用了热冷数据管理，也清空热冷数据缓存
        if hasattr(self, "hot_cold_manager"):
            # 刷新预测缓存
            self.hot_cold_manager.cache_strategy.flush_predicted_cache()
            # 清空温度分类器缓存
            self.hot_cold_manager.temperature_classifier.clear_cache()

        logger.info("已清空内存优化缓存")

    def optimize_hot_cold_data(self) -> Dict[str, Any]:
        """
        优化热冷数据

        Returns:
            优化结果
        """
        if not hasattr(self, "hot_cold_manager"):
            return {"status": "error", "message": "Hot/cold data manager not enabled"}

        # 执行数据迁移
        migration_result = self.hot_cold_manager.lifecycle_manager.migrate_data()

        # 预加载热点数据
        preload_result = self.hot_cold_manager.cache_strategy.preload_data(
            entity_getter=self.hot_cold_manager.get_entity,
            relationship_getter=lambda s, t, r: self.hot_cold_manager.get_relationship(
                f"{s}_{t}_{r}"
            ),
        )

        return {
            "status": "success",
            "migration_result": migration_result,
            "preload_result": preload_result,
            "timestamp": time.time(),
        }

    def close(self) -> None:
        """关闭知识图谱系统"""
        # 关闭图谱存储
        if hasattr(self.graph_store, "close"):
            self.graph_store.close()

        # 关闭向量数据库
        if self.vector_integration and hasattr(self.vector_integration.vector_db, "close"):
            self.vector_integration.vector_db.close()

        # 关闭热冷数据管理器
        if hasattr(self, "hot_cold_manager"):
            self.hot_cold_manager.shutdown()
