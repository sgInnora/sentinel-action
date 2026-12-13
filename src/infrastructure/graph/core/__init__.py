"""
知识图谱核心模块

提供知识图谱的核心功能，包括实体关系建模、向量存储管理、知识提取、查询API和性能优化。

主要组件:
- EntityModel: 实体模型，定义知识图谱中的实体
- RelationModel: 关系模型，定义实体间的关系
- VectorStorageManager: 向量存储管理器，集成ChromaDB
- KnowledgeExtractionEngine: 知识提取引擎，从原始数据中提取知识
- QueryIndexOptimizer: 查询索引优化器，提供高效的多层缓存和索引结构
- RelationQueryOptimizer: 关系查询优化器，加速关系查询

版本: 1.1.0
"""

from .cache_decorators import (
    cached_entity_query,
    cached_inference_query,
    cached_neighborhood_query,
    cached_path_query,
    cached_query,
    cached_relation_query,
)
from .entity_model import EntityAttribute, EntityModel, EntityType
from .extraction_engine import (
    ExtractionConfig,
    ExtractionResult,
    ExtractionSource,
    KnowledgeExtractionEngine,
)
from .hot_relation_analyzer import HotRelationAnalyzer

# 导出查询优化组件
from .query_index_optimizer import (
    CacheEntry,
    CacheKey,
    MultiLayerCache,
    QueryIndexOptimizer,
    RelationIndex,
)
from .relation_model import RelationAttribute, RelationModel, RelationType
from .relation_query_optimizer import RelationQueryOptimizer
from .vector_storage import EmbeddingConfig, SearchResult, VectorStorageManager


__all__ = [
    # 实体模型
    "EntityModel",
    "EntityType",
    "EntityAttribute",
    # 关系模型
    "RelationModel",
    "RelationType",
    "RelationAttribute",
    # 向量存储
    "VectorStorageManager",
    "EmbeddingConfig",
    "SearchResult",
    # 知识提取
    "KnowledgeExtractionEngine",
    "ExtractionConfig",
    "ExtractionSource",
    "ExtractionResult",
    # 查询优化
    "QueryIndexOptimizer",
    "CacheKey",
    "CacheEntry",
    "MultiLayerCache",
    "RelationIndex",
    "RelationQueryOptimizer",
    "cached_query",
    "cached_relation_query",
    "cached_entity_query",
    "cached_path_query",
    "cached_neighborhood_query",
    "cached_inference_query",
    "HotRelationAnalyzer",
]

__version__ = "0.3.8-beta"
