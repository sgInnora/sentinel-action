"""
知识图谱模块

提供知识图谱功能的核心实现和API，包括实体关系建模、向量数据库集成、
知识提取和查询功能。

主要组件:
- core: 核心功能模块
- api: API接口
- query: 查询引擎
- visualization: 可视化组件

版本: 1.0.0
"""

from .core import (
    EmbeddingConfig,
    EntityAttribute,
    EntityModel,
    EntityType,
    ExtractionConfig,
    ExtractionResult,
    ExtractionSource,
    KnowledgeExtractionEngine,
    RelationAttribute,
    RelationModel,
    RelationType,
    SearchResult,
    VectorStorageManager,
)


__all__ = [
    # 核心模型
    "EntityModel",
    "EntityType",
    "EntityAttribute",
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
]

__version__ = "0.3.8-beta"
