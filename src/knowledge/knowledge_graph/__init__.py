"""
知识图谱模块
提供实体关系建模、知识推理和可视化交互功能。
"""

from .app_graph_builder import ApkAnalysisData, AppComponentInfo, AppGraph, AppGraphBuilder
from .attack_chain_detector import (
    AttackChain,
    AttackChainDetector,
    AttackChainPattern,
    AttackChainStep,
    SeverityLevel,
    detect_attack_chains,
)
from .entity_model import Entity, EntityType, KnowledgeEntityManager, Relationship, RelationshipType
from .graph_builder import KnowledgeGraphBuilder
from .graph_query import KnowledgeGraphQuery
from .graph_store import GraphStore, KnowledgeGraphStore
from .inference_engine import KnowledgeInferenceEngine
from .visualizer import KnowledgeGraphVisualizer


__all__ = [
    "Entity",
    "Relationship",
    "EntityType",
    "RelationshipType",
    "KnowledgeEntityManager",
    "KnowledgeGraphStore",
    "GraphStore",
    "KnowledgeGraphBuilder",
    "KnowledgeGraphQuery",
    "KnowledgeGraphVisualizer",
    "KnowledgeInferenceEngine",
    # APP行为图谱
    "AppGraphBuilder",
    "AppGraph",
    "ApkAnalysisData",
    "AppComponentInfo",
    # 攻击链检测
    "AttackChainDetector",
    "AttackChain",
    "AttackChainPattern",
    "AttackChainStep",
    "SeverityLevel",
    "detect_attack_chains",
]
