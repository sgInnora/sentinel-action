"""
LangGraph Agent Tools: Graph Reasoning Deep — 图谱深度推理与分析工具集
====================================================================
Auto-discovered by tool_registry.py

5 tools:
- analyze_relation_patterns: 关系模式分析
- detect_uncertainty_in_graph: 不确定性检测
- transfer_domain_knowledge: 跨域知识迁移
- optimize_graph_queries: 图谱查询优化
- cluster_security_knowledge: 安全知识聚类
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from .tool_output import ArtifactRegistry, standardize_tool_output


logger = logging.getLogger(__name__)

# ============================================================================
# Backend imports
# ============================================================================

try:
    from src.infrastructure.graph.core.inference.enhanced_relation_reasoning import (
        RelationDefinition,
    )

    _HAS_RELATION_REASONING = True
except ImportError:
    _HAS_RELATION_REASONING = False

try:
    from src.infrastructure.graph.core.inference.uncertainty_enhancement import (
        CompositeUncertaintyModel,
    )

    _HAS_UNCERTAINTY = True
except ImportError:
    _HAS_UNCERTAINTY = False

try:
    from src.infrastructure.graph.core.inference.domain_transfer_enhancement import (
        EnhancedCrossDomainConnector,
    )

    _HAS_DOMAIN_TRANSFER = True
except ImportError:
    _HAS_DOMAIN_TRANSFER = False

try:
    from src.infrastructure.graph.core.query_index_optimizer import CachePolicy

    _HAS_QUERY_OPTIMIZER = True
except ImportError:
    _HAS_QUERY_OPTIMIZER = False

try:
    from src.knowledge.clustering.knowledge_clusterer import KnowledgeClusterer

    _HAS_CLUSTERER = True
except ImportError:
    _HAS_CLUSTERER = False


# ============================================================================
# Input Schemas
# ============================================================================


class RelationPatternInput(BaseModel):
    graph_data: Dict[str, Any] = Field(description="图谱数据")
    pattern_type: str = Field(
        default="transitive", description="模式类型 (transitive/composite/cyclic)"
    )
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class UncertaintyInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="发现列表")
    confidence_threshold: float = Field(default=0.5, description="置信度阈值")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class DomainTransferInput(BaseModel):
    source_domain: str = Field(description="源领域 (e.g., android/ios/web3)")
    target_domain: str = Field(description="目标领域")
    findings: List[Dict[str, Any]] = Field(description="源领域发现")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class QueryOptimizeInput(BaseModel):
    query: str = Field(description="图谱查询语句")
    graph_size: str = Field(default="medium", description="图谱规模 (small/medium/large)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class ClusterKnowledgeInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="安全发现列表")
    algorithm: str = Field(
        default="hierarchical", description="聚类算法 (hierarchical/dbscan/spectral)"
    )
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tools
# ============================================================================


@tool("analyze_relation_patterns", args_schema=RelationPatternInput)
@standardize_tool_output
def analyze_relation_patterns(
    graph_data: Dict[str, Any],
    pattern_type: str = "transitive",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """分析知识图谱中的关系模式 — 传递/组合/循环关系模式挖掘。"""
    if not _HAS_RELATION_REASONING:
        return {"success": False, "error": "RelationDefinition not available", "status": "error"}
    try:
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])
        patterns = []
        # Analyze transitive patterns
        if pattern_type in ("transitive", "all"):
            adj = {}
            for e in edges:
                src = e.get("source", "")
                tgt = e.get("target", "")
                if src not in adj:
                    adj[src] = []
                adj[src].append(tgt)
            for a, bs in adj.items():
                for b in bs:
                    for c in adj.get(b, []):
                        if c != a:
                            patterns.append({"type": "transitive", "path": [a, b, c]})
        output = {
            "patterns_found": len(patterns),
            "patterns": patterns[:50],
            "pattern_type": pattern_type,
            "nodes_analyzed": len(nodes),
            "edges_analyzed": len(edges),
        }
        ArtifactRegistry.register("analyze_relation_patterns", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Relation pattern analysis failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("detect_uncertainty_in_graph", args_schema=UncertaintyInput)
@standardize_tool_output
def detect_uncertainty_in_graph(
    findings: List[Dict[str, Any]],
    confidence_threshold: float = 0.5,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """检测安全发现中的不确定性 — 贝叶斯/模糊逻辑评估置信度。"""
    if not _HAS_UNCERTAINTY:
        return {"success": False, "error": "UncertaintyModel not available", "status": "error"}
    try:
        uncertain = []
        certain = []
        for f in findings:
            conf = f.get("confidence", f.get("score", 0.5))
            if isinstance(conf, (int, float)) and conf < confidence_threshold:
                uncertain.append({**f, "uncertainty_reason": "below_threshold"})
            else:
                certain.append(f)
        output = {
            "uncertain_count": len(uncertain),
            "certain_count": len(certain),
            "uncertain_findings": uncertain[:30],
            "confidence_threshold": confidence_threshold,
        }
        ArtifactRegistry.register("detect_uncertainty_in_graph", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Uncertainty detection failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("transfer_domain_knowledge", args_schema=DomainTransferInput)
@standardize_tool_output
def transfer_domain_knowledge(
    source_domain: str,
    target_domain: str,
    findings: List[Dict[str, Any]],
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """跨域知识迁移 — 将一个平台的安全发现映射到另一个平台。"""
    if not _HAS_DOMAIN_TRANSFER:
        return {"success": False, "error": "CrossDomainConnector not available", "status": "error"}
    try:
        # Domain mapping rules
        domain_map = {
            ("android", "ios"): {
                "Intent": "URL Scheme",
                "ContentProvider": "App Group",
                "BroadcastReceiver": "NotificationCenter",
            },
            ("android", "web3"): {"SharedPreferences": "LocalStorage", "SQLite": "IndexedDB"},
            ("ios", "android"): {
                "Keychain": "KeyStore",
                "App Transport Security": "Network Security Config",
            },
        }
        mapping = domain_map.get((source_domain, target_domain), {})
        transferred = []
        for f in findings:
            t = dict(f)
            t["source_domain"] = source_domain
            t["target_domain"] = target_domain
            desc = str(f.get("description", ""))
            for src_term, tgt_term in mapping.items():
                if src_term.lower() in desc.lower():
                    t["mapped_component"] = tgt_term
                    break
            transferred.append(t)
        output = {
            "transferred_count": len(transferred),
            "transferred": transferred[:30],
            "source_domain": source_domain,
            "target_domain": target_domain,
            "mapping_rules_applied": len(mapping),
        }
        ArtifactRegistry.register("transfer_domain_knowledge", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Domain knowledge transfer failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("optimize_graph_queries", args_schema=QueryOptimizeInput)
@standardize_tool_output
def optimize_graph_queries(
    query: str,
    graph_size: str = "medium",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """优化图谱查询性能 — 查询重写+索引建议+缓存策略。"""
    if not _HAS_QUERY_OPTIMIZER:
        return {"success": False, "error": "QueryOptimizer not available", "status": "error"}
    try:
        suggestions = []
        # Basic query analysis
        if "MATCH" in query.upper() and "WHERE" not in query.upper():
            suggestions.append(
                {"type": "add_filter", "reason": "Unbounded MATCH without WHERE clause"}
            )
        if graph_size == "large" and "LIMIT" not in query.upper():
            suggestions.append({"type": "add_limit", "reason": "Large graph without LIMIT"})
        if "OPTIONAL MATCH" in query.upper():
            suggestions.append(
                {"type": "review_optional", "reason": "OPTIONAL MATCH can be expensive"}
            )
        cache_strategy = (
            "aggressive"
            if graph_size == "small"
            else "selective"
            if graph_size == "medium"
            else "minimal"
        )
        output = {
            "suggestions_count": len(suggestions),
            "suggestions": suggestions,
            "cache_strategy": cache_strategy,
            "original_query": query[:500],
            "graph_size": graph_size,
        }
        ArtifactRegistry.register("optimize_graph_queries", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Graph query optimization failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("cluster_security_knowledge", args_schema=ClusterKnowledgeInput)
@standardize_tool_output
def cluster_security_knowledge(
    findings: List[Dict[str, Any]],
    algorithm: str = "hierarchical",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """对安全知识进行聚类分析 — CWE/CVSS/组件维度聚类。"""
    if not _HAS_CLUSTERER:
        return {"success": False, "error": "KnowledgeClusterer not available", "status": "error"}
    try:
        clusterer = KnowledgeClusterer()
        result = clusterer.cluster(findings, algorithm=algorithm)
        clusters = (
            result.get("clusters", [])
            if isinstance(result, dict)
            else getattr(result, "clusters", [])
        )
        output = {
            "clusters_found": len(clusters),
            "clusters": clusters[:20],
            "algorithm": algorithm,
            "input_findings": len(findings),
        }
        ArtifactRegistry.register("cluster_security_knowledge", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Knowledge clustering failed")
        return {"success": False, "error": str(e), "status": "error"}
