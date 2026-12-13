"""
LangGraph Agent Tools: Knowledge Graph Reasoning — 知识图谱推理与攻击链分析工具集
================================================================================
Auto-discovered by tool_registry.py

4 tools:
- infer_attack_chains: 基于关系推理引擎的攻击链推断
- analyze_cross_domain_threats: 跨域威胁关联分析
- discover_multi_hop_exploits: 多跳攻击路径发现
- assess_finding_confidence: 基于贝叶斯不确定性的置信度评估
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        """Fallback tool decorator"""

        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            func.__args_schema__ = args_schema
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tool_output import ArtifactRegistry, make_tool_output, standardize_tool_output


logger = logging.getLogger(__name__)

# ============================================================================
# Backend imports
# ============================================================================

try:
    from src.infrastructure.graph.core.inference.relation_inference import RelationInferenceEngine

    _HAS_RELATION_INFERENCE = True
except ImportError:
    _HAS_RELATION_INFERENCE = False
    logger.debug("RelationInferenceEngine not available")

try:
    from src.infrastructure.graph.core.inference.cross_domain.connector import CrossDomainConnector

    _HAS_CROSS_DOMAIN = True
except ImportError:
    _HAS_CROSS_DOMAIN = False
    logger.debug("CrossDomainConnector not available")

try:
    from src.infrastructure.graph.core.inference.enhanced_multihop_path_finder import (
        EnhancedMultihopPathFinder,
    )

    _HAS_MULTIHOP = True
except ImportError:
    _HAS_MULTIHOP = False
    logger.debug("EnhancedMultihopPathFinder not available")

try:
    from src.infrastructure.graph.core.inference.enhanced_uncertainty_handling import (
        BayesianUncertaintyModel,
        FuzzyReasoningEngine,
    )

    _HAS_UNCERTAINTY = True
except ImportError:
    _HAS_UNCERTAINTY = False
    logger.debug("Uncertainty handling not available")


# ============================================================================
# Input Schemas
# ============================================================================


class AttackChainInput(BaseModel):
    """攻击链推断输入"""

    findings: List[Dict[str, Any]] = Field(description="已发现的漏洞/弱点列表")
    target_type: str = Field(default="apk", description="目标类型 (apk/elf/pe/macho/web3)")
    max_chain_length: int = Field(default=5, description="最大攻击链长度")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class CrossDomainInput(BaseModel):
    """跨域威胁分析输入"""

    source_findings: List[Dict[str, Any]] = Field(description="源域发现列表 (如二进制分析结果)")
    target_domain: str = Field(
        default="application", description="目标域 (application/network/system/cloud)"
    )
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class MultiHopInput(BaseModel):
    """多跳攻击路径输入"""

    entry_point: str = Field(description="攻击入口点 (如 exported_activity, network_service)")
    target_asset: str = Field(
        default="sensitive_data", description="目标资产 (sensitive_data/root_access/key_material)"
    )
    findings: List[Dict[str, Any]] = Field(default=[], description="已知漏洞/弱点列表")
    max_hops: int = Field(default=5, description="最大跳数")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class ConfidenceInput(BaseModel):
    """置信度评估输入"""

    finding: Dict[str, Any] = Field(description="待评估的发现 (含severity/source/evidence)")
    corroborating_sources: List[Dict[str, Any]] = Field(
        default=[], description="佐证来源列表 (其他工具的相关发现)"
    )
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tool: infer_attack_chains
# ============================================================================


@tool("infer_attack_chains", args_schema=AttackChainInput)
@standardize_tool_output
def infer_attack_chains(
    findings: List[Dict[str, Any]],
    target_type: str = "apk",
    max_chain_length: int = 5,
    workspace_dir: str = "/tmp",
) -> str:
    """攻击链推断 — 基于关系推理引擎发现漏洞间的传递/对称关系，构建完整攻击链。
    将孤立的漏洞发现连接为可利用的攻击序列(permission→component→data→exfiltration)。"""
    if not _HAS_RELATION_INFERENCE:
        return {"status": "error", "error_details": "RelationInferenceEngine backend not available"}

    engine = RelationInferenceEngine()

    for i, finding in enumerate(findings[:100]):
        node_id = finding.get("id", f"finding_{i}")
        node_type = finding.get("type", "vulnerability")
        engine.add_node(node_id, node_type, metadata=finding)

    inferred = engine.infer_relations(max_depth=max_chain_length)

    chains = []
    if isinstance(inferred, dict):
        chains = inferred.get("chains", inferred.get("paths", []))
    elif isinstance(inferred, list):
        chains = inferred

    scored_chains = []
    for chain in chains[:20]:
        if isinstance(chain, dict):
            scored_chains.append(chain)
        elif isinstance(chain, list):
            scored_chains.append({"nodes": chain, "length": len(chain)})

    output = {
        "target_type": target_type,
        "input_findings": len(findings),
        "inferred_chains": len(scored_chains),
        "chains": scored_chains,
        "transitive_relations": inferred.get("transitive", 0) if isinstance(inferred, dict) else 0,
        "symmetric_relations": inferred.get("symmetric", 0) if isinstance(inferred, dict) else 0,
    }

    ArtifactRegistry.register("infer_attack_chains", output)
    return output


# ============================================================================
# Tool: analyze_cross_domain_threats
# ============================================================================


@tool("analyze_cross_domain_threats", args_schema=CrossDomainInput)
@standardize_tool_output
def analyze_cross_domain_threats(
    source_findings: List[Dict[str, Any]],
    target_domain: str = "application",
    workspace_dir: str = "/tmp",
) -> str:
    """跨域威胁关联 — 连接不同分析域的发现(二进制→应用、网络→系统等)。
    识别跨域攻击向量(如native exploit→Java层提权→数据外泄)。"""
    if not _HAS_CROSS_DOMAIN:
        return {"status": "error", "error_details": "CrossDomainConnector backend not available"}

    connector = None
    try:
        from src.infrastructure.graph.core.graph_query import GraphQuery
        from src.infrastructure.graph.core.relation_manager import RelationManager
        from src.infrastructure.graph.core.vector_storage import VectorStorageManager

        connector = CrossDomainConnector(
            relation_manager=RelationManager(),
            graph_query=GraphQuery(),
            vector_storage=VectorStorageManager(),
        )
    except (ImportError, TypeError, Exception) as init_err:
        logger.warning("CrossDomainConnector init failed (graph infra not ready): %s", init_err)

    correlations = {}
    if connector is not None:
        for finding in source_findings[:50]:
            domain = finding.get("domain", "binary")
            connector.add_finding(domain, finding)
        correlations = connector.analyze_cross_domain(target_domain=target_domain)
    else:
        domain_groups: dict[str, list] = {}
        for finding in source_findings[:50]:
            d = finding.get("domain", finding.get("tool", "unknown"))
            domain_groups.setdefault(d, []).append(finding)
        cross_pairs = []
        domains = list(domain_groups.keys())
        for i, d1 in enumerate(domains):
            for d2 in domains[i + 1 :]:
                for f1 in domain_groups[d1][:5]:
                    for f2 in domain_groups[d2][:5]:
                        if f1.get("severity") in ("critical", "high") or f2.get("severity") in (
                            "critical",
                            "high",
                        ):
                            cross_pairs.append(
                                {
                                    "source_domain": d1,
                                    "target_domain": d2,
                                    "source_finding": f1.get("title", str(f1)[:80]),
                                    "target_finding": f2.get("title", str(f2)[:80]),
                                    "risk": "high",
                                }
                            )
        correlations = {"correlations": cross_pairs, "domains": domains, "mode": "heuristic"}

    cross_domain_chains = []
    if isinstance(correlations, dict):
        cross_domain_chains = correlations.get("chains", correlations.get("correlations", []))
    elif isinstance(correlations, list):
        cross_domain_chains = correlations

    output = {
        "source_findings_count": len(source_findings),
        "target_domain": target_domain,
        "cross_domain_correlations": len(cross_domain_chains),
        "correlations": cross_domain_chains[:30],
        "domains_involved": (
            correlations.get("domains", []) if isinstance(correlations, dict) else []
        ),
        "high_risk_paths": [
            c
            for c in cross_domain_chains[:10]
            if isinstance(c, dict) and c.get("risk", "") in ("critical", "high")
        ],
    }

    ArtifactRegistry.register("analyze_cross_domain_threats", output)
    return output


# ============================================================================
# Tool: discover_multi_hop_exploits
# ============================================================================


@tool("discover_multi_hop_exploits", args_schema=MultiHopInput)
@standardize_tool_output
def discover_multi_hop_exploits(
    entry_point: str,
    target_asset: str = "sensitive_data",
    findings: Optional[List[Dict[str, Any]]] = None,
    max_hops: int = 5,
    workspace_dir: str = "/tmp",
) -> str:
    """多跳攻击路径发现 — 在知识图谱中搜索3-5跳的攻击路径。
    从攻击入口点到目标资产，通过组件间关系图发现完整利用路径。"""
    if not _HAS_MULTIHOP:
        return {
            "status": "error",
            "error_details": "EnhancedMultihopPathFinder backend not available",
        }

    finder = EnhancedMultihopPathFinder()

    if findings:
        for finding in findings[:50]:
            node_id = finding.get("id", finding.get("component", "unknown"))
            finder.add_node(node_id, metadata=finding)

    paths = finder.find_paths(
        source=entry_point,
        target=target_asset,
        max_hops=max_hops,
    )

    path_list = []
    if isinstance(paths, dict):
        path_list = paths.get("paths", [])
    elif isinstance(paths, list):
        path_list = paths

    output = {
        "entry_point": entry_point,
        "target_asset": target_asset,
        "max_hops": max_hops,
        "paths_found": len(path_list),
        "paths": path_list[:15],
        "shortest_path_length": min(
            (len(p.get("nodes", p)) if isinstance(p, dict) else len(p) for p in path_list),
            default=0,
        ),
        "exploitability": "high" if path_list else "none",
    }

    ArtifactRegistry.register("discover_multi_hop_exploits", output)
    return output


# ============================================================================
# Tool: assess_finding_confidence
# ============================================================================


@tool("assess_finding_confidence", args_schema=ConfidenceInput)
@standardize_tool_output
def assess_finding_confidence(
    finding: Dict[str, Any],
    corroborating_sources: Optional[List[Dict[str, Any]]] = None,
    workspace_dir: str = "/tmp",
) -> str:
    """发现置信度评估 — 使用贝叶斯不确定性模型和模糊推理，对漏洞发现进行置信度评分。
    结合多工具佐证、证据强度和历史数据计算综合置信度。"""
    if not _HAS_UNCERTAINTY:
        return {"status": "error", "error_details": "Uncertainty handling backend not available"}

    bayesian = BayesianUncertaintyModel()
    fuzzy = FuzzyReasoningEngine()

    prior = finding.get("confidence", 0.5)
    evidence_strength = len(corroborating_sources or []) * 0.15 + 0.3
    likelihood = min(max(evidence_strength, 0.01), 0.99)
    bayesian_score = (prior * likelihood) / (
        (prior * likelihood) + ((1 - prior) * (1 - likelihood))
    )

    fuzzy_input = {
        "severity": finding.get("severity", "medium"),
        "evidence_count": len(corroborating_sources or []),
        "tool_agreement": sum(1 for s in (corroborating_sources or []) if s.get("agrees", True)),
    }
    fuzzy_score = fuzzy.evaluate(fuzzy_input)

    if isinstance(bayesian_score, (int, float)) and isinstance(fuzzy_score, (int, float)):
        combined = 0.6 * float(bayesian_score) + 0.4 * float(fuzzy_score)
    else:
        combined = float(bayesian_score) if isinstance(bayesian_score, (int, float)) else 0.5

    output = {
        "finding_id": finding.get("id", "unknown"),
        "bayesian_confidence": (
            float(bayesian_score) if isinstance(bayesian_score, (int, float)) else bayesian_score
        ),
        "fuzzy_confidence": (
            float(fuzzy_score) if isinstance(fuzzy_score, (int, float)) else fuzzy_score
        ),
        "combined_confidence": round(combined, 4),
        "corroborating_sources": len(corroborating_sources or []),
        "confidence_level": (
            "very_high"
            if combined > 0.9
            else (
                "high"
                if combined > 0.7
                else "medium"
                if combined > 0.5
                else "low"
                if combined > 0.3
                else "very_low"
            )
        ),
        "recommendation": (
            "confirmed"
            if combined > 0.8
            else (
                "likely_true"
                if combined > 0.6
                else "needs_verification"
                if combined > 0.4
                else "likely_false"
            )
        ),
    }

    ArtifactRegistry.register("assess_finding_confidence", output)
    return output
