"""
LangGraph Agent Tools: Knowledge Intelligence — 知识图谱智能分析工具集
=====================================================================
Auto-discovered by tool_registry.py

5 tools:
- extract_security_knowledge: 安全知识提取
- detect_app_anomaly: 应用异常检测
- detect_attack_chain_from_kg: 知识图谱攻击链检测
- generate_security_advisory: 安全建议生成
- reason_over_graph: 图谱推理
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
    from src.knowledge.knowledge_extractor import KnowledgeExtractor

    _HAS_KNOWLEDGE_EXTRACTOR = True
except ImportError:
    _HAS_KNOWLEDGE_EXTRACTOR = False

try:
    from src.knowledge.app_anomaly_detector import AppAnomalyDetector

    _HAS_ANOMALY_DETECTOR = True
except ImportError:
    _HAS_ANOMALY_DETECTOR = False

try:
    from src.knowledge.attack_chain_detector import AttackChainDetector

    _HAS_ATTACK_CHAIN = True
except ImportError:
    _HAS_ATTACK_CHAIN = False

try:
    from src.knowledge.security_advisor import SecurityAdvisor

    _HAS_SECURITY_ADVISOR = True
except ImportError:
    _HAS_SECURITY_ADVISOR = False

try:
    from src.infrastructure.graph.core.inference.reasoning import GraphReasoner

    _HAS_GRAPH_REASONER = True
except ImportError:
    _HAS_GRAPH_REASONER = False


# ============================================================================
# Input Schemas
# ============================================================================


class ExtractKnowledgeInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="分析发现列表")
    target_type: str = Field(default="apk", description="目标类型")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class AnomalyInput(BaseModel):
    app_data: Dict[str, Any] = Field(
        default_factory=dict, description="应用行为数据(可空，从动态分析自动提取)"
    )
    apk_path: Optional[str] = Field(default=None, description="APK文件路径(用于自动提取行为数据)")
    baseline: str = Field(default="default", description="基线配置")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class AttackChainKGInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="漏洞发现列表")
    graph_data: Dict[str, Any] = Field(default={}, description="知识图谱数据")
    max_depth: int = Field(default=5, description="最大搜索深度")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class AdvisoryInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="分析发现列表")
    severity_threshold: str = Field(default="medium", description="严重性阈值")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class GraphReasonInput(BaseModel):
    query: str = Field(description="推理查询")
    reasoning_type: str = Field(
        default="deductive", description="推理类型 (deductive/inductive/abductive)"
    )
    max_depth: int = Field(default=3, description="最大推理深度")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tools
# ============================================================================


@tool("extract_security_knowledge", args_schema=ExtractKnowledgeInput)
@standardize_tool_output
def extract_security_knowledge(
    findings: List[Dict[str, Any]],
    target_type: str = "apk",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """从分析结果中提取结构化安全知识，构建知识图谱节点和关系。"""
    if not _HAS_KNOWLEDGE_EXTRACTOR:
        return {"success": False, "error": "KnowledgeExtractor not available", "status": "error"}
    try:
        extractor = KnowledgeExtractor()
        result = extractor.extract(findings, target_type=target_type)
        entities = (
            result.get("entities", [])
            if isinstance(result, dict)
            else getattr(result, "entities", [])
        )
        relations = (
            result.get("relations", [])
            if isinstance(result, dict)
            else getattr(result, "relations", [])
        )
        output = {
            "entities_extracted": len(entities),
            "relations_extracted": len(relations),
            "entities": entities[:50],
            "relations": relations[:50],
            "target_type": target_type,
        }
        ArtifactRegistry.register("extract_security_knowledge", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Knowledge extraction failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("detect_app_anomaly", args_schema=AnomalyInput)
@standardize_tool_output
def detect_app_anomaly(
    app_data: Optional[Dict[str, Any]] = None,
    apk_path: Optional[str] = None,
    baseline: str = "default",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """检测应用行为中的异常模式 — 基于基线对比的异常行为识别。"""
    # G-BUG: Schema有apk_path但函数签名缺失 → LLM传apk_path时报错
    if not app_data:
        app_data = {}
    if apk_path and not app_data:
        app_data = {"apk_path": apk_path, "source": "auto_extract"}
    if not _HAS_ANOMALY_DETECTOR:
        return {"success": False, "error": "AppAnomalyDetector not available", "status": "error"}
    try:
        detector = AppAnomalyDetector()
        result = detector.detect(app_data, baseline=baseline)
        anomalies = (
            result.get("anomalies", [])
            if isinstance(result, dict)
            else getattr(result, "anomalies", [])
        )
        risk_score = (
            result.get("risk_score", 0.0)
            if isinstance(result, dict)
            else getattr(result, "risk_score", 0.0)
        )
        output = {
            "anomalies_found": len(anomalies),
            "risk_score": float(risk_score),
            "anomalies": anomalies[:30],
            "baseline": baseline,
        }
        ArtifactRegistry.register("detect_app_anomaly", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Anomaly detection failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("detect_attack_chain_from_kg", args_schema=AttackChainKGInput)
@standardize_tool_output
def detect_attack_chain_from_kg(
    findings: List[Dict[str, Any]],
    graph_data: Optional[Dict[str, Any]] = None,
    max_depth: int = 5,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """从知识图谱数据中检测攻击链 — 基于图遍历的攻击路径发现。"""
    if not _HAS_ATTACK_CHAIN:
        return {"success": False, "error": "AttackChainDetector not available", "status": "error"}
    try:
        detector = AttackChainDetector()
        result = detector.detect(findings, graph_data=graph_data or {}, max_depth=max_depth)
        chains = (
            result.get("chains", []) if isinstance(result, dict) else getattr(result, "chains", [])
        )
        output = {
            "chains_found": len(chains),
            "chains": chains[:20],
            "max_depth": max_depth,
            "input_findings": len(findings),
        }
        ArtifactRegistry.register("detect_attack_chain_from_kg", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Attack chain detection failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("generate_security_advisory", args_schema=AdvisoryInput)
@standardize_tool_output
def generate_security_advisory(
    findings: List[Dict[str, Any]],
    severity_threshold: str = "medium",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """生成安全建议报告 — 基于发现结果的修复优先级排序和建议生成。"""
    if not _HAS_SECURITY_ADVISOR:
        return {"success": False, "error": "SecurityAdvisor not available", "status": "error"}
    try:
        advisor = SecurityAdvisor()
        result = advisor.generate(findings, severity_threshold=severity_threshold)
        advisories = (
            result.get("advisories", [])
            if isinstance(result, dict)
            else getattr(result, "advisories", [])
        )
        output = {
            "advisories_count": len(advisories),
            "advisories": advisories[:30],
            "severity_threshold": severity_threshold,
        }
        ArtifactRegistry.register("generate_security_advisory", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Security advisory generation failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("reason_over_graph", args_schema=GraphReasonInput)
@standardize_tool_output
def reason_over_graph(
    query: str,
    reasoning_type: str = "deductive",
    max_depth: int = 3,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """对安全知识图谱执行推理 — 演绎/归纳/溯因推理发现隐含关系。"""
    if not _HAS_GRAPH_REASONER:
        return {"success": False, "error": "GraphReasoner not available", "status": "error"}
    try:
        reasoner = GraphReasoner()
        result = reasoner.reason(query, reasoning_type=reasoning_type, max_depth=max_depth)
        conclusions = (
            result.get("conclusions", [])
            if isinstance(result, dict)
            else getattr(result, "conclusions", [])
        )
        confidence = (
            result.get("confidence", 0.0)
            if isinstance(result, dict)
            else getattr(result, "confidence", 0.0)
        )
        output = {
            "conclusions_count": len(conclusions),
            "conclusions": conclusions[:20],
            "confidence": float(confidence),
            "reasoning_type": reasoning_type,
            "query": query,
        }
        ArtifactRegistry.register("reason_over_graph", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Graph reasoning failed")
        return {"success": False, "error": str(e), "status": "error"}
