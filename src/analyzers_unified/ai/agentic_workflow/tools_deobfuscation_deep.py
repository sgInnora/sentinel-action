"""
LangGraph Agent Tools: Deobfuscation Deep — 深度反混淆与图分析工具集
================================================================
Auto-discovered by tool_registry.py

5 tools:
- deobfuscate_dexguard: DexGuard专用反混淆
- analyze_binary_advanced: 高级二进制分析
- extract_graph_knowledge: 图谱知识提取
- apply_security_rules: 安全规则引擎
- complete_relation_inference: 关系推理补全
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
    from src.analyzers_unified.deobfuscation.dexguard_deobfuscator import DexGuardDeobfuscator

    _HAS_DEXGUARD = True
except ImportError:
    _HAS_DEXGUARD = False

try:
    from src.analyzers_unified.dynamic_analyzer.advanced_binary_analyzer import (
        AdvancedBinaryAnalyzer,
    )

    _HAS_ADVANCED_BINARY = True
except ImportError:
    _HAS_ADVANCED_BINARY = False

try:
    from src.infrastructure.graph.core.inference.extraction_engine import ExtractionEngine

    _HAS_EXTRACTION = True
except ImportError:
    _HAS_EXTRACTION = False

try:
    from src.infrastructure.graph.core.inference.rule_engine_enhancement import EnhancedRuleEngine

    _HAS_RULE_ENGINE = True
except ImportError:
    _HAS_RULE_ENGINE = False

try:
    from src.infrastructure.graph.core.inference.relation_inference_completion import (
        RelationInferenceCompleter,
    )

    _HAS_RELATION_COMPLETER = True
except ImportError:
    _HAS_RELATION_COMPLETER = False


# ============================================================================
# Input Schemas
# ============================================================================


class DexGuardInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class AdvancedBinaryInput(BaseModel):
    binary_path: str = Field(description="二进制文件路径")
    analysis_depth: str = Field(default="deep", description="分析深度 (quick/standard/deep)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class GraphExtractionInput(BaseModel):
    graph_data: Dict[str, Any] = Field(description="图谱数据")
    extraction_type: str = Field(
        default="vulnerability", description="提取类型 (vulnerability/relation/pattern)"
    )
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class RuleEngineInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="发现列表")
    rule_set: str = Field(default="default", description="规则集 (default/strict/custom)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class RelationCompleteInput(BaseModel):
    graph_data: Dict[str, Any] = Field(description="图谱数据")
    completion_type: str = Field(
        default="transitive", description="补全类型 (transitive/symmetric/inverse)"
    )
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tools
# ============================================================================


@tool("deobfuscate_dexguard", args_schema=DexGuardInput)
@standardize_tool_output
def deobfuscate_dexguard(
    apk_path: str,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """DexGuard专用反混淆 — 针对DexGuard保护的APK执行字符串解密+类名恢复+控制流还原。"""
    if not _HAS_DEXGUARD:
        return {"success": False, "error": "DexGuardDeobfuscator not available", "status": "error"}
    try:
        deobfuscator = DexGuardDeobfuscator()
        result = deobfuscator.deobfuscate(apk_path)
        strings_decrypted = (
            result.get("strings_decrypted", 0)
            if isinstance(result, dict)
            else getattr(result, "strings_decrypted", 0)
        )
        classes_renamed = (
            result.get("classes_renamed", 0)
            if isinstance(result, dict)
            else getattr(result, "classes_renamed", 0)
        )
        output = {
            "strings_decrypted": strings_decrypted,
            "classes_renamed": classes_renamed,
            "apk_path": apk_path,
            "deobfuscated_code": (
                result.get("code", "") if isinstance(result, dict) else getattr(result, "code", "")
            ),
        }
        ArtifactRegistry.register("deobfuscate_dexguard", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("DexGuard deobfuscation failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("analyze_binary_advanced", args_schema=AdvancedBinaryInput)
@standardize_tool_output
def analyze_binary_advanced(
    binary_path: str,
    analysis_depth: str = "deep",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """高级二进制分析 — 模式识别+符号恢复+数据流追踪的深度二进制分析。"""
    if not _HAS_ADVANCED_BINARY:
        return {
            "success": False,
            "error": "AdvancedBinaryAnalyzer not available",
            "status": "error",
        }
    try:
        analyzer = AdvancedBinaryAnalyzer()
        result = analyzer.analyze(binary_path, depth=analysis_depth)
        findings = (
            result.get("findings", [])
            if isinstance(result, dict)
            else getattr(result, "findings", [])
        )
        symbols = (
            result.get("symbols", [])
            if isinstance(result, dict)
            else getattr(result, "symbols", [])
        )
        output = {
            "findings_count": len(findings),
            "symbols_recovered": len(symbols),
            "findings": findings[:50],
            "symbols": symbols[:50],
            "binary_path": binary_path,
            "analysis_depth": analysis_depth,
        }
        ArtifactRegistry.register("analyze_binary_advanced", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Advanced binary analysis failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("extract_graph_knowledge", args_schema=GraphExtractionInput)
@standardize_tool_output
def extract_graph_knowledge(
    graph_data: Dict[str, Any],
    extraction_type: str = "vulnerability",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """从安全分析图中提取结构化知识 — 漏洞模式/关系/攻击模式提取。"""
    if not _HAS_EXTRACTION:
        return {"success": False, "error": "ExtractionEngine not available", "status": "error"}
    try:
        engine = ExtractionEngine()
        result = engine.extract(graph_data, extraction_type=extraction_type)
        extracted = (
            result.get("extracted", [])
            if isinstance(result, dict)
            else getattr(result, "extracted", [])
        )
        output = {
            "extracted_count": len(extracted),
            "extracted": extracted[:50],
            "extraction_type": extraction_type,
        }
        ArtifactRegistry.register("extract_graph_knowledge", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Graph knowledge extraction failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("apply_security_rules", args_schema=RuleEngineInput)
@standardize_tool_output
def apply_security_rules(
    findings: List[Dict[str, Any]],
    rule_set: str = "default",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """应用安全规则引擎 — 基于规则的漏洞检测+合规检查+风险评级。"""
    if not _HAS_RULE_ENGINE:
        return {"success": False, "error": "EnhancedRuleEngine not available", "status": "error"}
    try:
        # 创建基础规则引擎（需要relation_manager和graph_query）
        try:
            from src.infrastructure.graph.core.graph_query import GraphQuery
            from src.infrastructure.graph.core.relation_manager import RelationManager

            relation_manager = RelationManager()
            graph_query = GraphQuery()
            from src.infrastructure.graph.core.inference.rule_engine import RuleEngine

            base_engine = RuleEngine(relation_manager=relation_manager, graph_query=graph_query)
        except Exception:
            # 如果无法创建完整的引擎，返回错误
            return {"success": False, "error": "无法初始化基础规则引擎", "status": "error"}

        engine = EnhancedRuleEngine(base_engine=base_engine)
        # EnhancedRuleEngine没有apply方法,使用base_engine的规则直接匹配findings
        all_rules = (
            base_engine.get_rules_by_type(rule_set)
            if rule_set != "default"
            else list(base_engine.rules.values())
            if hasattr(base_engine, "rules")
            else []
        )
        matches = []
        violations = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            for rule in all_rules:
                if rule.matches(finding):
                    matches.append(
                        {
                            "finding_title": finding.get("title", ""),
                            "rule_id": rule.id,
                            "rule_name": rule.name,
                        }
                    )
                    if hasattr(rule, "rule_type") and str(rule.rule_type) == "constraint":
                        violations.append(
                            {"finding_title": finding.get("title", ""), "rule_id": rule.id}
                        )
        output = {
            "rules_matched": len(matches),
            "violations_found": len(violations),
            "matches": matches[:50],
            "violations": violations[:30],
            "rule_set": rule_set,
        }
        ArtifactRegistry.register("apply_security_rules", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Security rules application failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("complete_relation_inference", args_schema=RelationCompleteInput)
@standardize_tool_output
def complete_relation_inference(
    graph_data: Dict[str, Any],
    completion_type: str = "transitive",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """安全知识图谱关系推理补全 — 推断传递/对称/逆向关系，补全缺失边。"""
    if not _HAS_RELATION_COMPLETER:
        return {
            "success": False,
            "error": "RelationInferenceCompleter not available",
            "status": "error",
        }
    try:
        completer = RelationInferenceCompleter()
        result = completer.complete(graph_data, completion_type=completion_type)
        new_relations = (
            result.get("new_relations", [])
            if isinstance(result, dict)
            else getattr(result, "new_relations", [])
        )
        output = {
            "new_relations_inferred": len(new_relations),
            "new_relations": new_relations[:50],
            "completion_type": completion_type,
        }
        ArtifactRegistry.register("complete_relation_inference", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Relation inference completion failed")
        return {"success": False, "error": str(e), "status": "error"}
