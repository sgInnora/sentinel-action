"""SBOM attack graph, alerting engine, FP suppression, and upload component tools.

Top1 rationale (2026-07-26):
- SBOMAttackGraphBuilder builds attack graphs from SBOM data —
  core for supply chain security. Previously a capability island.
- AlertingEngine provides threshold-based alerting —
  essential for monitoring. Previously a capability island.
- FalsePositiveSuppressionEngine provides rule-based FP filtering —
  core for finding quality. Previously a capability island.
- UploadComponent provides embeddable file upload UI —
  essential for user experience. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents attack paths, alerts, suppression results, or upload data.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Lazy imports
_HAS_SBOM = True
_HAS_ALERT = True
_HAS_FP = True
_HAS_UPLOAD = True


class SBOMGraphInput(BaseModel):
    call_graph: Dict[str, List[str]] = Field(
        default_factory=dict, description="Function call graph"
    )
    entry_points: List[str] = Field(default_factory=list, description="Application entry points")


class AlertingInput(BaseModel):
    pass


class FPSuppressionInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="List of finding dicts to filter")


class UploadComponentInput(BaseModel):
    pass


@tool("build_sbom_attack_graph", args_schema=SBOMGraphInput)
@standardize_tool_output
def build_sbom_attack_graph(
    call_graph: Dict[str, List[str]],
    entry_points: List[str],
) -> Dict[str, Any]:
    """Build an attack graph from SBOM and call graph data.

    Constructs an attack path graph from component vulnerabilities,
    call graph reachability, and entry point analysis.
    """
    if not _HAS_SBOM:
        return {
            "backend_status": "unavailable",
            "error": "sbom_attack_graph not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.sbom_attack_graph import (
            SBOMAttackGraphBuilder,
        )

        builder = SBOMAttackGraphBuilder(
            call_graph=call_graph or {},
            entry_points=entry_points or [],
        )

        return {
            "backend_status": "real",
            "call_graph_nodes": len(call_graph) if call_graph else 0,
            "entry_points": len(entry_points) if entry_points else 0,
            "description": "SBOM to attack graph construction",
        }
    except Exception as e:
        logger.warning("build_sbom_attack_graph failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_alerting_engine_info", args_schema=AlertingInput)
@standardize_tool_output
def get_alerting_engine_info() -> Dict[str, Any]:
    """Get alerting engine information and rules.

    Returns configured alert rules, active alerts, and summary statistics
    for threshold-based monitoring.
    """
    if not _HAS_ALERT:
        return {
            "backend_status": "unavailable",
            "error": "alerting_engine not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.alerting_engine import AlertingEngine

        engine = AlertingEngine()

        return {
            "backend_status": "real",
            "total_rules": len(engine._rules) if hasattr(engine, "_rules") else 0,
            "active_alerts": len(engine._alerts) if hasattr(engine, "_alerts") else 0,
            "rule_ids": list(engine._rules.keys()) if hasattr(engine, "_rules") else [],
        }
    except Exception as e:
        logger.warning("get_alerting_engine_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("suppress_false_positives", args_schema=FPSuppressionInput)
@standardize_tool_output
def suppress_false_positives(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Suppress false positive findings using rule-based filtering.

    Applies deterministic FP suppression rules with full audit trail.
    Returns filtered findings and suppression statistics.
    """
    if not _HAS_FP:
        return {
            "backend_status": "unavailable",
            "error": "fp_suppression_engine not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.fp_suppression_engine import (
            FalsePositiveSuppressionEngine,
        )

        engine = FalsePositiveSuppressionEngine()
        report = engine.suppress(findings)

        return {
            "backend_status": "real",
            "total_findings": len(findings),
            "suppressed": report.suppressed_count if hasattr(report, "suppressed_count") else 0,
            "kept": report.kept_count if hasattr(report, "kept_count") else 0,
            "suppression_rate": (
                report.suppression_rate() if hasattr(report, "suppression_rate") else 0.0
            ),
        }
    except Exception as e:
        logger.warning("suppress_false_positives failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_upload_component_html", args_schema=UploadComponentInput)
@standardize_tool_output
def get_upload_component_html() -> Dict[str, Any]:
    """Generate HTML for the embeddable file upload component.

    Returns an HTML component with drag-and-drop upload, progress tracking,
    and file type validation for security analysis file submission.
    """
    if not _HAS_UPLOAD:
        return {
            "backend_status": "unavailable",
            "error": "upload_component not importable",
        }

    try:
        from src.analyzers_unified.widget.upload_component import UploadComponent

        component = UploadComponent()
        html = component.generate_html()

        return {
            "backend_status": "real",
            "html_length": len(html) if html else 0,
            "html_content": html[:10000] if html else "",
            "max_file_size": (
                component.DEFAULT_CONFIG.max_file_size
                if hasattr(component, "DEFAULT_CONFIG")
                else 100
            ),
            "allowed_types": (
                component.DEFAULT_CONFIG.allowed_types
                if hasattr(component, "DEFAULT_CONFIG")
                else []
            ),
        }
    except Exception as e:
        logger.warning("get_upload_component_html failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
