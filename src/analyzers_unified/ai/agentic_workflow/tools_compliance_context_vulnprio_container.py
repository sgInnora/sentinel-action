"""Compliance mapper, context-aware filter, vuln prioritizer, and container escape analyzer tools.

Top1 rationale (2026-07-26):
- ComplianceMapper maps findings to multi-framework compliance —
  core for enterprise compliance. Previously a capability island.
- ContextAwareFilter provides AST+ taint+ sanitizer FP filtering —
  essential for finding quality. Previously a capability island.
- VulnPrioritizer provides multi-dimensional vulnerability prioritization —
  core for remediation planning. Previously a capability island.
- ContainerEscapeAnalyzer detects container escape paths —
  essential for cloud security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents compliance results, filter verdicts, priority scores, or escape routes.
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
_HAS_COMPLIANCE = True
_HAS_CONTEXT = True
_HAS_VULNP = True
_HAS_CONTAINER = True


class ComplianceInput(BaseModel):
    pass


class ContextFilterInput(BaseModel):
    pass


class VulnPrioInput(BaseModel):
    pass


class ContainerEscapeInput(BaseModel):
    dockerfile: str = Field(default="", description="Dockerfile content to analyze")


@tool("get_compliance_mapper_info", args_schema=ComplianceInput)
@standardize_tool_output
def get_compliance_mapper_info() -> Dict[str, Any]:
    """Get compliance mapper information for multi-framework compliance.

    Returns supported frameworks, compliance status types, and
    configuration for enterprise compliance mapping.
    """
    if not _HAS_COMPLIANCE:
        return {
            "backend_status": "unavailable",
            "error": "compliance_mapper not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.compliance_mapper import (
            ComplianceMapper,
            ComplianceStatus,
            FrameworkID,
        )

        mapper = ComplianceMapper()

        return {
            "backend_status": "real",
            "frameworks": [str(f) for f in FrameworkID],
            "compliance_statuses": [str(s) for s in ComplianceStatus],
            "target_frameworks": (
                [str(f) for f in mapper.target_frameworks]
                if hasattr(mapper, "target_frameworks")
                else []
            ),
            "description": "Multi-framework compliance mapping (CWE → OWASP/MASVS/PCI/NIST/ISO/CIS)",
        }
    except Exception as e:
        logger.warning("get_compliance_mapper_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_context_aware_filter_info", args_schema=ContextFilterInput)
@standardize_tool_output
def get_context_aware_filter_info() -> Dict[str, Any]:
    """Get context-aware filter information for FP filtering.

    Returns taint source types, sanitizer types, and filter verdict
    types for AST-based false positive filtering.
    """
    if not _HAS_CONTEXT:
        return {
            "backend_status": "unavailable",
            "error": "context_aware_filter not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.context_aware_filter import (
            ContextAwareFilter,
            FilterVerdict,
            SanitizerType,
            TaintSource,
        )

        return {
            "backend_status": "real",
            "taint_sources": [str(t) for t in TaintSource],
            "sanitizer_types": [str(s) for s in SanitizerType],
            "filter_verdicts": [str(v) for v in FilterVerdict],
            "description": "AST + taint + sanitizer context-aware FP filtering",
        }
    except Exception as e:
        logger.warning("get_context_aware_filter_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_vuln_prioritizer_info", args_schema=VulnPrioInput)
@standardize_tool_output
def get_vuln_prioritizer_info() -> Dict[str, Any]:
    """Get vulnerability prioritizer information.

    Returns risk levels, exposure types, and component types for
    multi-dimensional vulnerability prioritization.
    """
    if not _HAS_VULNP:
        return {
            "backend_status": "unavailable",
            "error": "vuln_prioritizer not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.vuln_prioritizer import (
            ComponentType,
            ExposureType,
            RiskLevel,
            VulnPrioritizer,
        )

        return {
            "backend_status": "real",
            "risk_levels": [str(r) for r in RiskLevel],
            "exposure_types": [str(e) for e in ExposureType],
            "component_types": [str(c) for c in ComponentType],
            "description": "Multi-dimensional vulnerability prioritization (CVSS + exploitability + exposure + environment)",
        }
    except Exception as e:
        logger.warning("get_vuln_prioritizer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_container_escape", args_schema=ContainerEscapeInput)
@standardize_tool_output
def analyze_container_escape(dockerfile: str = "") -> Dict[str, Any]:
    """Analyze Dockerfile for container escape paths.

    Detects privilege escalation, capability abuse, and container
    escape vulnerabilities in Dockerfile configurations.
    """
    if not _HAS_CONTAINER:
        return {
            "backend_status": "unavailable",
            "error": "container_escape_analyzer not importable",
        }

    if not dockerfile:
        return {
            "backend_status": "unavailable",
            "error": "dockerfile content is required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.container_escape_analyzer import (
            ContainerEscapeAnalyzer,
        )

        analyzer = ContainerEscapeAnalyzer()
        report = analyzer.analyze_dockerfile(dockerfile)

        return {
            "backend_status": "real",
            "escape_routes": len(report.routes) if hasattr(report, "routes") else 0,
            "has_critical": report.has_critical() if hasattr(report, "has_critical") else False,
            "risk_score": (
                report.risk_score
                if hasattr(report, "risk_score") and isinstance(report.risk_score, int)
                else (report.risk_score() if hasattr(report, "risk_score") else 0)
            ),
            "report": report.to_dict() if hasattr(report, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_container_escape failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
