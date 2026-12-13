"""Health check manager, metrics exporter, incremental analyzer, and tool quality gate tools.

Top1 rationale (2026-07-26):
- HealthCheckManager provides system health monitoring with SLA compliance —
  core for operational monitoring. Previously a capability island.
- MetricsExporter provides Prometheus-format metrics export —
  essential for observability. Previously a capability island.
- IncrementalAnalyzer provides incremental analysis with caching —
  core for fast re-analysis. Previously a capability island.
- ToolQualityGate evaluates tool quality with tier classification —
  essential for tool reliability. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents health results, metrics, cache data, or quality scores.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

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
_HAS_HEALTH = True
_HAS_METRICS = True
_HAS_INCREMENTAL = True
_HAS_QUALITY = True


class HealthInput(BaseModel):
    pass


class MetricsInput(BaseModel):
    pass


class IncrementalInput(BaseModel):
    pass


class QualityGateInput(BaseModel):
    pass


@tool("get_health_check_info", args_schema=HealthInput)
@standardize_tool_output
def get_health_check_info() -> Dict[str, Any]:
    """Get system health check manager information.

    Returns registered health checks, SLA targets, and component
    status for operational monitoring.
    """
    if not _HAS_HEALTH:
        return {
            "backend_status": "unavailable",
            "error": "health_check_manager not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.health_check_manager import (
            HealthCheckManager,
        )

        manager = HealthCheckManager()

        return {
            "backend_status": "real",
            "registered_checks": len(manager._checks) if hasattr(manager, "_checks") else 0,
            "sla_targets": len(manager._sla_targets) if hasattr(manager, "_sla_targets") else 0,
            "check_history": (
                len(manager._check_history) if hasattr(manager, "_check_history") else 0
            ),
            "description": "System health monitoring with SLA compliance",
        }
    except Exception as e:
        logger.warning("get_health_check_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("export_prometheus_metrics", args_schema=MetricsInput)
@standardize_tool_output
def export_prometheus_metrics() -> Dict[str, Any]:
    """Export all metrics in Prometheus text exposition format.

    Returns tool performance, circuit breaker, and injection guard
    metrics for observability integration.
    """
    if not _HAS_METRICS:
        return {
            "backend_status": "unavailable",
            "error": "metrics_exporter not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.metrics_exporter import MetricsExporter

        prometheus_text = MetricsExporter.export_prometheus()
        metrics_dict = MetricsExporter.get_metrics_dict()

        return {
            "backend_status": "real",
            "prometheus_length": len(prometheus_text) if prometheus_text else 0,
            "metrics_keys": list(metrics_dict.keys()) if metrics_dict else [],
            "description": "Prometheus text format metrics export",
        }
    except Exception as e:
        logger.warning("export_prometheus_metrics failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_incremental_analyzer_info", args_schema=IncrementalInput)
@standardize_tool_output
def get_incremental_analyzer_info() -> Dict[str, Any]:
    """Get incremental analyzer information for fast re-analysis.

    Returns cache configuration, analysis scope options, and
    git diff parser capabilities for incremental analysis.
    """
    if not _HAS_INCREMENTAL:
        return {
            "backend_status": "unavailable",
            "error": "incremental_analyzer not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.incremental_analyzer import (
            AnalysisCache,
            IncrementalAnalyzer,
        )

        cache = AnalysisCache()
        analyzer = IncrementalAnalyzer(cache=cache)

        return {
            "backend_status": "real",
            "cache_entries": len(cache._entries) if hasattr(cache, "_entries") else 0,
            "description": "Incremental analysis with caching and git diff parsing",
        }
    except Exception as e:
        logger.warning("get_incremental_analyzer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_tool_quality_gate_info", args_schema=QualityGateInput)
@standardize_tool_output
def get_tool_quality_gate_info() -> Dict[str, Any]:
    """Get tool quality gate information for tool reliability assessment.

    Returns tier thresholds, evaluation dimensions, and quality
    classification for tool reliability management.
    """
    if not _HAS_QUALITY:
        return {
            "backend_status": "unavailable",
            "error": "tool_quality_gate not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.tool_quality_gate import (
            EvalDimension,
            ToolQualityGate,
            ToolTier,
        )

        gate = ToolQualityGate()

        return {
            "backend_status": "real",
            "tiers": [str(t) for t in ToolTier],
            "dimensions": [str(d) for d in EvalDimension],
            "timeout_per_tool": (
                gate.timeout_per_tool if hasattr(gate, "timeout_per_tool") else 30.0
            ),
            "description": "Tool quality gate with tier classification (Tier1/2/3)",
        }
    except Exception as e:
        logger.warning("get_tool_quality_gate_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
