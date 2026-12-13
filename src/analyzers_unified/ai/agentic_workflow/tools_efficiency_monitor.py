#!/usr/bin/env python3
"""
Tool Efficiency Monitor (toolchain acceleration v2.0)
=====================================================

1 tool: get_tool_efficiency_report

Design rationale (CIC R1-R6 consensus):
- Track execution time, findings count, and error rate per tool
- Identify bottleneck tools and optimization opportunities
- Enable data-driven tool selection in strategy prompts
- Integrates with ArtifactRegistry for automatic data collection
"""

import logging
import statistics
import time
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# --- Global tool execution tracker ---
_tool_stats: Dict[str, List[Dict]] = {}
_STATS_MAX_PER_TOOL = 100


def record_tool_execution(
    tool_name: str,
    elapsed_seconds: float,
    findings_count: int = 0,
    success: bool = True,
    error: str = "",
):
    """Record a tool execution event for efficiency tracking.

    Called by ConcurrentToolNode or standardize_tool_output decorator.
    """
    if tool_name not in _tool_stats:
        _tool_stats[tool_name] = []

    entries = _tool_stats[tool_name]
    if len(entries) >= _STATS_MAX_PER_TOOL:
        entries.pop(0)

    entries.append(
        {
            "elapsed": elapsed_seconds,
            "findings": findings_count,
            "success": success,
            "error": error,
            "timestamp": time.time(),
        }
    )


class EfficiencyReportInput(BaseModel):
    min_executions: int = Field(
        default=1, description="Minimum executions to include tool in report"
    )
    sort_by: str = Field(
        default="avg_time",
        description="Sort by: 'avg_time', 'error_rate', 'efficiency', 'total_findings'",
    )
    top_n: int = Field(default=30, description="Number of tools to include in report")


@tool(args_schema=EfficiencyReportInput)
@standardize_tool_output
def get_tool_efficiency_report(
    min_executions: int = 1,
    sort_by: str = "avg_time",
    top_n: int = 30,
) -> Dict[str, Any]:
    """Generate efficiency report for all tracked tools.

    Reports per-tool metrics:
    - Average/median/max execution time
    - Success rate and error rate
    - Findings per second (efficiency score)
    - Total findings produced

    Identifies bottleneck tools and optimization opportunities.
    Uses data from record_tool_execution() calls.
    """
    start_time = time.time()

    if not _tool_stats:
        # Try to build stats from ArtifactRegistry
        return {
            "message": "No tool execution data available yet",
            "hint": "Tools must be executed first to generate stats",
            "tracked_tools": 0,
            "elapsed_seconds": round(time.time() - start_time, 3),
        }

    tool_reports = []

    for tool_name, entries in _tool_stats.items():
        if len(entries) < min_executions:
            continue

        times = [e["elapsed"] for e in entries]
        successes = [e for e in entries if e["success"]]
        failures = [e for e in entries if not e["success"]]
        total_findings = sum(e["findings"] for e in entries)
        total_time = sum(times)

        report = {
            "tool": tool_name,
            "executions": len(entries),
            "successes": len(successes),
            "failures": len(failures),
            "error_rate": round(len(failures) / max(len(entries), 1) * 100, 1),
            "avg_time": round(statistics.mean(times), 3),
            "median_time": round(statistics.median(times), 3),
            "max_time": round(max(times), 3),
            "min_time": round(min(times), 3),
            "p95_time": round(
                sorted(times)[int(len(times) * 0.95)] if len(times) > 1 else times[0], 3
            ),
            "total_findings": total_findings,
            "findings_per_second": round(total_findings / max(total_time, 0.001), 2),
            "total_time": round(total_time, 3),
        }

        # Efficiency score: findings / time, penalized by error rate
        error_penalty = 1.0 - (report["error_rate"] / 100)
        report["efficiency_score"] = round(report["findings_per_second"] * error_penalty, 2)

        tool_reports.append(report)

    # Sort
    sort_keys = {
        "avg_time": lambda r: r["avg_time"],
        "error_rate": lambda r: -r["error_rate"],
        "efficiency": lambda r: -r["efficiency_score"],
        "total_findings": lambda r: -r["total_findings"],
    }
    sort_fn = sort_keys.get(sort_by, sort_keys["avg_time"])
    tool_reports.sort(key=sort_fn)

    # Identify bottlenecks (slowest tools)
    bottlenecks = sorted(tool_reports, key=lambda r: -r["avg_time"])[:5]
    error_prone = sorted(tool_reports, key=lambda r: -r["error_rate"])[:5]

    elapsed = time.time() - start_time

    result = {
        "tracked_tools": len(_tool_stats),
        "reported_tools": len(tool_reports),
        "sort_by": sort_by,
        "tools": tool_reports[:top_n],
        "bottleneck_tools": [
            {"tool": b["tool"], "avg_time": b["avg_time"]}
            for b in bottlenecks
            if b["avg_time"] > 1.0
        ],
        "error_prone_tools": [
            {"tool": e["tool"], "error_rate": e["error_rate"]}
            for e in error_prone
            if e["error_rate"] > 10
        ],
        "global_stats": {
            "total_executions": sum(len(v) for v in _tool_stats.values()),
            "total_tools_tracked": len(_tool_stats),
        },
        "elapsed_seconds": round(elapsed, 3),
    }

    ArtifactRegistry.register("tool_efficiency_report", result)
    return result
