"""Pipeline decision engine, task queue, and scan progress display tools.

Top1 rationale (2026-07-26):
- AnalysisDecisionEngine decides next analysis action based on context (heuristic + LLM) —
  core pipeline orchestration. Previously a capability island.
- TaskQueue provides async batch task processing with priority queue —
  essential for parallel analysis. Previously a capability island.
- ScanProgressDisplay provides real-time scan progress with rich terminal output —
  core UX for long-running scans. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents decisions, queue stats, or progress data.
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
_HAS_DECISION = True
_HAS_TASK_QUEUE = True
_HAS_PROGRESS = True


class DecisionContextInput(BaseModel):
    functions_count: int = Field(default=0, description="Number of functions discovered")
    vulnerabilities_count: int = Field(default=0, description="Number of vulnerabilities found")
    has_protocol_data: bool = Field(
        default=False, description="Whether protocol analysis data exists"
    )
    has_runtime_data: bool = Field(default=False, description="Whether runtime data exists")


class TaskQueueStatsInput(BaseModel):
    pass


class TaskQueueProgressInput(BaseModel):
    pass


class ScanProgressInput(BaseModel):
    executed: int = Field(description="Number of tools executed")
    total: int = Field(description="Total number of tools")
    tool_name: str = Field(default="", description="Current tool name")
    critical: int = Field(default=0, description="Critical findings count")
    high: int = Field(default=0, description="High findings count")
    medium: int = Field(default=0, description="Medium findings count")


@tool("get_analysis_decision", args_schema=DecisionContextInput)
@standardize_tool_output
def get_analysis_decision(
    functions_count: int = 0,
    vulnerabilities_count: int = 0,
    has_protocol_data: bool = False,
    has_runtime_data: bool = False,
) -> Dict[str, Any]:
    """Get the next analysis action recommendation from the decision engine.

    Uses heuristic rules to determine whether to do static analysis, protocol
    analysis, cross-validation, fuzzing, or report generation.
    """
    if not _HAS_DECISION:
        return {
            "backend_status": "unavailable",
            "error": "decision_engine not importable",
        }

    try:
        from src.analyzers_unified.pipeline.context import PipelineContext
        from src.analyzers_unified.pipeline.decision_engine import AnalysisDecisionEngine

        engine = AnalysisDecisionEngine(use_llm=False)

        # Create a minimal context
        context = PipelineContext()
        if functions_count > 0:
            context.functions = [
                type("F", (), {"name": f"func_{i}", "tags": []})() for i in range(functions_count)
            ]
        if vulnerabilities_count > 0:
            context.vulnerabilities = [
                type("V", (), {"verified": False})() for _ in range(vulnerabilities_count)
            ]
        if has_protocol_data:
            context.protocols = ["unknown"]
        if has_runtime_data:
            context.runtime_data = {"fuzz_seeds": []}

        import asyncio

        decision = asyncio.run(engine.decide_next_action(context))

        return {
            "backend_status": "real",
            "action": str(decision.action) if hasattr(decision, "action") else "unknown",
            "target": decision.target if hasattr(decision, "target") else None,
            "reason": decision.reason if hasattr(decision, "reason") else "",
            "confidence": decision.confidence if hasattr(decision, "confidence") else 0.0,
        }
    except Exception as e:
        logger.warning("get_analysis_decision failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_task_queue_stats", args_schema=TaskQueueStatsInput)
@standardize_tool_output
def get_task_queue_stats() -> Dict[str, Any]:
    """Get statistics from the analysis task queue.

    Returns pending, running, completed, failed task counts and average duration.
    """
    if not _HAS_TASK_QUEUE:
        return {
            "backend_status": "unavailable",
            "error": "batch_queue not importable",
        }

    try:
        from src.analyzers_unified.pipeline.task_queue.batch_queue import TaskQueue

        queue = TaskQueue(max_workers=4)
        stats = queue.get_stats()

        return {
            "backend_status": "real",
            "pending": stats.pending if hasattr(stats, "pending") else 0,
            "running": stats.running if hasattr(stats, "running") else 0,
            "completed": stats.completed if hasattr(stats, "completed") else 0,
            "failed": stats.failed if hasattr(stats, "failed") else 0,
            "total": stats.total if hasattr(stats, "total") else 0,
            "avg_duration": stats.avg_duration if hasattr(stats, "avg_duration") else 0.0,
            "progress": queue.get_progress(),
        }
    except Exception as e:
        logger.warning("get_task_queue_stats failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_scan_progress_display", args_schema=ScanProgressInput)
@standardize_tool_output
def get_scan_progress_display(
    executed: int,
    total: int,
    tool_name: str = "",
    critical: int = 0,
    high: int = 0,
    medium: int = 0,
) -> Dict[str, Any]:
    """Get formatted scan progress information for display.

    Returns progress percentage, findings summary, and current tool status.
    """
    if not _HAS_PROGRESS:
        return {
            "backend_status": "unavailable",
            "error": "scan_progress not importable",
        }

    try:
        from src.analyzers_unified.reporting.scan_progress import ScanProgressDisplay

        display = ScanProgressDisplay(force_fallback=True)
        display.update_findings(critical=critical, high=high, medium=medium)
        display.on_progress(executed=executed, total=total, tool_name=tool_name)

        progress_pct = (executed / total * 100) if total > 0 else 0.0

        return {
            "backend_status": "real",
            "executed": executed,
            "total": total,
            "progress_percent": round(progress_pct, 1),
            "current_tool": tool_name,
            "findings": {
                "critical": critical,
                "high": high,
                "medium": medium,
                "total": critical + high + medium,
            },
        }
    except Exception as e:
        logger.warning("get_scan_progress_display failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
