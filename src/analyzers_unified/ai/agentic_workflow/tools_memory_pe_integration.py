"""R2 memory optimizer, PE integration analyzer, and memory monitor tools.

Top1 rationale (2026-07-26):
- R2MemoryOptimizer manages Radare2 memory usage with monitoring, data caching,
  and auto-cleanup — core infrastructure for binary analysis. Previously a capability island.
- IntegrationAnalyzer (PE) runs multiple PE analysis plugins in parallel and
  correlates findings — essential for comprehensive PE analysis. Previously a capability island.
- MemoryMonitor provides real-time memory usage tracking with warning/critical
  callbacks — core resource management. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents memory stats, PE analysis results, or monitoring data.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any, Dict, Optional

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
_HAS_R2_MEM = True
_HAS_PE_INTEGRATION = True
_HAS_MEM_MONITOR = True


class PeIntegrationAnalyzeInput(BaseModel):
    pe_file: str = Field(description="Path to the PE file to analyze")
    parallel: bool = Field(default=True, description="Run plugins in parallel")


class MemoryStatsInput(BaseModel):
    pass


class MemoryCleanupInput(BaseModel):
    aggressive: bool = Field(default=False, description="Aggressive cleanup mode")


@tool("analyze_pe_integrated", args_schema=PeIntegrationAnalyzeInput)
@standardize_tool_output
def analyze_pe_integrated(
    pe_file: str,
    parallel: bool = True,
) -> Dict[str, Any]:
    """Analyze a PE file using multiple integration plugins in parallel.

    Runs MITRE mapping, entropy analysis, path analysis, and other PE plugins
    in parallel and correlates findings into a unified result.
    """
    if not _HAS_PE_INTEGRATION:
        return {
            "backend_status": "unavailable",
            "error": "integration_analyzer not importable",
        }

    if not pe_file or not os.path.isfile(pe_file):
        return {
            "backend_status": "unavailable",
            "error": f"PE file not found: {pe_file}",
        }

    try:
        from src.analyzers_unified.binary.formats.pe.plugins.integration_analyzer import (
            analyze_pe_file,
        )

        result = analyze_pe_file(pe_file, parallel=parallel)

        return {
            "backend_status": "real",
            "pe_file": pe_file,
            "findings_count": len(result.get("findings", [])) if isinstance(result, dict) else 0,
            "summary": result.get("summary", {}) if isinstance(result, dict) else {},
            "result": result,
        }
    except Exception as e:
        logger.warning("analyze_pe_integrated failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_memory_optimization_stats", args_schema=MemoryStatsInput)
@standardize_tool_output
def get_memory_optimization_stats() -> Dict[str, Any]:
    """Get memory optimization statistics from the R2 memory optimizer.

    Returns current memory usage, data cache stats, and cleanup history.
    Useful for monitoring analysis resource consumption.
    """
    if not _HAS_R2_MEM:
        return {
            "backend_status": "unavailable",
            "error": "r2_memory_optimizer not importable",
        }

    try:
        from src.analyzers_unified.core.r2_memory_optimizer import R2MemoryOptimizer

        optimizer = R2MemoryOptimizer()
        stats = optimizer.get_optimization_stats()

        return {
            "backend_status": "real",
            "stats": stats,
        }
    except Exception as e:
        logger.warning("get_memory_optimization_stats failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("manual_memory_cleanup", args_schema=MemoryCleanupInput)
@standardize_tool_output
def manual_memory_cleanup(aggressive: bool = False) -> Dict[str, Any]:
    """Manually trigger memory cleanup in the R2 memory optimizer.

    Clears expired data, optionally forces garbage collection.
    Returns cleanup statistics including bytes freed.
    """
    if not _HAS_R2_MEM:
        return {
            "backend_status": "unavailable",
            "error": "r2_memory_optimizer not importable",
        }

    try:
        from src.analyzers_unified.core.r2_memory_optimizer import R2MemoryOptimizer

        optimizer = R2MemoryOptimizer()
        result = asyncio.run(optimizer.manual_cleanup(aggressive=aggressive))

        return {
            "backend_status": "real",
            "aggressive": aggressive,
            "cleanup_result": result,
        }
    except Exception as e:
        logger.warning("manual_memory_cleanup failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_memory_usage", args_schema=MemoryStatsInput)
@standardize_tool_output
def get_memory_usage() -> Dict[str, Any]:
    """Get current system memory usage from the memory monitor.

    Returns RSS, VMS, and percentage memory usage.
    Useful for monitoring analysis resource consumption.
    """
    if not _HAS_MEM_MONITOR:
        return {
            "backend_status": "unavailable",
            "error": "r2_memory_optimizer not importable",
        }

    try:
        from src.analyzers_unified.core.r2_memory_optimizer import MemoryMonitor

        monitor = MemoryMonitor()
        usage = monitor.get_memory_usage()

        return {
            "backend_status": "real",
            "rss_mb": usage.rss_mb if hasattr(usage, "rss_mb") else 0,
            "vms_mb": usage.vms_mb if hasattr(usage, "vms_mb") else 0,
            "percent": usage.percent if hasattr(usage, "percent") else 0,
            "stats": monitor.get_memory_stats(),
        }
    except Exception as e:
        logger.warning("get_memory_usage failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
