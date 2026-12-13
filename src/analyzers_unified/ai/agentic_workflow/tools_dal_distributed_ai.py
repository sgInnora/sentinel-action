"""Data access layer, distributed analyzer, and AI-enhanced analyzer tools.

Top1 rationale (2026-07-26):
- DataAccessLayer provides MobSF-compatible database interface for scan records,
  analysis results, and task management — core data persistence. Previously a capability island.
- DistributedAnalyzer manages distributed analysis worker nodes with load balancing —
  essential for scalable analysis. Previously a capability island.
- AIEnhancedAnalyzer provides AI-enhanced base analysis with AI engine integration —
  core analysis intelligence. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents database records, node stats, or analysis results.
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
_HAS_DAL = True
_HAS_DISTRIBUTED = True
_HAS_AI_ANALYZER = True


class DalListScansInput(BaseModel):
    limit: int = Field(default=10, description="Maximum number of scans to return")


class DalSearchInput(BaseModel):
    query: str = Field(description="Search query string")
    limit: int = Field(default=50, description="Maximum results")


class DalStatsInput(BaseModel):
    pass


class DistributedStatsInput(BaseModel):
    pass


class DistributedNodesInput(BaseModel):
    pass


@tool("list_recent_scans", args_schema=DalListScansInput)
@standardize_tool_output
def list_recent_scans(limit: int = 10) -> Dict[str, Any]:
    """List recent scan records from the database.

    Returns scan metadata including MD5, file name, timestamp, and analysis status.
    MobSF-compatible interface.
    """
    if not _HAS_DAL:
        return {
            "backend_status": "unavailable",
            "error": "data_access_layer not importable",
        }

    try:
        from src.analyzers_unified.core.data_access_layer import DataAccessLayer

        dal = DataAccessLayer()
        scans = dal.list_recent_scans(limit=limit)

        return {
            "backend_status": "real",
            "total_scans": len(scans),
            "scans": scans,
        }
    except Exception as e:
        logger.warning("list_recent_scans failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("search_scans", args_schema=DalSearchInput)
@standardize_tool_output
def search_scans(query: str, limit: int = 50) -> Dict[str, Any]:
    """Search scan records by query string.

    Searches across file names, MD5 hashes, and package names.
    Returns matching scan records.
    """
    if not _HAS_DAL:
        return {
            "backend_status": "unavailable",
            "error": "data_access_layer not importable",
        }

    if not query:
        return {
            "backend_status": "unavailable",
            "error": "query is required",
        }

    try:
        from src.analyzers_unified.core.data_access_layer import DataAccessLayer

        dal = DataAccessLayer()
        results = dal.search_scans(query, limit=limit)

        return {
            "backend_status": "real",
            "query": query,
            "total_results": len(results),
            "results": results,
        }
    except Exception as e:
        logger.warning("search_scans failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_scan_statistics", args_schema=DalStatsInput)
@standardize_tool_output
def get_scan_statistics() -> Dict[str, Any]:
    """Get aggregate statistics from the scan database.

    Returns total scans, analysis type distribution, and recent activity.
    """
    if not _HAS_DAL:
        return {
            "backend_status": "unavailable",
            "error": "data_access_layer not importable",
        }

    try:
        from src.analyzers_unified.core.data_access_layer import DataAccessLayer

        dal = DataAccessLayer()
        stats = dal.get_statistics()

        return {
            "backend_status": "real",
            "statistics": stats,
        }
    except Exception as e:
        logger.warning("get_scan_statistics failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_distributed_node_stats", args_schema=DistributedStatsInput)
@standardize_tool_output
def get_distributed_node_stats() -> Dict[str, Any]:
    """Get statistics about distributed analysis worker nodes.

    Returns registered nodes, their capabilities, current load, and status.
    Useful for monitoring distributed analysis infrastructure.
    """
    if not _HAS_DISTRIBUTED:
        return {
            "backend_status": "unavailable",
            "error": "distributed_analyzer not importable",
        }

    try:
        from src.analyzers_unified.binary.distributed_analyzer import DistributedAnalyzer

        analyzer = DistributedAnalyzer()
        stats = analyzer.get_node_stats()

        return {
            "backend_status": "real",
            "total_nodes": len(stats),
            "node_stats": stats,
        }
    except Exception as e:
        logger.warning("get_distributed_node_stats failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
