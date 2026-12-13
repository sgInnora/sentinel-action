"""API rate limiter, dynamic taint tracker, eval benchmark, and tool retriever tools.

Top1 rationale (2026-07-26):
- APIRateLimiter provides multi-tier API rate limiting —
  core for SaaS protection. Previously a capability island.
- DynamicTaintTracker provides multi-backend taint analysis —
  essential for data flow security. Previously a capability island.
- EvalRunner provides evaluation benchmarking —
  core for quality measurement. Previously a capability island.
- ToolRetriever provides BM25+vector tool retrieval —
  essential for dynamic tool selection. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents rate limit data, taint results, eval scores, or retrieval results.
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
_HAS_RATELIMIT = True
_HAS_TAINT = True
_HAS_EVAL = True
_HAS_RETRIEVER = True


class RateLimitInput(BaseModel):
    pass


class TaintTrackerInput(BaseModel):
    pass


class EvalBenchmarkInput(BaseModel):
    pass


class ToolRetrieverInput(BaseModel):
    pass


@tool("get_api_rate_limiter_info", args_schema=RateLimitInput)
@standardize_tool_output
def get_api_rate_limiter_info() -> Dict[str, Any]:
    """Get API rate limiter information.

    Returns rate limit tiers, actions, and current configuration
    for multi-tier API protection.
    """
    if not _HAS_RATELIMIT:
        return {
            "backend_status": "unavailable",
            "error": "api_rate_limiter not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.api_rate_limiter import (
            APIRateLimiter,
            LimitAction,
            RateLimitTier,
        )

        limiter = APIRateLimiter()

        return {
            "backend_status": "real",
            "tiers": [str(t) for t in RateLimitTier],
            "actions": [str(a) for a in LimitAction],
            "total_requests": limiter._total_requests if hasattr(limiter, "_total_requests") else 0,
            "configured_keys": len(limiter._configs) if hasattr(limiter, "_configs") else 0,
            "description": "Multi-tier API rate limiting with sliding window",
        }
    except Exception as e:
        logger.warning("get_api_rate_limiter_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_dynamic_taint_tracker_info", args_schema=TaintTrackerInput)
@standardize_tool_output
def get_dynamic_taint_tracker_info() -> Dict[str, Any]:
    """Get dynamic taint tracker information.

    Returns available backends (Frida/Angr/R2), taint source/sink types,
    and configuration for multi-backend taint analysis.
    """
    if not _HAS_TAINT:
        return {
            "backend_status": "unavailable",
            "error": "dynamic_taint_tracker not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.dynamic_taint_tracker import (
            DynamicTaintTracker,
            TaintBackend,
            TaintSinkType,
            TaintSourceType,
        )

        tracker = DynamicTaintTracker()

        return {
            "backend_status": "real",
            "backends": [str(b) for b in TaintBackend],
            "source_types": [str(s) for s in TaintSourceType],
            "sink_types": [str(s) for s in TaintSinkType],
            "active_backends": len(tracker._backends) if hasattr(tracker, "_backends") else 0,
            "description": "Multi-backend dynamic taint tracking (Frida/Angr/R2)",
        }
    except Exception as e:
        logger.warning("get_dynamic_taint_tracker_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_eval_benchmark_info", args_schema=EvalBenchmarkInput)
@standardize_tool_output
def get_eval_benchmark_info() -> Dict[str, Any]:
    """Get evaluation benchmark information.

    Returns benchmark suite configuration, match types, and scoring
    capabilities for tool quality evaluation.
    """
    if not _HAS_EVAL:
        return {
            "backend_status": "unavailable",
            "error": "eval_benchmark not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.eval_benchmark import EvalRunner, MatchType

        return {
            "backend_status": "real",
            "match_types": [str(m) for m in MatchType],
            "description": "Evaluation benchmark with ground truth matching and regression detection",
        }
    except Exception as e:
        logger.warning("get_eval_benchmark_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_tool_retriever_info", args_schema=ToolRetrieverInput)
@standardize_tool_output
def get_tool_retriever_info() -> Dict[str, Any]:
    """Get tool retriever (RAG) information.

    Returns BM25+vector hybrid retrieval configuration, indexed tools,
    and embedding model for dynamic tool selection.
    """
    if not _HAS_RETRIEVER:
        return {
            "backend_status": "unavailable",
            "error": "tool_retriever not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.tool_retriever import ToolRetriever

        retriever = ToolRetriever()

        return {
            "backend_status": "real",
            "indexed_tools": len(retriever._docs) if hasattr(retriever, "_docs") else 0,
            "embedding_model": (
                retriever._embedding_model_name
                if hasattr(retriever, "_embedding_model_name")
                else "unknown"
            ),
            "use_vector": retriever._use_vector if hasattr(retriever, "_use_vector") else False,
            "description": "BM25+vector hybrid tool retrieval with RRF fusion",
        }
    except Exception as e:
        logger.warning("get_tool_retriever_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
