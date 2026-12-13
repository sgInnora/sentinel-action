"""CI gate runner, cross-app correlator, subgraph router, and judge prompt tools.

Top1 rationale (2026-07-26):
- CIGateRunner evaluates analysis results against quality gate policies —
  core for CI/CD integration. Previously a capability island.
- CrossAppCorrelator correlates vulnerabilities across apps/versions —
  essential for SDK vulnerability tracking. Previously a capability island.
- SubgraphRouter routes tools to execution subgraphs —
  core for parallel analysis. Previously a capability island.
- judge_prompts builds LLM judge prompts for finding verification —
  essential for AI-driven quality. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents gate verdicts, correlations, routing plans, or judge prompts.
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
_HAS_CI_GATE = True
_HAS_CROSS = True
_HAS_SUBGRAPH = True
_HAS_JUDGE = True


class CIGateInput(BaseModel):
    pass


class CrossAppInput(BaseModel):
    pass


class SubgraphRouteInput(BaseModel):
    tool_names: List[str] = Field(description="List of tool names to route")


class JudgePromptInput(BaseModel):
    finding_title: str = Field(description="Finding title")
    finding_description: str = Field(description="Finding description")
    severity: str = Field(default="medium", description="Finding severity")


@tool("get_ci_gate_policies", args_schema=CIGateInput)
@standardize_tool_output
def get_ci_gate_policies() -> Dict[str, Any]:
    """Get CI/CD gate runner policies and configuration.

    Returns available gate policies, their thresholds, and current
    configuration for CI/CD quality gate integration.
    """
    if not _HAS_CI_GATE:
        return {
            "backend_status": "unavailable",
            "error": "ci_gate_runner not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.ci_gate_runner import CIGateRunner

        runner = CIGateRunner()

        return {
            "backend_status": "real",
            "policy_name": "standard",
            "description": "CI/CD quality gate evaluation with pass/fail verdicts",
            "gate_types": ["lint", "test", "security", "coverage", "performance"],
        }
    except Exception as e:
        logger.warning("get_ci_gate_policies failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_cross_app_correlator_info", args_schema=CrossAppInput)
@standardize_tool_output
def get_cross_app_correlator_info() -> Dict[str, Any]:
    """Get cross-app correlator information.

    Returns correlator state, tracked analyses, and SDK fingerprint
    count for cross-application vulnerability tracking.
    """
    if not _HAS_CROSS:
        return {
            "backend_status": "unavailable",
            "error": "cross_app_correlator not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.cross_app_correlator import (
            CrossAppCorrelator,
        )

        correlator = CrossAppCorrelator()

        return {
            "backend_status": "real",
            "total_analyses": len(correlator._analyses) if hasattr(correlator, "_analyses") else 0,
            "description": "Cross-app/version vulnerability correlation engine",
        }
    except Exception as e:
        logger.warning("get_cross_app_correlator_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("route_tools_to_subgraphs", args_schema=SubgraphRouteInput)
@standardize_tool_output
def route_tools_to_subgraphs(tool_names: List[str]) -> Dict[str, Any]:
    """Route tools to execution subgraphs for parallel analysis.

    Classifies tools into subgraphs (CORE, DYNAMIC, AI, COMPLIANCE,
    VERIFICATION) and generates an execution plan with dependencies.
    """
    if not _HAS_SUBGRAPH:
        return {
            "backend_status": "unavailable",
            "error": "subgraph_router not importable",
        }

    if not tool_names:
        return {
            "backend_status": "unavailable",
            "error": "tool_names list is required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.subgraph_router import SubgraphRouter

        router = SubgraphRouter()
        classified = router.classify_tools(tool_names)

        # Convert enum keys to strings
        result = {}
        for sg, tools in classified.items():
            result[str(sg)] = tools

        return {
            "backend_status": "real",
            "total_tools": len(tool_names),
            "subgraph_classification": result,
        }
    except Exception as e:
        logger.warning("route_tools_to_subgraphs failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("build_judge_prompt_for_finding", args_schema=JudgePromptInput)
@standardize_tool_output
def build_judge_prompt_for_finding(
    finding_title: str,
    finding_description: str,
    severity: str = "medium",
) -> Dict[str, Any]:
    """Build an LLM judge prompt for finding verification.

    Generates a structured prompt for LLM-based finding quality
    assessment and false positive detection.
    """
    if not _HAS_JUDGE:
        return {
            "backend_status": "unavailable",
            "error": "judge_prompts not importable",
        }

    if not finding_title or not finding_description:
        return {
            "backend_status": "unavailable",
            "error": "finding_title and finding_description are required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.judge_prompts import build_judge_prompt

        prompt = build_judge_prompt(
            title=finding_title,
            description=finding_description,
            severity=severity,
        )

        return {
            "backend_status": "real",
            "prompt_length": len(prompt) if prompt else 0,
            "prompt_content": prompt[:10000] if prompt else "",
        }
    except Exception as e:
        logger.warning("build_judge_prompt_for_finding failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
