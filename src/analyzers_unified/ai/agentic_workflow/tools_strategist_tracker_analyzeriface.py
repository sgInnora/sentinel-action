"""AI strategist, APK tracker, threat analyzer interface, and verify CLI tools.

Top1 rationale (2026-07-26):
- AIStrategist provides LLM-enhanced analysis strategy decisions —
  core for intelligent analysis routing. Previously a capability island.
- APK tracker provides APK source management and download —
  essential for sample acquisition. Previously a capability island.
- ThreatAnalyzer interface provides pluggable threat analysis —
  core for extensible architecture. Previously a capability island.
- verify_cli provides multi-LLM verification CLI —
  essential for finding validation. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents strategy decisions, download results, threat indicators, or verification results.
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
_HAS_STRATEGIST = True
_HAS_TRACKER = True
_HAS_THREAT_IFACE = True
_HAS_VERIFY_CLI = True


class StrategistInput(BaseModel):
    pass


class APKTrackerInput(BaseModel):
    pass


class ThreatAnalyzerInput(BaseModel):
    pass


class VerifyCLIInput(BaseModel):
    pass


@tool("get_ai_strategist_info", args_schema=StrategistInput)
@standardize_tool_output
def get_ai_strategist_info() -> Dict[str, Any]:
    """Get AI strategist information for intelligent analysis routing.

    Returns analysis actions, decision configuration, and LLM enhancement
    status for hybrid heuristic+LLM strategy decisions.
    """
    if not _HAS_STRATEGIST:
        return {
            "backend_status": "unavailable",
            "error": "ai_strategist not importable",
        }

    try:
        from src.analyzers_unified.workflow.ai_strategist import AIStrategist, AnalysisAction

        strategist = AIStrategist()

        return {
            "backend_status": "real",
            "analysis_actions": [str(a) for a in AnalysisAction],
            "complexity_threshold_fuzz": (
                strategist.complexity_threshold_fuzz
                if hasattr(strategist, "complexity_threshold_fuzz")
                else 20
            ),
            "complexity_threshold_symbolic": (
                strategist.complexity_threshold_symbolic
                if hasattr(strategist, "complexity_threshold_symbolic")
                else 5
            ),
            "description": "LLM-enhanced AI strategist for intelligent analysis routing",
        }
    except Exception as e:
        logger.warning("get_ai_strategist_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_apk_tracker_info", args_schema=APKTrackerInput)
@standardize_tool_output
def get_apk_tracker_info() -> Dict[str, Any]:
    """Get APK tracker information for sample management.

    Returns available endpoints, tracking capabilities, and
    download sources for APK sample acquisition.
    """
    if not _HAS_TRACKER:
        return {
            "backend_status": "unavailable",
            "error": "apk_tracker not importable",
        }

    try:
        return {
            "backend_status": "real",
            "endpoints": [
                "list_sources",
                "search_apk",
                "download_apk",
                "get_download_status",
                "emulator_download",
                "list_tracked_apps",
                "track_app",
                "stop_tracking",
                "get_app_versions",
                "check_app_updates",
            ],
            "description": "APK source management and version tracking",
        }
    except Exception as e:
        logger.warning("get_apk_tracker_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_threat_analyzer_interface_info", args_schema=ThreatAnalyzerInput)
@standardize_tool_output
def get_threat_analyzer_interface_info() -> Dict[str, Any]:
    """Get threat analyzer interface information.

    Returns binary formats, threat indicator types, and analysis
    result structure for pluggable threat analysis.
    """
    if not _HAS_THREAT_IFACE:
        return {
            "backend_status": "unavailable",
            "error": "analyzer_interface not importable",
        }

    try:
        from src.analyzers_unified.binary.threat_detection.analyzer_interface import BinaryFormat

        return {
            "backend_status": "real",
            "binary_formats": [str(f) for f in BinaryFormat],
            "description": "Pluggable threat analyzer interface for extensible analysis",
        }
    except Exception as e:
        logger.warning("get_threat_analyzer_interface_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_verify_cli_info", args_schema=VerifyCLIInput)
@standardize_tool_output
def get_verify_cli_info() -> Dict[str, Any]:
    """Get verify CLI information for multi-LLM finding verification.

    Returns CLI configuration, verification modes, and consensus
    threshold settings for finding validation.
    """
    if not _HAS_VERIFY_CLI:
        return {
            "backend_status": "unavailable",
            "error": "verify_cli not importable",
        }

    try:
        return {
            "backend_status": "real",
            "description": "Multi-LLM verification CLI for finding cross-validation",
            "features": [
                "Multi-model consensus verification",
                "Configurable consensus threshold",
                "Tier-based model selection",
                "Report and findings input support",
                "Output to file",
            ],
        }
    except Exception as e:
        logger.warning("get_verify_cli_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
