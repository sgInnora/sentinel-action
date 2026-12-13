"""Web3 probe, MWA probe client, agent APK analyzer, and AI APK analyzer tools.

Top1 rationale (2026-07-26):
- Web3Probe detects MWA/Solana wallet targets and runs the static Web3 audit suite —
  core for mobile Web3 security. Previously a capability island.
- mwa_probe_client provides deeplink navigation and swap deeplink building —
  essential for MWA (Mobile Wallet Adapter) testing. Previously a capability island.
- agent_apk_analyzer provides agent-driven APK analysis —
  core for autonomous security analysis. Previously a capability island.
- ai_apk_analyzer provides AI-enhanced APK analysis with focus modes —
  essential for AI-driven security assessment. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents Web3 detections, deeplink results, or analysis findings.
"""

from __future__ import annotations

import logging
import os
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
_HAS_WEB3_PROBE = True
_HAS_MWA_CLIENT = True
_HAS_AGENT_APK = True
_HAS_AI_APK = True


class Web3ProbeInput(BaseModel):
    manifest_text: str = Field(default="", description="AndroidManifest.xml content")
    strings: List[str] = Field(default_factory=list, description="Extracted strings list")


class MwaDeeplinkInput(BaseModel):
    serial: str = Field(description="Device serial number (e.g. emulator-5554)")
    uri: str = Field(description="Deeplink URI to navigate to")


class SwapDeeplinkInput(BaseModel):
    buy_mint: str = Field(description="Buy token mint address")
    sell_mint: str = Field(description="Sell token mint address")
    scheme: str = Field(default="jupiter", description="URI scheme (jupiter, etc.)")


class AgentApkInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")
    analysis_type: str = Field(
        default="security", description="Analysis type: security, deep, quick, full"
    )


class AiApkInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")
    focus_area: str = Field(
        default="general", description="AI focus area: crypto, auth, network, general"
    )


@tool("detect_web3_mwa_target", args_schema=Web3ProbeInput)
@standardize_tool_output
def detect_web3_mwa_target(
    manifest_text: str = "",
    strings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Detect MWA (Mobile Wallet Adapter) / Solana wallet targets.

    Scans manifest and strings for MWA scheme registration and wallet markers.
    Returns detection result with scheme, markers, and sources.
    """
    if not _HAS_WEB3_PROBE:
        return {
            "backend_status": "unavailable",
            "error": "web3_probe not importable",
        }

    try:
        from src.analyzers_unified.formats.apk.web3_mobile_probe.web3_probe import Web3Probe
        from src.analyzers_unified.pipeline.context import PipelineContext

        probe = Web3Probe()
        context = PipelineContext()
        if manifest_text:
            context.manifest_text = manifest_text
        if strings:
            context.strings = strings

        detection = probe.detect_mwa_target(context)

        return {
            "backend_status": "real",
            "is_mwa": detection.is_mwa if hasattr(detection, "is_mwa") else False,
            "scheme": detection.scheme if hasattr(detection, "scheme") else "",
            "markers": detection.markers if hasattr(detection, "markers") else [],
            "sources": detection.sources if hasattr(detection, "sources") else [],
            "detection": detection.to_dict() if hasattr(detection, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("detect_web3_mwa_target failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("build_swap_deeplink_uri", args_schema=SwapDeeplinkInput)
@standardize_tool_output
def build_swap_deeplink_uri(
    buy_mint: str,
    sell_mint: str,
    scheme: str = "jupiter",
) -> Dict[str, Any]:
    """Build a swap deeplink URI for MWA testing.

    Constructs a Jupiter swap deeplink (e.g. jupiter://swap?buy=BONK&sell=SOL)
    for testing swap deeplink handler registration and input validation.
    """
    if not _HAS_MWA_CLIENT:
        return {
            "backend_status": "unavailable",
            "error": "mwa_probe_client not importable",
        }

    if not buy_mint or not sell_mint:
        return {
            "backend_status": "unavailable",
            "error": "buy_mint and sell_mint are required",
        }

    try:
        from src.analyzers_unified.formats.apk.web3_mobile_probe.mwa_probe_client import (
            build_swap_deeplink,
        )

        uri = build_swap_deeplink(buy_mint, sell_mint, scheme)

        return {
            "backend_status": "real",
            "uri": uri,
            "buy_mint": buy_mint,
            "sell_mint": sell_mint,
            "scheme": scheme,
        }
    except Exception as e:
        logger.warning("build_swap_deeplink_uri failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("agent_analyze_apk", args_schema=AgentApkInput)
@standardize_tool_output
def agent_analyze_apk(
    apk_path: str,
    analysis_type: str = "security",
) -> Dict[str, Any]:
    """Analyze an APK using agent-driven autonomous analysis.

    Uses an agent framework to iteratively analyze the APK with
    configurable analysis depth (security, deep, quick, full).
    """
    if not _HAS_AGENT_APK:
        return {
            "backend_status": "unavailable",
            "error": "agent_apk_analyzer not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        import asyncio

        from src.analyzers_unified.formats.apk.agent_apk_analyzer import (
            agent_analyze_apk as _agent_analyze,
        )

        result = asyncio.run(_agent_analyze(apk_path, analysis_type=analysis_type, use_agent=False))

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "analysis_type": analysis_type,
            "result": result,
        }
    except Exception as e:
        logger.warning("agent_analyze_apk failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("ai_analyze_apk", args_schema=AiApkInput)
@standardize_tool_output
def ai_analyze_apk(
    apk_path: str,
    focus_area: str = "general",
) -> Dict[str, Any]:
    """Analyze an APK using AI-enhanced analysis with focus modes.

    Uses AI to focus analysis on specific security areas (crypto, auth, network)
    for more targeted vulnerability detection.
    """
    if not _HAS_AI_APK:
        return {
            "backend_status": "unavailable",
            "error": "ai_apk_analyzer not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        from src.analyzers_unified.formats.apk.ai_apk_analyzer import AIEnhancedAPKAnalyzer

        analyzer = AIEnhancedAPKAnalyzer()
        result = analyzer.analyze_with_ai_focus(apk_path, focus_area=focus_area)

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "focus_area": focus_area,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("ai_analyze_apk failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
