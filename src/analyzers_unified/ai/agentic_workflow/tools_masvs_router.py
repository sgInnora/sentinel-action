"""MASVS code/auth/platform analyzers and app format router tools.

Top1 rationale (2026-07-26):
- MASVSCodeAnalyzer checks OWASP MASVS 2.1 MASVS-CODE compliance —
  core for mobile app security certification. Previously a capability island.
- MASVSAuthAnalyzer checks MASVS-AUTH compliance —
  essential for authentication security. Previously a capability island.
- MASVSPlatformAnalyzer checks MASVS-PLATFORM compliance —
  core for platform security. Previously a capability island.
- AppFormatRouter detects app format and routes to correct analyzer —
  essential for analysis pipeline. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents MASVS findings or format detections.
"""

from __future__ import annotations

import logging
import os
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
_HAS_MASVS_CODE = True
_HAS_MASVS_AUTH = True
_HAS_MASVS_PLATFORM = True
_HAS_ROUTER = True


class MasvsAnalyzeInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")


class MasvsAuthInput(BaseModel):
    decompiled_dir: str = Field(description="Path to decompiled source directory")


class FormatRouteInput(BaseModel):
    file_path: str = Field(description="Path to the app file to detect format")


@tool("analyze_masvs_code", args_schema=MasvsAnalyzeInput)
@standardize_tool_output
def analyze_masvs_code(apk_path: str) -> Dict[str, Any]:
    """Analyze OWASP MASVS 2.1 MASVS-CODE compliance.

    Checks code quality, obfuscation, debugging, and code integrity
    requirements for mobile app security certification.
    """
    if not _HAS_MASVS_CODE:
        return {
            "backend_status": "unavailable",
            "error": "masvs_code_analyzer not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        from src.analyzers_unified.masvs.masvs_code_analyzer import MASVSCodeAnalyzer

        analyzer = MASVSCodeAnalyzer(apk_path)
        result = analyzer.analyze()

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "compliance_score": (
                result.compliance_score() if hasattr(result, "compliance_score") else 0.0
            ),
            "total_issues": result.total_issues() if hasattr(result, "total_issues") else 0,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_masvs_code failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_masvs_auth", args_schema=MasvsAuthInput)
@standardize_tool_output
def analyze_masvs_auth(decompiled_dir: str) -> Dict[str, Any]:
    """Analyze OWASP MASVS 2.1 MASVS-AUTH compliance.

    Checks authentication, access control, session management, and
    credential handling requirements.
    """
    if not _HAS_MASVS_AUTH:
        return {
            "backend_status": "unavailable",
            "error": "masvs_auth_analyzer not importable",
        }

    if not decompiled_dir or not os.path.isdir(decompiled_dir):
        return {
            "backend_status": "unavailable",
            "error": f"directory not found: {decompiled_dir}",
        }

    try:
        from src.analyzers_unified.masvs.masvs_auth_analyzer import MASVSAuthAnalyzer

        analyzer = MASVSAuthAnalyzer()
        result = analyzer.analyze(decompiled_dir)

        return {
            "backend_status": "real",
            "decompiled_dir": decompiled_dir,
            "result": result,
        }
    except Exception as e:
        logger.warning("analyze_masvs_auth failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_masvs_platform", args_schema=MasvsAnalyzeInput)
@standardize_tool_output
def analyze_masvs_platform(apk_path: str) -> Dict[str, Any]:
    """Analyze OWASP MASVS 2.1 MASVS-PLATFORM compliance.

    Checks platform permissions, exported components, inter-app
    communication, and data storage requirements.
    """
    if not _HAS_MASVS_PLATFORM:
        return {
            "backend_status": "unavailable",
            "error": "masvs_platform_analyzer not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        from src.analyzers_unified.masvs.masvs_platform_analyzer import MASVSPlatformAnalyzer

        analyzer = MASVSPlatformAnalyzer(apk_path)
        result = analyzer.analyze()

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "compliance_score": (
                result.compliance_score() if hasattr(result, "compliance_score") else 0.0
            ),
            "total_issues": result.total_issues() if hasattr(result, "total_issues") else 0,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_masvs_platform failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("detect_app_format", args_schema=FormatRouteInput)
@standardize_tool_output
def detect_app_format(file_path: str) -> Dict[str, Any]:
    """Detect app format and route to the correct analyzer.

    Identifies APK, IPA, Flutter, React Native, Cordova, and other
    app formats for analysis pipeline routing.
    """
    if not _HAS_ROUTER:
        return {
            "backend_status": "unavailable",
            "error": "app_format_router not importable",
        }

    if not file_path or not os.path.exists(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.app_format_router import AppFormatRouter

        router = AppFormatRouter()
        result = router.detect_format(file_path)
        analyzer = router.route(file_path)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "detected_format": str(result.format) if hasattr(result, "format") else "unknown",
            "confidence": result.confidence if hasattr(result, "confidence") else 0.0,
            "indicators": result.indicators if hasattr(result, "indicators") else [],
            "recommended_analyzer": analyzer,
        }
    except Exception as e:
        logger.warning("detect_app_format failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
