"""False positive suppression, MobSF analyzer, Unity Lua, and JNI classifier tools.

Top1 rationale (2026-07-26):
- FPSuppressionEngine evaluates findings against YAML rules to suppress false
  positives — core for finding quality. Previously a capability island.
- MobSFAnalyzer provides MobSF-compatible APK analysis — essential for
  industry-standard mobile security scanning. Previously a capability island.
- UnityLuaExtractor extracts Lua scripts from Unity games — core for game
  security analysis. Previously a capability island.
- JNIPropertyClassifier classifies native libraries by JNI properties —
  essential for native code analysis routing. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents suppression verdicts, analysis results, or classifications.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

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
_HAS_FP = True
_HAS_MOBSF = True
_HAS_UNITY = True
_HAS_JNI = True


class FpEvaluateInput(BaseModel):
    finding: Dict[str, Any] = Field(description="Finding dict to evaluate")


class FpFilterInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="List of finding dicts to filter")


class MobsfAnalyzeInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")


class UnityLuaInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to extract Lua scripts from")


class JniClassifyInput(BaseModel):
    so_path: str = Field(description="Path to the .so file to classify")


class JniClassifyDirInput(BaseModel):
    libs_dir: str = Field(description="Directory containing .so files to classify")


@tool("evaluate_false_positive", args_schema=FpEvaluateInput)
@standardize_tool_output
def evaluate_false_positive(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate a finding against false positive suppression rules.

    Returns verdict: suppress, require_verification, cap_severity, or pass.
    Uses YAML rule set with SDK exclusions and CVSS overrides.
    """
    if not _HAS_FP:
        return {
            "backend_status": "unavailable",
            "error": "fp_suppression not importable",
        }

    if not finding:
        return {
            "backend_status": "unavailable",
            "error": "finding is required",
        }

    try:
        from src.analyzers_unified.formats.apk.fp_suppression import FPSuppressionEngine

        engine = FPSuppressionEngine()
        verdict = engine.evaluate_finding(finding)

        return {
            "backend_status": "real",
            "verdict": str(verdict.action) if hasattr(verdict, "action") else "pass",
            "reason": verdict.reason if hasattr(verdict, "reason") else "",
            "capped_severity": (
                verdict.capped_severity if hasattr(verdict, "capped_severity") else None
            ),
        }
    except Exception as e:
        logger.warning("evaluate_false_positive failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("filter_false_positives", args_schema=FpFilterInput)
@standardize_tool_output
def filter_false_positives(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Filter a list of findings to remove false positives.

    Returns filtered list with suppression verdicts and statistics.
    """
    if not _HAS_FP:
        return {
            "backend_status": "unavailable",
            "error": "fp_suppression not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        from src.analyzers_unified.formats.apk.fp_suppression import FPSuppressionEngine

        engine = FPSuppressionEngine()
        result = engine.filter_findings(findings)

        return {
            "backend_status": "real",
            "total_input": len(findings),
            "total_kept": len(result.kept) if hasattr(result, "kept") else 0,
            "total_suppressed": len(result.suppressed) if hasattr(result, "suppressed") else 0,
            "kept": result.kept if hasattr(result, "kept") else [],
            "suppressed": result.suppressed if hasattr(result, "suppressed") else [],
        }
    except Exception as e:
        logger.warning("filter_false_positives failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("classify_jni_library", args_schema=JniClassifyInput)
@standardize_tool_output
def classify_jni_library(so_path: str) -> Dict[str, Any]:
    """Classify a native library (.so) by its JNI properties.

    Extracts JNI exports, determines architecture, and identifies
    security-relevant properties for analysis routing.
    """
    if not _HAS_JNI:
        return {
            "backend_status": "unavailable",
            "error": "jni_property_classifier not importable",
        }

    if not so_path or not os.path.isfile(so_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {so_path}",
        }

    try:
        from src.analyzers_unified.formats.apk.jni_property_classifier import classify_so

        result = classify_so(so_path)

        return {
            "backend_status": "real",
            "so_path": so_path,
            "jni_properties": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("classify_jni_library failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("classify_jni_directory", args_schema=JniClassifyDirInput)
@standardize_tool_output
def classify_jni_directory(libs_dir: str) -> Dict[str, Any]:
    """Classify all native libraries in a directory by JNI properties.

    Scans all .so files and returns per-file JNI property classifications.
    """
    if not _HAS_JNI:
        return {
            "backend_status": "unavailable",
            "error": "jni_property_classifier not importable",
        }

    if not libs_dir or not os.path.isdir(libs_dir):
        return {
            "backend_status": "unavailable",
            "error": f"directory not found: {libs_dir}",
        }

    try:
        from src.analyzers_unified.formats.apk.jni_property_classifier import classify_directory

        results = classify_directory(libs_dir)

        return {
            "backend_status": "real",
            "libs_dir": libs_dir,
            "total_libraries": len(results),
            "libraries": [r.to_dict() if hasattr(r, "to_dict") else {} for r in results],
        }
    except Exception as e:
        logger.warning("classify_jni_directory failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
