#!/usr/bin/env python3
"""Risk bypass assessment tools — wire RiskBypassAssessor into tool_registry/full_scan.

Honesty:
- backend_status=real on successful static pattern assessment of an existing file
- backend_status=unavailable when path missing / import failure
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:  # pragma: no cover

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


class RiskBypassBinaryInput(BaseModel):
    binary_path: str = Field(description="Binary/APK path to assess risk-control detection points")
    use_cache: bool = Field(default=True, description="Use in-process cache")


class RiskBypassApkInput(BaseModel):
    apk_path: str = Field(description="APK path for mass-scan signature")
    use_cache: bool = Field(default=True, description="Use in-process cache")


def _detection_findings(result: Any) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for dp in getattr(result, "detection_points", []) or []:
        dtype = getattr(getattr(dp, "detection_type", None), "name", None) or "UNKNOWN"
        difficulty = getattr(getattr(dp, "bypass_difficulty", None), "name", None) or "MEDIUM"
        severity = {
            "TRIVIAL": "low",
            "EASY": "low",
            "MEDIUM": "medium",
            "HARD": "high",
            "EXPERT": "critical",
        }.get(str(difficulty).upper(), "medium")
        findings.append(
            {
                "title": f"risk_detection:{dtype}:{getattr(dp, 'name', '')}",
                "severity": severity,
                "type": "risk_bypass_detection",
                "detection_type": dtype,
                "bypass_difficulty": difficulty,
                "location": getattr(dp, "location", ""),
                "evidence": getattr(dp, "description", "") or getattr(dp, "name", ""),
                "confidence": getattr(dp, "confidence", 0.0),
                "remediation": getattr(dp, "remediation", ""),
            }
        )
    return findings


def _run(path: str, use_cache: bool = True) -> Dict[str, Any]:
    if not path or not os.path.isfile(path):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"file_not_found: {path}",
            "findings": [],
            "finding_count": 0,
        }
    try:
        from src.analyzers_unified.risk_bypass import RiskBypassAssessor
    except Exception as e:  # pragma: no cover
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"analyzer_import_failed: {e}",
            "findings": [],
            "finding_count": 0,
        }
    try:
        assessor = RiskBypassAssessor()
        result = assessor.assess(str(path), use_cache=use_cache)
        data = result.to_dict() if hasattr(result, "to_dict") else {}
        findings = _detection_findings(result)
        data.update(
            {
                "success": True,
                "backend_status": "real",
                "mode": "string_pattern_static",
                "binary_path": str(Path(path).resolve()),
                "findings": findings,
                "finding_count": len(findings),
            }
        )
        return data
    except Exception as e:
        logger.exception("risk bypass assess failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "findings": [],
            "finding_count": 0,
            "binary_path": path,
        }


@tool("assess_risk_bypass", args_schema=RiskBypassBinaryInput)
@standardize_tool_output
def assess_risk_bypass(binary_path: str, use_cache: bool = True) -> Dict[str, Any]:
    """Assess risk-control detection points and bypass difficulty on a binary/APK."""
    return _run(binary_path, use_cache=use_cache)


@tool("assess_apk_risk_bypass", args_schema=RiskBypassApkInput)
@standardize_tool_output
def assess_apk_risk_bypass(apk_path: str, use_cache: bool = True) -> Dict[str, Any]:
    """APK mass-scan entry for risk-control bypass assessment."""
    return _run(apk_path, use_cache=use_cache)
