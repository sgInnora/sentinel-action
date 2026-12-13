#!/usr/bin/env python3
"""Business logic analysis tools — wire BusinessLogicAnalyzer into tool_registry/full_scan.

Background:
- BusinessLogicAnalyzer already identifies login/payment/risk/API patterns via strings.
- Pipeline stage exists, but tool_registry only auto-discovers tools_*.py @tool functions.
- This wrapper makes business-logic analysis reachable from full_scan / LangGraph.

Honesty:
- backend_status=real on successful analyze of an existing file.
- backend_status=unavailable when path missing or analyzer import fails.
- Never invent components beyond analyzer output.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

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


class AnalyzeBusinessLogicInput(BaseModel):
    binary_path: str = Field(description="Binary/APK/file path to analyze for business logic")
    use_cache: bool = Field(default=True, description="Use in-process analyzer cache")


class AnalyzeApkBusinessLogicInput(BaseModel):
    apk_path: str = Field(description="APK path (alias for mass-scan signature)")
    use_cache: bool = Field(default=True, description="Use in-process analyzer cache")


def _result_to_dict(result: Any) -> Dict[str, Any]:
    if hasattr(result, "to_dict"):
        data = result.to_dict()
    else:
        data = {
            "components": getattr(result, "components", []),
            "business_flows": getattr(result, "business_flows", []),
            "api_endpoints": getattr(result, "api_endpoints", []),
            "risk_indicators": getattr(result, "risk_indicators", []),
            "confidence": getattr(result, "confidence", 0.0),
            "analysis_time": getattr(result, "analysis_time", 0.0),
        }
    # Normalize findings-like surface for full_scan extractors.
    findings: List[Dict[str, Any]] = []
    for c in data.get("components") or []:
        if not isinstance(c, dict):
            continue
        risk = str(c.get("risk_level") or "INFO").upper()
        severity = {
            "CRITICAL": "critical",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
            "INFO": "info",
        }.get(risk, "info")
        findings.append(
            {
                "title": f"business_component:{c.get('type', 'UNKNOWN')}:{c.get('name', '')}",
                "severity": severity,
                "type": "business_logic",
                "component": c,
                "evidence": f"{c.get('class_name', '')}.{c.get('method_name', '')} conf={c.get('confidence')}",
            }
        )
    for ep in data.get("api_endpoints") or []:
        findings.append(
            {
                "title": f"business_api_endpoint:{ep}",
                "severity": "info",
                "type": "business_api",
                "evidence": str(ep),
            }
        )
    data["findings"] = findings
    data["finding_count"] = len(findings)
    return data


def _analyze_path(path: str, use_cache: bool = True) -> Dict[str, Any]:
    if not path or not os.path.isfile(path):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"file_not_found: {path}",
            "findings": [],
            "finding_count": 0,
        }
    try:
        from src.analyzers_unified.business import BusinessLogicAnalyzer
    except Exception as e:  # pragma: no cover
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"analyzer_import_failed: {e}",
            "findings": [],
            "finding_count": 0,
        }

    try:
        analyzer = BusinessLogicAnalyzer()
        result = analyzer.analyze(str(path), use_cache=use_cache)
        data = _result_to_dict(result)
        data["success"] = True
        data["backend_status"] = "real"
        data["binary_path"] = str(Path(path).resolve())
        data["mode"] = "string_pattern_static"
        return data
    except Exception as e:
        logger.exception("business logic analyze failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "findings": [],
            "finding_count": 0,
            "binary_path": path,
        }


@tool("analyze_business_logic", args_schema=AnalyzeBusinessLogicInput)
@standardize_tool_output
def analyze_business_logic(binary_path: str, use_cache: bool = True) -> Dict[str, Any]:
    """Analyze a binary/APK for login/payment/risk/API business-logic patterns."""
    return _analyze_path(binary_path, use_cache=use_cache)


@tool("analyze_apk_business_logic", args_schema=AnalyzeApkBusinessLogicInput)
@standardize_tool_output
def analyze_apk_business_logic(apk_path: str, use_cache: bool = True) -> Dict[str, Any]:
    """APK-path entry for mass scan: business-logic pattern analysis."""
    return _analyze_path(apk_path, use_cache=use_cache)
