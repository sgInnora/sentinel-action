"""Enterprise report generation and scan history tools.

Top1 rationale (2026-07-26):
- EnterpriseReportGenerator produces executive summaries, OWASP compliance
  reports, and HTML/Markdown renders — a core deliverable for enterprise customers.
- ScanHistoryStore provides file-based scan history with trend analysis —
  essential for tracking security posture over time.
- Both were capability islands: not reachable from any @tool or product path.

Honesty contract:
- backend_status=real when the report/history was actually generated.
- backend_status=unavailable when the input is invalid or the engine fails.
- Never invents report content or scan history records.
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


try:
    from src.analyzers_unified.reporting.enterprise_report_generator import (
        EnterpriseReportGenerator,
        ReportType,
    )

    _HAS_ENTERPRISE_REPORT = True
except ImportError as e:
    _HAS_ENTERPRISE_REPORT = False
    logger.debug("enterprise_report_generator unavailable: %s", e)

try:
    from src.analyzers_unified.reporting.scan_history import ScanHistoryStore, ScanRecord

    _HAS_SCAN_HISTORY = True
except ImportError as e:
    _HAS_SCAN_HISTORY = False
    logger.debug("scan_history unavailable: %s", e)


class EnterpriseReportInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="List of finding dicts")
    target: str = Field(description="Target name (APK/binary path or identifier)")
    report_type: str = Field(
        default="vulnerability",
        description="Report type: vulnerability, compliance, executive",
    )
    format: str = Field(
        default="html",
        description="Output format: html or markdown",
    )


class ScanHistoryInput(BaseModel):
    apk_name: Optional[str] = Field(default=None, description="Filter by APK name")
    limit: int = Field(default=50, description="Maximum records to return")


class ScanTrendInput(BaseModel):
    apk_name: str = Field(description="APK name to get trend for")
    metric: str = Field(
        default="findings_count",
        description="Metric to trend: findings_count, critical_count, etc.",
    )


class ScanSummaryInput(BaseModel):
    pass


@tool("generate_enterprise_report", args_schema=EnterpriseReportInput)
@standardize_tool_output
def generate_enterprise_report(
    findings: List[Dict[str, Any]],
    target: str,
    report_type: str = "vulnerability",
    format: str = "html",
) -> Dict[str, Any]:
    """Generate an enterprise-grade security report with executive summary.

    Produces HTML or Markdown reports with executive summary, OWASP compliance
    mapping, and detailed findings. Supports vulnerability, compliance, and
    executive report types.
    """
    if not _HAS_ENTERPRISE_REPORT:
        return {
            "backend_status": "unavailable",
            "error": "enterprise_report_generator not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        generator = EnterpriseReportGenerator()

        rt_map = {
            "vulnerability": ReportType.VULNERABILITY,
            "compliance": ReportType.COMPLIANCE,
            "executive": ReportType.EXECUTIVE,
        }
        rt = rt_map.get(report_type.lower(), ReportType.VULNERABILITY)

        report_content = generator.generate(
            findings=findings,
            target=target,
            report_type=rt,
            format=format,
        )

        return {
            "backend_status": "real",
            "target": target,
            "report_type": report_type,
            "format": format,
            "findings_count": len(findings),
            "report_content_length": len(report_content) if report_content else 0,
            "report_content": report_content[:10000] if report_content else "",
        }
    except Exception as e:
        logger.warning("generate_enterprise_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_scan_history", args_schema=ScanHistoryInput)
@standardize_tool_output
def get_scan_history(
    apk_name: Optional[str] = None,
    limit: int = 50,
) -> Dict[str, Any]:
    """Retrieve scan history records, optionally filtered by APK name.

    Returns a list of past scan records with timestamps, findings counts,
    and severity breakdowns.
    """
    if not _HAS_SCAN_HISTORY:
        return {
            "backend_status": "unavailable",
            "error": "scan_history not importable",
        }

    try:
        store = ScanHistoryStore()
        records = store.get_history(apk_name=apk_name, limit=limit)

        return {
            "backend_status": "real",
            "total_records": len(records),
            "records": [r.to_dict() for r in records],
        }
    except Exception as e:
        logger.warning("get_scan_history failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_scan_trend", args_schema=ScanTrendInput)
@standardize_tool_output
def get_scan_trend(apk_name: str, metric: str = "findings_count") -> Dict[str, Any]:
    """Get trend data for a specific metric across scans of an APK.

    Returns time-series data for tracking security posture changes over time.
    """
    if not _HAS_SCAN_HISTORY:
        return {
            "backend_status": "unavailable",
            "error": "scan_history not importable",
        }

    try:
        store = ScanHistoryStore()
        trend = store.get_trend(apk_name=apk_name, metric=metric)

        return {
            "backend_status": "real",
            "apk_name": apk_name,
            "metric": metric,
            "data_points": len(trend),
            "trend": trend,
        }
    except Exception as e:
        logger.warning("get_scan_trend failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_scan_summary", args_schema=ScanSummaryInput)
@standardize_tool_output
def get_scan_summary() -> Dict[str, Any]:
    """Get an aggregate summary of all scan history.

    Returns total scans, unique APKs, average findings, and severity
    distribution across all historical scans.
    """
    if not _HAS_SCAN_HISTORY:
        return {
            "backend_status": "unavailable",
            "error": "scan_history not importable",
        }

    try:
        store = ScanHistoryStore()
        summary = store.get_summary()

        return {
            "backend_status": "real",
            "summary": summary,
        }
    except Exception as e:
        logger.warning("get_scan_summary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
