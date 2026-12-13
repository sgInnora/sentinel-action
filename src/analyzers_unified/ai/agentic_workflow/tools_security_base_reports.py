"""Security report generator and base report generator tools.

Top1 rationale (2026-07-26):
- SecurityReportGenerator produces Markdown/HTML/JSON security reports from
  structured findings — core reporting capability. Previously a capability island.
- BaseReportGenerator provides the abstract report generation foundation with
  format validation and template support — essential for extensible reporting.
  Previously a capability island.

Honesty contract:
- backend_status=real when the report actually generated.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents report content or findings.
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
_HAS_SECURITY_REPORT = True
_HAS_BASE_REPORT = True


class SecurityReportInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(
        description="List of finding dicts with title, severity, cwe_id, etc."
    )
    target: str = Field(description="Target name (APK/binary path or identifier)")
    format: str = Field(default="markdown", description="Output format: markdown, html, json")
    title: str = Field(default="Security Analysis Report", description="Report title")


class BaseReportInput(BaseModel):
    analysis_result: Dict[str, Any] = Field(
        description="Analysis result dict to generate report from"
    )
    format: str = Field(default="html", description="Output format: html, pdf, markdown")


class SupportedFormatsInput(BaseModel):
    pass


@tool("generate_security_report", args_schema=SecurityReportInput)
@standardize_tool_output
def generate_security_report(
    findings: List[Dict[str, Any]],
    target: str,
    format: str = "markdown",
    title: str = "Security Analysis Report",
) -> Dict[str, Any]:
    """Generate a security report from structured findings.

    Produces Markdown, HTML, or JSON reports with severity classification,
    CWE mapping, CVSS scores, and remediation guidance.
    """
    if not _HAS_SECURITY_REPORT:
        return {
            "backend_status": "unavailable",
            "error": "security_report_generator not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        from src.analyzers_unified.reporting.security_report_generator.security_report_generator import (
            Finding,
            ReportFormat,
            ReportMetadata,
            ReportSeverity,
            SecurityReportGenerator,
        )

        generator = SecurityReportGenerator()

        # Convert dict findings to Finding objects
        sev_map = {e.value: e for e in ReportSeverity}
        finding_objs = []
        for f in findings:
            sev = sev_map.get(f.get("severity", "info").lower(), ReportSeverity.INFO)
            finding_objs.append(
                Finding(
                    id=f.get("id", ""),
                    title=f.get("title", ""),
                    description=f.get("description", ""),
                    severity=sev,
                    category=f.get("category", "general"),
                    cwe_id=f.get("cwe_id", ""),
                    cvss=f.get("cvss"),
                    location=f.get("location", ""),
                    evidence=f.get("evidence", []),
                    remediation=f.get("remediation", ""),
                    references=f.get("references", []),
                )
            )

        metadata = ReportMetadata(
            title=title,
            target=target,
        )

        fmt_map = {
            "markdown": ReportFormat.MARKDOWN,
            "html": ReportFormat.HTML,
            "json": ReportFormat.JSON,
        }
        fmt = fmt_map.get(format.lower(), ReportFormat.MARKDOWN)

        report_content = generator.generate(finding_objs, metadata, format=fmt)

        return {
            "backend_status": "real",
            "target": target,
            "format": format,
            "findings_count": len(findings),
            "report_length": len(report_content) if report_content else 0,
            "report_content": report_content[:10000] if report_content else "",
        }
    except Exception as e:
        logger.warning("generate_security_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_supported_report_formats", args_schema=SupportedFormatsInput)
@standardize_tool_output
def get_supported_report_formats() -> Dict[str, Any]:
    """Get all supported report output formats.

    Returns the list of formats supported by the base report generator
    (HTML, PDF, Markdown, JSON, SARIF, etc.).
    """
    if not _HAS_BASE_REPORT:
        return {
            "backend_status": "unavailable",
            "error": "base_report_generator not importable",
        }

    try:
        from src.analyzers_unified.reporting.base_report_generator import ReportFormat

        # ReportFormat enum has all supported formats
        formats = list(ReportFormat)

        return {
            "backend_status": "real",
            "supported_formats": [str(f) for f in formats],
            "total_formats": len(formats),
        }
    except Exception as e:
        logger.warning("get_supported_report_formats failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
