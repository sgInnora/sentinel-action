"""Unified report generation and batch scanning tools.

Top1 rationale (2026-07-26):
- UnifiedReportGenerator produces JSON/SARIF/HTML/Markdown reports from
  vulnerability findings — a core reporting capability. Previously a capability island.
- BatchScanner enables batch APK scanning with summary generation — essential
  for enterprise workflows. Previously a capability island.
- BaseReportGenerator provides the abstract report generation foundation with
  HTML/PDF/Markdown format support. Previously a capability island.

Honesty contract:
- backend_status=real when the report/scan actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents report content or scan results.
"""

from __future__ import annotations

import logging
import os
import tempfile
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
_HAS_UNIFIED = True
_HAS_BATCH = True


class UnifiedReportInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="List of vulnerability finding dicts")
    target: str = Field(description="Target name (APK/binary path or identifier)")
    format: str = Field(default="json", description="Output format: json, sarif, html, markdown")
    filename: str = Field(default="report", description="Output filename (without extension)")


class BatchScanInput(BaseModel):
    apk_dir: str = Field(description="Directory containing APK files to batch scan")
    output_dir: Optional[str] = Field(
        default=None, description="Optional output directory for results"
    )


class BatchScanSingleInput(BaseModel):
    apk_path: str = Field(description="Path to a single APK file to scan")


@tool("generate_unified_report", args_schema=UnifiedReportInput)
@standardize_tool_output
def generate_unified_report(
    findings: List[Dict[str, Any]],
    target: str,
    format: str = "json",
    filename: str = "report",
) -> Dict[str, Any]:
    """Generate a unified security report in JSON, SARIF, HTML, or Markdown format.

    Produces industry-standard reports from vulnerability findings.
    SARIF output is compatible with GitHub Code Scanning.
    """
    if not _HAS_UNIFIED:
        return {
            "backend_status": "unavailable",
            "error": "unified_report_generator not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        from src.analyzers_unified.reporting.unified_report_generator import (
            ReportFormat,
            ReportMetadata,
            UnifiedReportGenerator,
            Vulnerability,
        )

        output_dir = tempfile.mkdtemp(prefix="sentinel_report_")
        generator = UnifiedReportGenerator(output_dir=output_dir)

        import uuid

        generator.set_metadata(
            ReportMetadata(
                report_id=str(uuid.uuid4()),
                target_name=target,
                scanned_by="Innora-Sentinel",
            )
        )

        vulns = []
        for f in findings:
            vulns.append(
                Vulnerability(
                    id=f.get("id", str(uuid.uuid4())),
                    title=f.get("title", ""),
                    severity=f.get("severity", "unknown"),
                    cwe_id=f.get("cwe_id", ""),
                    description=f.get("description", ""),
                    file_path=f.get("file", f.get("file_path", "")),
                    line_number=f.get("line", f.get("line_number", 0)),
                )
            )
        generator.add_findings(vulns)

        fmt_map = {
            "json": ReportFormat.JSON,
            "sarif": ReportFormat.SARIF,
            "html": ReportFormat.HTML,
            "markdown": ReportFormat.MARKDOWN,
        }
        fmt = fmt_map.get(format.lower(), ReportFormat.JSON)

        report_path = generator.generate(format=fmt, filename=filename)

        return {
            "backend_status": "real",
            "target": target,
            "format": format,
            "findings_count": len(findings),
            "report_path": report_path,
            "output_dir": output_dir,
        }
    except Exception as e:
        logger.warning("generate_unified_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("batch_scan_apks", args_schema=BatchScanInput)
@standardize_tool_output
def batch_scan_apks(
    apk_dir: str,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Batch scan all APK files in a directory.

    Scans each APK file and produces a summary with per-file results.
    Useful for enterprise workflows processing multiple applications.
    """
    if not _HAS_BATCH:
        return {
            "backend_status": "unavailable",
            "error": "batch_scan not importable",
        }

    if not apk_dir or not os.path.isdir(apk_dir):
        return {
            "backend_status": "unavailable",
            "error": f"directory not found: {apk_dir}",
        }

    try:
        from src.analyzers_unified.reporting.batch_scan import BatchScanner

        if output_dir is None:
            output_dir = tempfile.mkdtemp(prefix="sentinel_batch_")

        scanner = BatchScanner(output_dir=output_dir)
        results = scanner.scan_directory(apk_dir)
        summary = scanner.generate_summary(results)

        return {
            "backend_status": "real",
            "apk_dir": apk_dir,
            "output_dir": output_dir,
            "total_scanned": len(results),
            "summary": summary,
        }
    except Exception as e:
        logger.warning("batch_scan_apks failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("scan_single_apk_batch", args_schema=BatchScanSingleInput)
@standardize_tool_output
def scan_single_apk_batch(apk_path: str) -> Dict[str, Any]:
    """Scan a single APK file using the batch scanner.

    Returns per-file scan results including findings count, duration,
    and tool execution status.
    """
    if not _HAS_BATCH:
        return {
            "backend_status": "unavailable",
            "error": "batch_scan not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        from src.analyzers_unified.reporting.batch_scan import BatchScanner

        output_dir = tempfile.mkdtemp(prefix="sentinel_batch_")
        scanner = BatchScanner(output_dir=output_dir)
        result = scanner.scan_single(apk_path)

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else str(result),
        }
    except Exception as e:
        logger.warning("scan_single_apk_batch failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
