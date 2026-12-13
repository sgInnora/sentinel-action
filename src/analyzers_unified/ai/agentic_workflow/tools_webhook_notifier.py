"""Webhook notification tools for ASPM/SIEM integration.

Top1 rationale (2026-07-26):
- ASPM platforms (Snyk, Wiz, Datadog) all support webhook integrations for
  scan-complete and finding-alert events.
- WebhookNotifier (webhook_notifier.py) constructs standardized payloads and
  sends them via HTTP POST, but was not reachable from any @tool path.
- Wiring it enables full_scan and SaaS paths to notify external systems.

Honesty contract:
- backend_status=real when the webhook was actually sent (HTTP 2xx received).
- backend_status=unavailable when no URLs are configured or the HTTP call failed.
- Never claims notification success without a real HTTP response.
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


try:
    from src.analyzers_unified.reporting.webhook_notifier import WebhookNotifier, WebhookPayload

    _HAS_WEBHOOK_ENGINE = True
except ImportError as e:
    _HAS_WEBHOOK_ENGINE = False
    logger.debug("webhook_notifier engine unavailable: %s", e)


class WebhookScanCompleteInput(BaseModel):
    urls: List[str] = Field(description="Webhook endpoint URLs to notify")
    apk_path: str = Field(description="Analyzed APK/binary path")
    findings_count: int = Field(description="Total findings count")
    critical_count: int = Field(description="Critical severity findings count")
    high_count: int = Field(description="High severity findings count")
    duration_seconds: float = Field(description="Scan duration in seconds")
    report_path: str = Field(default="", description="Optional report file path")
    success_rate: float = Field(default=0.0, description="Tool success rate 0-1")


class WebhookFindingAlertInput(BaseModel):
    urls: List[str] = Field(description="Webhook endpoint URLs to notify")
    title: str = Field(description="Finding title")
    severity: str = Field(description="Severity label: critical/high/medium/low")
    cwe_id: str = Field(default="", description="CWE identifier")
    description: str = Field(default="", description="Finding description")
    cvss_score: Optional[float] = Field(default=None, description="CVSS score if available")


class WebhookBatchSummaryInput(BaseModel):
    urls: List[str] = Field(description="Webhook endpoint URLs to notify")
    total_apks: int = Field(description="Total APKs in batch")
    succeeded: int = Field(description="Succeeded count")
    failed: int = Field(description="Failed count")
    total_findings: int = Field(description="Total findings across batch")
    total_critical: int = Field(description="Total critical findings")
    duration_seconds: float = Field(description="Batch duration in seconds")


@tool("notify_scan_complete", args_schema=WebhookScanCompleteInput)
@standardize_tool_output
def notify_scan_complete(
    urls: List[str],
    apk_path: str,
    findings_count: int,
    critical_count: int,
    high_count: int,
    duration_seconds: float,
    report_path: str = "",
    success_rate: float = 0.0,
) -> Dict[str, Any]:
    """Send a scan-complete webhook notification to one or more endpoints."""
    if not _HAS_WEBHOOK_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "webhook_notifier engine not importable",
            "success": False,
        }

    if not urls:
        return {
            "backend_status": "unavailable",
            "error": "no webhook URLs provided",
            "success": False,
        }

    try:
        notifier = WebhookNotifier(urls=urls)
        payload = WebhookPayload.scan_complete(
            apk_path=apk_path,
            findings_count=findings_count,
            critical_count=critical_count,
            high_count=high_count,
            duration_seconds=duration_seconds,
            report_path=report_path,
            success_rate=success_rate,
        )
        result = notifier.send(payload)
        return {
            "backend_status": "real",
            "success": result["success"],
            "sent_count": result["sent_count"],
            "failed_count": result["failed_count"],
            "errors": result["errors"],
        }
    except Exception as e:
        logger.warning("notify_scan_complete failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "success": False,
        }


@tool("notify_finding_alert", args_schema=WebhookFindingAlertInput)
@standardize_tool_output
def notify_finding_alert(
    urls: List[str],
    title: str,
    severity: str,
    cwe_id: str = "",
    description: str = "",
    cvss_score: Optional[float] = None,
) -> Dict[str, Any]:
    """Send a finding-alert webhook notification to one or more endpoints."""
    if not _HAS_WEBHOOK_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "webhook_notifier engine not importable",
            "success": False,
        }

    if not urls:
        return {
            "backend_status": "unavailable",
            "error": "no webhook URLs provided",
            "success": False,
        }

    try:
        notifier = WebhookNotifier(urls=urls)
        payload = WebhookPayload.finding_alert(
            title=title,
            severity=severity,
            cwe_id=cwe_id,
            description=description,
            cvss_score=cvss_score,
        )
        result = notifier.send(payload)
        return {
            "backend_status": "real",
            "success": result["success"],
            "sent_count": result["sent_count"],
            "failed_count": result["failed_count"],
            "errors": result["errors"],
        }
    except Exception as e:
        logger.warning("notify_finding_alert failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "success": False,
        }


@tool("notify_batch_summary", args_schema=WebhookBatchSummaryInput)
@standardize_tool_output
def notify_batch_summary(
    urls: List[str],
    total_apks: int,
    succeeded: int,
    failed: int,
    total_findings: int,
    total_critical: int,
    duration_seconds: float,
) -> Dict[str, Any]:
    """Send a batch-scan summary webhook notification to one or more endpoints."""
    if not _HAS_WEBHOOK_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "webhook_notifier engine not importable",
            "success": False,
        }

    if not urls:
        return {
            "backend_status": "unavailable",
            "error": "no webhook URLs provided",
            "success": False,
        }

    try:
        notifier = WebhookNotifier(urls=urls)
        payload = WebhookPayload.batch_summary(
            total_apks=total_apks,
            succeeded=succeeded,
            failed=failed,
            total_findings=total_findings,
            total_critical=total_critical,
            duration_seconds=duration_seconds,
        )
        result = notifier.send(payload)
        return {
            "backend_status": "real",
            "success": result["success"],
            "sent_count": result["sent_count"],
            "failed_count": result["failed_count"],
            "errors": result["errors"],
        }
    except Exception as e:
        logger.warning("notify_batch_summary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "success": False,
        }
