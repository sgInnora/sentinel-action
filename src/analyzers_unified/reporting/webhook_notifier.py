"""Webhook Notifier — send scan results to external endpoints.

Supports scan-complete, finding-alert, and batch-summary notifications
via HTTP POST with JSON payload.
"""

import json
import logging
import time
from typing import Any, Dict, List, Optional
from urllib.error import URLError
from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10


class WebhookPayload:
    """Construct standardized webhook payloads."""

    @staticmethod
    def scan_complete(
        apk_path: str,
        findings_count: int,
        critical_count: int,
        high_count: int,
        duration_seconds: float,
        report_path: str = "",
        success_rate: float = 0.0,
    ) -> Dict[str, Any]:
        return {
            "event": "scan.complete",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "data": {
                "apk_path": apk_path,
                "findings_count": findings_count,
                "critical_count": critical_count,
                "high_count": high_count,
                "duration_seconds": round(duration_seconds, 1),
                "success_rate": round(success_rate, 3),
                "report_path": report_path,
            },
        }

    @staticmethod
    def finding_alert(
        title: str,
        severity: str,
        cwe_id: str = "",
        description: str = "",
        cvss_score: Optional[float] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "event": "finding.alert",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "data": {
                "title": title,
                "severity": severity,
                "cwe_id": cwe_id,
                "description": description[:500],
            },
        }
        if cvss_score is not None:
            payload["data"]["cvss_score"] = cvss_score
        return payload

    @staticmethod
    def batch_summary(
        total_apks: int,
        succeeded: int,
        failed: int,
        total_findings: int,
        total_critical: int,
        duration_seconds: float,
    ) -> Dict[str, Any]:
        return {
            "event": "batch.summary",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "data": {
                "total_apks": total_apks,
                "succeeded": succeeded,
                "failed": failed,
                "total_findings": total_findings,
                "total_critical": total_critical,
                "duration_seconds": round(duration_seconds, 1),
            },
        }


class WebhookNotifier:
    """Send notifications to webhook endpoints."""

    def __init__(
        self,
        urls: Optional[List[str]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: int = DEFAULT_TIMEOUT,
    ):
        self.urls = urls or []
        self.headers = headers or {"Content-Type": "application/json"}
        self.timeout = timeout
        self._stats = {"sent": 0, "failed": 0, "last_error": ""}

    def add_url(self, url: str) -> None:
        if url not in self.urls:
            self.urls.append(url)

    def remove_url(self, url: str) -> bool:
        if url in self.urls:
            self.urls.remove(url)
            return True
        return False

    def send(self, payload: Dict[str, Any], url: Optional[str] = None) -> Dict[str, Any]:
        """Send payload to one or all registered URLs.

        Returns dict with: success, sent_count, failed_count, errors.
        """
        targets = [url] if url else self.urls
        results = {"success": True, "sent_count": 0, "failed_count": 0, "errors": []}

        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        for target in targets:
            try:
                req = Request(target, data=body, headers=self.headers, method="POST")
                with urlopen(req, timeout=self.timeout) as resp:
                    status = resp.status
                if 200 <= status < 300:
                    results["sent_count"] += 1
                    self._stats["sent"] += 1
                else:
                    results["failed_count"] += 1
                    results["errors"].append(f"{target}: HTTP {status}")
                    self._stats["failed"] += 1
            except (URLError, TimeoutError, OSError) as e:
                results["failed_count"] += 1
                results["errors"].append(f"{target}: {str(e)[:200]}")
                self._stats["failed"] += 1
                self._stats["last_error"] = str(e)[:200]
                logger.warning(f"Webhook failed for {target}: {e}")

        results["success"] = results["failed_count"] == 0
        return results

    def notify_scan_complete(self, **kwargs: Any) -> Dict[str, Any]:
        return self.send(WebhookPayload.scan_complete(**kwargs))

    def notify_finding_alert(self, **kwargs: Any) -> Dict[str, Any]:
        return self.send(WebhookPayload.finding_alert(**kwargs))

    def get_stats(self) -> Dict[str, Any]:
        return dict(self._stats)
