"""
API SDK — API客户端SDK
========================

对标: Snyk SDK, Semgrep CLI, Veracode API Wrapper
目标: 提供Python SDK供开发者集成
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanFormat(StrEnum):
    APK = "apk"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    FIRMWARE = "firmware"
    SOURCE = "source"
    AUTO = "auto"


class ReportFormat(StrEnum):
    SARIF = "sarif"
    HTML = "html"
    JSON = "json"
    MARKDOWN = "markdown"
    PDF = "pdf"
    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"


@dataclass
class ScanResult:
    scan_id: str
    status: ScanStatus
    findings: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    report_url: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    completed_at: str = ""
    error: str = ""


@dataclass
class Finding:
    finding_id: str = ""
    cwe_id: str = ""
    severity: str = ""
    title: str = ""
    description: str = ""
    file_path: str = ""
    line_number: int = 0
    remediation: str = ""


class SentinelSDK:
    """Innora-Sentinel API SDK"""

    def __init__(
        self, api_key: str, api_url: str = "https://api.innora.ai/v1", timeout: int = 300
    ) -> None:
        self.api_key = api_key
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout

    def _make_request(
        self, method: str, endpoint: str, data: dict | None = None, files: dict | None = None
    ) -> dict:
        """发送API请求"""
        url = f"{self.api_url}{endpoint}"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "User-Agent": "Innora-Sentinel-SDK/0.8.0",
        }

        if files:
            # 文件上传
            boundary = "----SentinelBoundary"
            body = b""
            for key, (filename, content) in files.items():
                body += f"--{boundary}\r\n".encode()
                body += f'Content-Disposition: form-data; name="{key}"; filename="{filename}"\r\n\r\n'.encode()
                body += content + b"\r\n"
            body += f"--{boundary}--\r\n".encode()
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
            req = Request(url, data=body, headers=headers, method=method)
        elif data:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
            req = Request(url, data=body, headers=headers, method=method)
        else:
            req = Request(url, headers=headers, method=method)

        try:
            with urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode())
        except HTTPError as e:
            return {"error": f"HTTP {e.code}: {e.reason}", "status_code": e.code}
        except URLError as e:
            return {"error": f"URL Error: {e.reason}"}
        except Exception as e:
            return {"error": str(e)}

    def health(self) -> dict:
        """检查API健康状态"""
        return self._make_request("GET", "/health")

    def scan_file(
        self, file_path: str, scan_format: ScanFormat = ScanFormat.AUTO, options: dict | None = None
    ) -> ScanResult:
        """扫描文件"""
        path = Path(file_path)
        if not path.exists():
            return ScanResult(
                scan_id="", status=ScanStatus.FAILED, error=f"File not found: {file_path}"
            )

        content = path.read_bytes()
        files = {"file": (path.name, content)}
        data = {"format": scan_format.value}
        if options:
            data.update(options)

        response = self._make_request("POST", "/scan", data=data, files=files)

        if "error" in response:
            return ScanResult(scan_id="", status=ScanStatus.FAILED, error=response["error"])

        return ScanResult(
            scan_id=response.get("scan_id", ""),
            status=ScanStatus(response.get("status", "pending")),
            findings=response.get("findings", []),
            summary=response.get("summary", {}),
            report_url=response.get("report_url", ""),
        )

    def get_scan(self, scan_id: str) -> ScanResult:
        """获取扫描状态"""
        response = self._make_request("GET", f"/scan/{scan_id}")
        if "error" in response:
            return ScanResult(scan_id=scan_id, status=ScanStatus.FAILED, error=response["error"])
        return ScanResult(
            scan_id=scan_id,
            status=ScanStatus(response.get("status", "pending")),
            findings=response.get("findings", []),
            summary=response.get("summary", {}),
            report_url=response.get("report_url", ""),
            completed_at=response.get("completed_at", ""),
        )

    def get_report(self, scan_id: str, report_format: ReportFormat = ReportFormat.SARIF) -> str:
        """获取报告"""
        response = self._make_request("GET", f"/scan/{scan_id}/report?format={report_format.value}")
        if "error" in response:
            return ""
        return response.get("report", "")

    def list_findings(self, scan_id: str) -> list[Finding]:
        """列出发现"""
        response = self._make_request("GET", f"/scan/{scan_id}/findings")
        if "error" in response:
            return []
        return [
            Finding(
                finding_id=f.get("id", ""),
                cwe_id=f.get("cwe_id", ""),
                severity=f.get("severity", ""),
                title=f.get("title", ""),
                description=f.get("description", ""),
                file_path=f.get("file_path", ""),
                line_number=f.get("line_number", 0),
                remediation=f.get("remediation", ""),
            )
            for f in response.get("findings", [])
        ]

    def apply_fix(self, scan_id: str, finding_id: str, dry_run: bool = True) -> dict:
        """应用修复"""
        data = {"finding_id": finding_id, "dry_run": dry_run}
        return self._make_request("POST", f"/scan/{scan_id}/fix", data=data)

    def get_quota(self) -> dict:
        """获取配额"""
        return self._make_request("GET", "/quota")

    def get_usage(self) -> dict:
        """获取用量"""
        return self._make_request("GET", "/usage")

    def list_cases(self) -> list[dict]:
        """列出案例"""
        response = self._make_request("GET", "/cases")
        return response.get("cases", []) if "error" not in response else []

    def create_case(self, title: str, description: str, scope: str = "analysis") -> dict:
        """创建案例"""
        data = {"title": title, "description": description, "scope": scope}
        return self._make_request("POST", "/cases", data=data)

    def search_rules(self, query: str) -> list[dict]:
        """搜索规则"""
        response = self._make_request("GET", f"/rules/search?q={query}")
        return response.get("rules", []) if "error" not in response else []

    def get_compliance_report(self, scan_id: str, framework: str = "masvs") -> dict:
        """获取合规报告"""
        return self._make_request("GET", f"/scan/{scan_id}/compliance?framework={framework}")

    def register_webhook(self, url: str, events: list[str], secret: str = "") -> dict:
        """注册webhook"""
        data = {"url": url, "events": events, "secret": secret}
        return self._make_request("POST", "/webhooks", data=data)

    def get_status_page(self) -> dict:
        """获取状态页面"""
        return self._make_request("GET", "/status")

    def get_training_modules(self, category: str = "") -> list[dict]:
        """获取培训模块"""
        endpoint = "/training"
        if category:
            endpoint += f"?category={category}"
        response = self._make_request("GET", endpoint)
        return response.get("modules", []) if "error" not in response else []


class SentinelSDKSync:
    """同步SDK便捷封装"""

    def __init__(self, api_key: str, api_url: str = "https://api.innora.ai/v1") -> None:
        self.sdk = SentinelSDK(api_key, api_url)

    def scan(self, file_path: str) -> ScanResult:
        """快速扫描"""
        return self.sdk.scan_file(file_path)

    def wait_for_completion(
        self, scan_id: str, poll_interval: int = 5, max_wait: int = 300
    ) -> ScanResult:
        """等待扫描完成"""
        import time

        elapsed = 0
        while elapsed < max_wait:
            result = self.sdk.get_scan(scan_id)
            if result.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
                return result
            time.sleep(poll_interval)
            elapsed += poll_interval
        return ScanResult(
            scan_id=scan_id, status=ScanStatus.FAILED, error="Timeout waiting for scan completion"
        )

    def scan_and_wait(self, file_path: str, max_wait: int = 300) -> ScanResult:
        """扫描并等待完成"""
        result = self.scan(file_path)
        if result.status == ScanStatus.FAILED:
            return result
        return self.wait_for_completion(result.scan_id, max_wait=max_wait)
