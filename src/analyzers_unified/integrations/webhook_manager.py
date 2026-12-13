"""
Webhook Manager — Webhook通知系统
==================================

对标: Snyk Webhooks, Veracode Webhooks, GitHub Webhooks
目标: 扫描完成/发现漏洞时自动通知外部系统
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)


class WebhookEvent(StrEnum):
    SCAN_STARTED = "scan.started"
    SCAN_COMPLETED = "scan.completed"
    SCAN_FAILED = "scan.failed"
    FINDING_CRITICAL = "finding.critical"
    FINDING_HIGH = "finding.high"
    FINDING_MEDIUM = "finding.medium"
    COMPLIANCE_VIOLATION = "compliance.violation"
    QUOTA_WARNING = "quota.warning"
    QUOTA_EXCEEDED = "quota.exceeded"


@dataclass
class WebhookConfig:
    url: str
    secret: str = ""
    events: list[WebhookEvent] = field(default_factory=lambda: [e for e in WebhookEvent])
    is_active: bool = True
    timeout_sec: int = 30
    retry_count: int = 3
    tenant_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class WebhookDelivery:
    event: WebhookEvent
    url: str
    payload: dict
    status_code: int = 0
    success: bool = False
    error: str = ""
    delivered_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    attempt: int = 1


class WebhookManager:
    """Webhook管理器"""

    def __init__(self) -> None:
        self.webhooks: dict[str, WebhookConfig] = {}
        self.delivery_log: list[WebhookDelivery] = []

    def register(self, webhook_id: str, config: WebhookConfig) -> None:
        self.webhooks[webhook_id] = config
        logger.info(f"Webhook registered: {webhook_id} -> {config.url}")

    def unregister(self, webhook_id: str) -> bool:
        if webhook_id in self.webhooks:
            del self.webhooks[webhook_id]
            return True
        return False

    def list_webhooks(self) -> list[dict]:
        return [
            {
                "id": wid,
                "url": w.url,
                "events": [e.value for e in w.events],
                "is_active": w.is_active,
                "tenant_id": w.tenant_id,
            }
            for wid, w in self.webhooks.items()
        ]

    def _sign_payload(self, secret: str, payload: bytes) -> str:
        return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

    def _build_payload(self, event: WebhookEvent, data: dict) -> dict:
        return {
            "event": event.value,
            "timestamp": datetime.now(UTC).isoformat(),
            "data": data,
        }

    def deliver(
        self, webhook_id: str, event: WebhookEvent, data: dict, dry_run: bool = False
    ) -> WebhookDelivery:
        """投递webhook"""
        webhook = self.webhooks.get(webhook_id)
        if not webhook:
            return WebhookDelivery(
                event=event,
                url="",
                payload={},
                success=False,
                error=f"Webhook {webhook_id} not found",
            )

        if not webhook.is_active:
            return WebhookDelivery(
                event=event,
                url=webhook.url,
                payload={},
                success=False,
                error="Webhook inactive",
            )

        if event not in webhook.events:
            return WebhookDelivery(
                event=event,
                url=webhook.url,
                payload={},
                success=False,
                error=f"Event {event.value} not subscribed",
            )

        payload = self._build_payload(event, data)
        payload_bytes = json.dumps(payload).encode()

        if dry_run:
            delivery = WebhookDelivery(
                event=event,
                url=webhook.url,
                payload=payload,
                success=True,
                status_code=200,
            )
            self.delivery_log.append(delivery)
            return delivery

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Innora-Sentinel-Webhook/1.0",
            "X-Sentinel-Event": event.value,
        }
        if webhook.secret:
            signature = self._sign_payload(webhook.secret, payload_bytes)
            headers["X-Sentinel-Signature"] = f"sha256={signature}"

        delivery = WebhookDelivery(event=event, url=webhook.url, payload=payload)

        for attempt in range(1, webhook.retry_count + 1):
            delivery.attempt = attempt
            try:
                req = Request(webhook.url, data=payload_bytes, headers=headers, method="POST")
                with urlopen(req, timeout=webhook.timeout_sec) as resp:
                    delivery.status_code = resp.status
                    delivery.success = 200 <= resp.status < 300
                    if delivery.success:
                        break
            except Exception as e:
                delivery.error = str(e)
                delivery.success = False

        self.delivery_log.append(delivery)
        return delivery

    def broadcast(
        self, event: WebhookEvent, data: dict, dry_run: bool = False
    ) -> list[WebhookDelivery]:
        """广播事件到所有订阅的webhook"""
        results = []
        for webhook_id in list(self.webhooks.keys()):
            result = self.deliver(webhook_id, event, data, dry_run)
            results.append(result)
        return results

    def get_delivery_log(self, webhook_id: str = "", limit: int = 100) -> list[dict]:
        """获取投递日志"""
        log = self.delivery_log
        if webhook_id:
            log = [
                d for d in log if d.url == self.webhooks.get(webhook_id, WebhookConfig(url="")).url
            ]
        return [
            {
                "event": d.event.value,
                "url": d.url,
                "status_code": d.status_code,
                "success": d.success,
                "error": d.error,
                "delivered_at": d.delivered_at,
                "attempt": d.attempt,
            }
            for d in log[-limit:]
        ]

    def verify_signature(self, secret: str, payload: bytes, signature: str) -> bool:
        """验证签名 (用于接收端验证)"""
        expected = self._sign_payload(secret, payload)
        expected_full = f"sha256={expected}"
        return hmac.compare_digest(expected_full, signature)
