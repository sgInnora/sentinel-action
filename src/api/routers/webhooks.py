"""【c455 新增】Webhook 集成 REST API——Webhook 集成 API 化（P1）。

【c475 升级】投递日志持久化——WebhookManager 投递日志持久化（P2）。
提供 webhook 配置的持久化 CRUD（注册/列表/更新/注销/测试投递/投递日志）。
修复前: WebhookManager 使用内存存储——重启后配置丢失 + 无租户隔离。
修复后: 配置持久化到 SaasWebhook 表 + 租户隔离（tenant_id 关联）。
【c475】投递日志持久化到 SaasWebhookDeliveryLog 表——重启后不丢失。

端点:
  GET    /v1/webhooks                       — webhook 列表（租户隔离）
  POST   /v1/webhooks                       — 注册 webhook（持久化）
  PUT    /v1/webhooks/{webhook_id}          — 更新 webhook 配置
  DELETE /v1/webhooks/{webhook_id}          — 注销 webhook
  POST   /v1/webhooks/{webhook_id}/test    — 测试投递（发送测试事件）
  GET    /v1/webhooks/{webhook_id}/delivery-log — 投递日志
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from src.analyzers_unified.integrations.webhook_manager import (
    WebhookConfig,
    WebhookEvent,
    WebhookManager,
)
from src.api.services.db_models import SaasWebhook, SaasWebhookDeliveryLog
from src.api.services.saas_auth import verify_api_key
from src.api.services.saas_db import SessionLocal


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1", tags=["webhooks"])

# 全局 WebhookManager 实例（投递引擎——内存态——投递日志不持久化）
_webhook_manager = WebhookManager()

VALID_EVENTS = {e.value for e in WebhookEvent}


class WebhookRegisterRequest(BaseModel):
    url: str = Field(..., max_length=500)
    events: list[str] = Field(default_factory=lambda: ["scan.completed"])
    secret: Optional[str] = Field(None, max_length=200)


class WebhookUpdateRequest(BaseModel):
    url: Optional[str] = Field(None, max_length=500)
    events: Optional[list[str]] = None
    secret: Optional[str] = Field(None, max_length=200)
    is_active: Optional[bool] = None


class WebhookResponse(BaseModel):
    webhook_id: str
    url: str
    events: list[str]
    is_active: bool
    created_at: str
    updated_at: Optional[str] = None


class WebhookTestResponse(BaseModel):
    webhook_id: str
    test_event: str
    delivered: bool
    status_code: Optional[int] = None
    detail: str


def _validate_events(events: list[str]) -> None:
    """验证事件类型列表——无效事件类型 → 422。"""
    invalid = [e for e in events if e not in VALID_EVENTS]
    if invalid:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid webhook events: {invalid}. Must be one of: {sorted(VALID_EVENTS)}",
        )


def _to_response(w: SaasWebhook) -> WebhookResponse:
    return WebhookResponse(
        webhook_id=w.webhook_id,
        url=w.url,
        events=w.events or [],
        is_active=bool(w.is_active),
        created_at=w.created_at.isoformat() if w.created_at else "",
        updated_at=w.updated_at.isoformat() if w.updated_at else None,
    )


def _sync_to_manager(w: SaasWebhook) -> None:
    """将持久化的 webhook 配置同步到 WebhookManager（投递引擎）。"""
    config = WebhookConfig(url=w.url, secret=w.secret or "", events=w.events or [])
    _webhook_manager.register(w.webhook_id, config)


@router.get("/webhooks", response_model=list[WebhookResponse])
async def list_webhooks(
    tenant_id: str = Depends(verify_api_key),
    active_only: bool = Query(False, description="仅返回活跃 webhook"),
):
    """webhook 列表（租户隔离）。"""
    db = SessionLocal()
    try:
        q = db.query(SaasWebhook).filter(SaasWebhook.tenant_id == tenant_id)
        if active_only:
            q = q.filter(SaasWebhook.is_active.is_(True))
        rows = q.order_by(SaasWebhook.created_at.desc()).all()
        return [_to_response(r) for r in rows]
    finally:
        db.close()


@router.post("/webhooks", response_model=WebhookResponse, status_code=201)
async def register_webhook(
    req: WebhookRegisterRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """注册 webhook（持久化 + 同步到投递引擎）。"""
    _validate_events(req.events)
    import uuid

    webhook_id = f"wh-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        row = SaasWebhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            url=req.url,
            events=req.events,
            secret=req.secret,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        # 同步到投递引擎
        _sync_to_manager(row)
        return _to_response(row)
    finally:
        db.close()


@router.put("/webhooks/{webhook_id}", response_model=WebhookResponse)
async def update_webhook(
    webhook_id: str,
    req: WebhookUpdateRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """更新 webhook 配置。"""
    if req.events is not None:
        _validate_events(req.events)
    db = SessionLocal()
    try:
        row = (
            db.query(SaasWebhook)
            .filter(SaasWebhook.webhook_id == webhook_id, SaasWebhook.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Webhook not found")
        if req.url is not None:
            row.url = req.url
        if req.events is not None:
            row.events = req.events
        if req.secret is not None:
            row.secret = req.secret
        if req.is_active is not None:
            row.is_active = req.is_active
        row.updated_at = datetime.now(UTC)
        db.commit()
        db.refresh(row)
        # 同步到投递引擎
        if row.is_active:
            _sync_to_manager(row)
        else:
            _webhook_manager.unregister(webhook_id)
        return _to_response(row)
    finally:
        db.close()


@router.delete("/webhooks/{webhook_id}")
async def unregister_webhook(
    webhook_id: str,
    tenant_id: str = Depends(verify_api_key),
):
    """注销 webhook。"""
    db = SessionLocal()
    try:
        row = (
            db.query(SaasWebhook)
            .filter(SaasWebhook.webhook_id == webhook_id, SaasWebhook.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Webhook not found")
        db.delete(row)
        db.commit()
        # 从投递引擎注销
        _webhook_manager.unregister(webhook_id)
        return {"unregistered": webhook_id}
    finally:
        db.close()


@router.post("/webhooks/{webhook_id}/test", response_model=WebhookTestResponse)
async def test_webhook(
    webhook_id: str,
    tenant_id: str = Depends(verify_api_key),
):
    """测试投递（发送测试事件到 webhook URL）。"""
    db = SessionLocal()
    try:
        row = (
            db.query(SaasWebhook)
            .filter(SaasWebhook.webhook_id == webhook_id, SaasWebhook.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Webhook not found")
        if not row.is_active:
            raise HTTPException(status_code=409, detail="Webhook is not active")
    finally:
        db.close()

    # 发送测试事件（使用有效事件类型 scan.completed + test 标记）
    config = WebhookConfig(
        url=row.url, secret=row.secret or "", events=list(row.events or ["scan.completed"])
    )
    _webhook_manager.register(webhook_id, config)
    test_event = WebhookEvent.SCAN_COMPLETED
    result = _webhook_manager.deliver(
        webhook_id=webhook_id,
        event=test_event,
        data={
            "message": "Webhook test delivery",
            "test": True,
            "timestamp": datetime.now(UTC).isoformat(),
        },
    )
    delivered = bool(result.success)
    status_code = result.status_code if result.status_code else None

    # 【c475】投递日志持久化写入数据库
    db2 = SessionLocal()
    try:
        log_entry = SaasWebhookDeliveryLog(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            event=test_event.value,
            url=row.url,
            status_code=status_code,
            success=delivered,
            error=None if delivered else (result.error if hasattr(result, "error") else None),
            attempt=result.attempt if hasattr(result, "attempt") else 1,
        )
        db2.add(log_entry)
        db2.commit()
    except Exception:
        db2.rollback()
        logger.exception(
            "Failed to persist webhook delivery log (webhook_id=%s, tenant_id=%s)",
            webhook_id,
            tenant_id,
        )
    finally:
        db2.close()

    return WebhookTestResponse(
        webhook_id=webhook_id,
        test_event=test_event.value,
        delivered=delivered,
        status_code=status_code,
        detail=(
            "Test event delivered" if delivered else f"Delivery failed (status_code={status_code})"
        ),
    )


@router.get("/webhooks/{webhook_id}/delivery-log")
async def get_delivery_log(
    webhook_id: str,
    tenant_id: str = Depends(verify_api_key),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    """获取 webhook 投递日志（【c475】持久化——从数据库查询）。

    【c475 升级】投递日志从内存态改为数据库持久化查询——
    重启后不丢失——支持历史查询/审计。
    """
    # 验证 webhook 归属
    db = SessionLocal()
    try:
        row = (
            db.query(SaasWebhook)
            .filter(SaasWebhook.webhook_id == webhook_id, SaasWebhook.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Webhook not found")

        # 【c475】从数据库查询投递日志（持久化）
        query = db.query(SaasWebhookDeliveryLog).filter(
            SaasWebhookDeliveryLog.webhook_id == webhook_id,
            SaasWebhookDeliveryLog.tenant_id == tenant_id,
        )
        total = query.count()
        logs = (
            query.order_by(SaasWebhookDeliveryLog.delivered_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        return {
            "delivery_logs": [
                {
                    "id": log.id,
                    "webhook_id": log.webhook_id,
                    "event": log.event,
                    "url": log.url,
                    "status_code": log.status_code,
                    "success": bool(log.success),
                    "error": log.error,
                    "attempt": log.attempt,
                    "delivered_at": (log.delivered_at.isoformat() if log.delivered_at else ""),
                }
                for log in logs
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }
    finally:
        db.close()
