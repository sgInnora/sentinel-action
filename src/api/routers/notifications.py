"""【c449 新增】通知系统 REST API——通知系统 API 化（P0）。

提供通知的持久化 CRUD（列表/已读标记/清除/未读计数）。
前端已有 NotificationContext + uiSlice（Redux）——本路由为后端 API 层。

端点:
  GET  /v1/notifications              — 通知列表（分页 + 未读过滤）
  GET  /v1/notifications/unread-count — 未读计数
  POST /v1/notifications/{id}/read   — 标记单条已读
  POST /v1/notifications/read-all    — 标记全部已读
  DELETE /v1/notifications           — 清除通知（全部或已读）
  POST /v1/notifications             — 创建通知（内部/系统事件触发）
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from src.api.services.db_models import SaasNotification
from src.api.services.saas_auth import verify_api_key
from src.api.services.saas_db import SessionLocal

# 【c668 新增】通知系统实时推送——WebSocket 集成（P0）
# 纯旁路设计: WebSocket 推送失败不影响通知创建 API 响应（fire-and-forget）
from src.api.services.websocket import manager as _ws_manager


async def _push_notification_realtime(
    tenant_id: str,
    user_id: Optional[str],
    notification: Dict[str, Any],
) -> None:
    """【c668 新增】通知实时推送（fire-and-forget——纯旁路）。

    推送失败不影响主流程——仅记录日志。
    """
    try:
        payload = {
            "type": "notification",
            "data": notification,
        }
        if user_id:
            # 定向推送（user_id 指定）
            await _ws_manager.send_personal_message(payload, user_id)
        else:
            # 租户广播（user_id 缺省）
            await _ws_manager.broadcast_to_tenant(payload, tenant_id)
    except Exception as e:
        # 纯旁路设计: 推送失败不影响主流程——仅记录日志
        logger.warning(f"通知实时推送失败（不影响主流程）: {e!s}")


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1", tags=["notifications"])

VALID_NOTIFICATION_TYPES = {"success", "error", "warning", "info", "default"}


class NotificationResponse(BaseModel):
    id: str
    title: str
    message: str
    notification_type: str
    category: Optional[str] = None
    link: Optional[str] = None
    is_read: bool
    created_at: str
    read_at: Optional[str] = None


class NotificationListResponse(BaseModel):
    notifications: list[NotificationResponse]
    total: int
    unread_count: int
    limit: int
    offset: int


class NotificationCreateRequest(BaseModel):
    title: str = Field(..., max_length=200)
    message: str = Field("", max_length=10000)
    notification_type: str = Field("info", max_length=20)
    category: Optional[str] = Field(None, max_length=50)
    link: Optional[str] = Field(None, max_length=500)


class UnreadCountResponse(BaseModel):
    unread_count: int


def _to_response(n: SaasNotification) -> NotificationResponse:
    return NotificationResponse(
        id=n.id,
        title=n.title,
        message=n.message or "",
        notification_type=n.notification_type,
        category=n.category,
        link=n.link,
        is_read=bool(n.is_read),
        created_at=n.created_at.isoformat() if n.created_at else "",
        read_at=n.read_at.isoformat() if n.read_at else None,
    )


@router.get("/notifications", response_model=NotificationListResponse)
async def list_notifications(
    tenant_id: str = Depends(verify_api_key),
    user_id: Optional[str] = Query(None, description="过滤指定用户（缺省=租户全部）"),
    unread_only: bool = Query(False, description="仅返回未读通知"),
    limit: int = Query(50, ge=1, le=200, description="分页大小"),
    offset: int = Query(0, ge=0, description="分页偏移"),
):
    """通知列表（分页 + 未读过滤）。"""
    db = SessionLocal()
    try:
        q = db.query(SaasNotification).filter(SaasNotification.tenant_id == tenant_id)
        if user_id:
            q = q.filter(SaasNotification.user_id == user_id)
        if unread_only:
            q = q.filter(SaasNotification.is_read.is_(False))

        total = q.count()
        unread_q = db.query(SaasNotification).filter(
            SaasNotification.tenant_id == tenant_id, SaasNotification.is_read.is_(False)
        )
        if user_id:
            unread_q = unread_q.filter(SaasNotification.user_id == user_id)
        unread_count = unread_q.count()

        rows = q.order_by(SaasNotification.created_at.desc()).limit(limit).offset(offset).all()
        return NotificationListResponse(
            notifications=[_to_response(r) for r in rows],
            total=total,
            unread_count=unread_count,
            limit=limit,
            offset=offset,
        )
    finally:
        db.close()


@router.get("/notifications/unread-count", response_model=UnreadCountResponse)
async def get_unread_count(
    tenant_id: str = Depends(verify_api_key),
    user_id: Optional[str] = Query(None),
):
    """未读通知计数。"""
    db = SessionLocal()
    try:
        q = db.query(SaasNotification).filter(
            SaasNotification.tenant_id == tenant_id, SaasNotification.is_read.is_(False)
        )
        if user_id:
            q = q.filter(SaasNotification.user_id == user_id)
        return UnreadCountResponse(unread_count=q.count())
    finally:
        db.close()


@router.post("/notifications/{notification_id}/read")
async def mark_read(
    notification_id: str,
    tenant_id: str = Depends(verify_api_key),
):
    """标记单条通知为已读。"""
    db = SessionLocal()
    try:
        n = (
            db.query(SaasNotification)
            .filter(SaasNotification.id == notification_id, SaasNotification.tenant_id == tenant_id)
            .first()
        )
        if n is None:
            raise HTTPException(status_code=404, detail="Notification not found")
        if not n.is_read:
            n.is_read = True
            n.read_at = datetime.now(UTC)
            db.commit()
        return {"status": "read", "id": notification_id}
    finally:
        db.close()


@router.post("/notifications/read-all")
async def mark_all_read(
    tenant_id: str = Depends(verify_api_key),
    user_id: Optional[str] = Query(None),
):
    """标记全部通知为已读。"""
    db = SessionLocal()
    try:
        q = db.query(SaasNotification).filter(
            SaasNotification.tenant_id == tenant_id, SaasNotification.is_read.is_(False)
        )
        if user_id:
            q = q.filter(SaasNotification.user_id == user_id)
        n = q.update({"is_read": True, "read_at": datetime.now(UTC)}, synchronize_session=False)
        db.commit()
        return {"status": "read_all", "count": n}
    finally:
        db.close()


@router.delete("/notifications")
async def clear_notifications(
    tenant_id: str = Depends(verify_api_key),
    user_id: Optional[str] = Query(None),
    read_only: bool = Query(False, description="仅清除已读通知"),
):
    """清除通知（全部或仅已读）。"""
    db = SessionLocal()
    try:
        q = db.query(SaasNotification).filter(SaasNotification.tenant_id == tenant_id)
        if user_id:
            q = q.filter(SaasNotification.user_id == user_id)
        if read_only:
            q = q.filter(SaasNotification.is_read.is_(True))
        n = q.delete(synchronize_session=False)
        db.commit()
        return {"status": "cleared", "count": n}
    finally:
        db.close()


@router.post("/notifications", response_model=NotificationResponse, status_code=201)
async def create_notification(
    req: NotificationCreateRequest,
    tenant_id: str = Depends(verify_api_key),
    user_id: Optional[str] = Query(None, description="目标用户（缺省=租户级广播）"),
):
    """创建通知（内部/系统事件触发——如扫描完成/发现高危/配额告警）。"""
    if req.notification_type not in VALID_NOTIFICATION_TYPES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid notification_type: {req.notification_type}. "
            f"Must be one of: {sorted(VALID_NOTIFICATION_TYPES)}",
        )
    db = SessionLocal()
    try:
        row = SaasNotification(
            tenant_id=tenant_id,
            user_id=user_id or "tenant-broadcast",
            title=req.title,
            message=req.message,
            notification_type=req.notification_type,
            category=req.category,
            link=req.link,
        )
        db.add(row)
        db.commit()
        db.refresh(row)

        # 【c668 新增】通知实时推送（fire-and-forget——纯旁路）
        # WebSocket 推送失败不影响 API 响应——仅记录日志
        await _push_notification_realtime(
            tenant_id=tenant_id,
            user_id=user_id,
            notification={
                "id": row.id,
                "title": row.title,
                "message": row.message,
                "notification_type": row.notification_type,
                "category": row.category,
                "link": row.link,
                "is_read": row.is_read,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            },
        )

        return _to_response(row)
    finally:
        db.close()
