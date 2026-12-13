"""【c467 新增】Stripe 计费 REST API——Stripe 计费集成（P3 / Phase 4: 补充功能）。

提供订阅管理 + 支付处理 + Webhook 处理。
与 PayPal 计费路由（routers/paypal.py）同构——补充选项（PayPal 已有——Stripe 为补充）。

端点:
  GET    /v1/billing/subscription           — 查询当前订阅
  POST   /v1/billing/subscription           — 创建订阅（Stripe Checkout）
  POST   /v1/billing/subscription/cancel    — 取消订阅（周期末生效）
  GET    /v1/billing/plans                  — 查询可用计划
  POST   /v1/billing/webhook                — Stripe Webhook 端点（事件通知处理）

注意: Stripe API 调用需要 STRIPE_SECRET_KEY 环境变量——未配置时降级为
「配置缺失」模式（返回 503 + 配置指引）——不阻塞 API 层逻辑。
"""

from __future__ import annotations

import logging
import os
from datetime import UTC, datetime, timedelta
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from src.api.services.db_models import SaasSubscription
from src.api.services.saas_auth import verify_api_key
from src.api.services.saas_db import SessionLocal


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/billing", tags=["billing-stripe"])

VALID_PLANS = {"free", "starter", "professional", "enterprise"}
VALID_SUBSCRIPTION_STATUSES = {
    "trialing",
    "active",
    "past_due",
    "canceled",
    "incomplete",
    "incomplete_expired",
    "unpaid",
}

PLAN_CATALOG = {
    "free": {
        "name": "Free",
        "price_monthly_usd": 0,
        "scans_limit": 10,
        "credits_limit": 100,
        "features": ["basic_scan", "community_support"],
    },
    "starter": {
        "name": "Starter",
        "price_monthly_usd": 29,
        "scans_limit": 100,
        "credits_limit": 1000,
        "features": ["basic_scan", "advanced_scan", "email_support"],
    },
    "professional": {
        "name": "Professional",
        "price_monthly_usd": 99,
        "scans_limit": 1000,
        "credits_limit": 10000,
        "features": ["basic_scan", "advanced_scan", "deep_scan", "priority_support", "api_access"],
    },
    "enterprise": {
        "name": "Enterprise",
        "price_monthly_usd": 499,
        "scans_limit": 10000,
        "credits_limit": 100000,
        "features": [
            "basic_scan",
            "advanced_scan",
            "deep_scan",
            "custom_scan",
            "dedicated_support",
            "api_access",
            "sso",
            "audit_log",
            "team_collaboration",
        ],
    },
}

STRIPE_WEBHOOK_EVENTS = {
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "invoice.paid",
    "invoice.payment_failed",
}


def _get_stripe_secret_key() -> Optional[str]:
    """获取 Stripe API 密钥（环境变量——不硬编码）。"""
    return os.getenv("STRIPE_SECRET_KEY")


def _stripe_configured() -> bool:
    """检查 Stripe API 是否已配置。"""
    return _get_stripe_secret_key() is not None


class SubscriptionResponse(BaseModel):
    id: str
    tenant_id: str
    plan: str
    status: str
    stripe_customer_id: Optional[str] = None
    stripe_subscription_id: Optional[str] = None
    stripe_price_id: Optional[str] = None
    current_period_start: Optional[str] = None
    current_period_end: Optional[str] = None
    cancel_at_period_end: bool
    trial_end: Optional[str] = None
    created_at: str
    updated_at: str


class SubscriptionCreateRequest(BaseModel):
    plan: str = Field(..., max_length=50)
    stripe_customer_id: Optional[str] = Field(None, max_length=100)
    stripe_price_id: Optional[str] = Field(None, max_length=100)
    trial_days: Optional[int] = Field(None, ge=1, le=30)


class SubscriptionCancelResponse(BaseModel):
    id: str
    status: str
    cancel_at_period_end: bool
    canceled_at: Optional[str] = None


class PlanResponse(BaseModel):
    plan: str
    name: str
    price_monthly_usd: float
    scans_limit: int
    credits_limit: int
    features: list


class PlanListResponse(BaseModel):
    plans: list[PlanResponse]


class WebhookEventResponse(BaseModel):
    received: bool
    event_type: str
    processed: bool


def _sub_to_response(s: SaasSubscription) -> SubscriptionResponse:
    return SubscriptionResponse(
        id=s.id,
        tenant_id=s.tenant_id,
        plan=s.plan,
        status=s.status,
        stripe_customer_id=s.stripe_customer_id,
        stripe_subscription_id=s.stripe_subscription_id,
        stripe_price_id=s.stripe_price_id,
        current_period_start=(
            s.current_period_start.isoformat() if s.current_period_start else None
        ),
        current_period_end=(s.current_period_end.isoformat() if s.current_period_end else None),
        cancel_at_period_end=bool(s.cancel_at_period_end),
        trial_end=(s.trial_end.isoformat() if s.trial_end else None),
        created_at=(s.created_at.isoformat() if s.created_at else ""),
        updated_at=(s.updated_at.isoformat() if s.updated_at else ""),
    )


@router.get("/subscription", response_model=SubscriptionResponse)
async def get_subscription(
    tenant_id: str = Depends(verify_api_key),
):
    """查询当前订阅。"""
    db = SessionLocal()
    try:
        row = (
            db.query(SaasSubscription)
            .filter(SaasSubscription.tenant_id == tenant_id)
            # 【c467 修复】排序键增加 cancel_at_period_end 优先级（未取消优先）
            # ——消除 created_at 时间戳相同时的排序歧义（SQLite 秒级精度）
            .order_by(
                SaasSubscription.cancel_at_period_end.asc(), SaasSubscription.created_at.desc()
            )
            .first()
        )
        if row is None:
            # 无订阅记录——返回默认 free 计划（隐式订阅）
            row = SaasSubscription(
                tenant_id=tenant_id,
                plan="free",
                status="active",
            )
            db.add(row)
            db.commit()
            db.refresh(row)
        return _sub_to_response(row)
    finally:
        db.close()


@router.post("/subscription", response_model=SubscriptionResponse, status_code=201)
async def create_subscription(
    req: SubscriptionCreateRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """创建订阅（Stripe Checkout）。"""
    if req.plan not in VALID_PLANS:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid plan: {req.plan}. Must be one of: {sorted(VALID_PLANS)}",
        )
    if req.plan == "free":
        raise HTTPException(
            status_code=422,
            detail="Cannot create subscription for free plan "
            "(free plan is implicit — no subscription needed)",
        )
    if not _stripe_configured():
        raise HTTPException(
            status_code=503,
            detail="Stripe API not configured — set STRIPE_SECRET_KEY "
            "environment variable to enable Stripe billing",
        )
    db = SessionLocal()
    try:
        # 检查是否已有活跃订阅
        existing = (
            db.query(SaasSubscription)
            .filter(
                SaasSubscription.tenant_id == tenant_id,
                SaasSubscription.status.in_(["trialing", "active"]),
            )
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=409,
                detail=f"Active subscription already exists "
                f"(plan: {existing.plan}, status: {existing.status})",
            )
        # 创建订阅记录（本地——Stripe 订阅 ID 由 webhook 回填）
        now = datetime.now(UTC).replace(tzinfo=None)
        row = SaasSubscription(
            tenant_id=tenant_id,
            plan=req.plan,
            status="trialing" if req.trial_days else "incomplete",
            stripe_customer_id=req.stripe_customer_id,
            stripe_price_id=req.stripe_price_id,
            trial_end=(now + timedelta(days=req.trial_days) if req.trial_days else None),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _sub_to_response(row)
    finally:
        db.close()


@router.post("/subscription/cancel", response_model=SubscriptionCancelResponse)
async def cancel_subscription(
    tenant_id: str = Depends(verify_api_key),
):
    """取消订阅（周期末生效）。"""
    db = SessionLocal()
    try:
        row = (
            db.query(SaasSubscription)
            .filter(
                SaasSubscription.tenant_id == tenant_id,
                SaasSubscription.status.in_(["trialing", "active", "past_due"]),
            )
            .order_by(SaasSubscription.created_at.desc())
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="No active subscription found")
        row.cancel_at_period_end = True
        row.canceled_at = datetime.now(UTC).replace(tzinfo=None)
        row.updated_at = datetime.now(UTC).replace(tzinfo=None)
        db.commit()
        db.refresh(row)
        return SubscriptionCancelResponse(
            id=row.id,
            status=row.status,
            cancel_at_period_end=bool(row.cancel_at_period_end),
            canceled_at=(row.canceled_at.isoformat() if row.canceled_at else None),
        )
    finally:
        db.close()


@router.get("/plans", response_model=PlanListResponse)
async def list_plans() -> Any:
    """查询可用计划（公开端点——无需认证）。"""
    plans = []
    for plan_id, info in PLAN_CATALOG.items():
        plans.append(
            PlanResponse(
                plan=plan_id,
                name=info["name"],
                price_monthly_usd=info["price_monthly_usd"],
                scans_limit=info["scans_limit"],
                credits_limit=info["credits_limit"],
                features=info["features"],
            )
        )
    return PlanListResponse(plans=plans)


@router.post("/webhook", response_model=WebhookEventResponse)
async def stripe_webhook(request: Request) -> Any:
    """Stripe Webhook 端点（事件通知处理——公开端点）。

    处理事件类型:
    - customer.subscription.created: 订阅已创建
    - customer.subscription.updated: 订阅已更新
    - customer.subscription.deleted: 订阅已取消
    - invoice.paid: 发票已支付
    - invoice.payment_failed: 发票支付失败
    """
    if not _stripe_configured():
        raise HTTPException(
            status_code=503,
            detail="Stripe API not configured — set STRIPE_SECRET_KEY "
            "environment variable to enable Stripe webhooks",
        )
    try:
        body = await request.json()
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Invalid JSON body: {e}") from e

    event_type = body.get("type", "")
    if event_type not in STRIPE_WEBHOOK_EVENTS:
        logger.warning(f"unhandled stripe webhook event: {event_type}")
        return WebhookEventResponse(received=True, event_type=event_type, processed=False)

    # 提取订阅数据
    data = body.get("data", {})
    subscription_obj = data.get("object", {})
    stripe_subscription_id = subscription_obj.get("id")
    stripe_customer_id = subscription_obj.get("customer")
    status = subscription_obj.get("status", "")
    plan_nickname = (
        subscription_obj.get("items", {}).get("data", [{}])[0].get("price", {}).get("nickname", "")
    )

    # 映射 plan
    plan = "free"
    for p in VALID_PLANS:
        if p in plan_nickname.lower():
            plan = p
            break

    if not stripe_subscription_id:
        return WebhookEventResponse(received=True, event_type=event_type, processed=False)

    db = SessionLocal()
    try:
        # 查找匹配的订阅记录（按 stripe_subscription_id 或 stripe_customer_id）
        row = (
            db.query(SaasSubscription)
            .filter(
                (SaasSubscription.stripe_subscription_id == stripe_subscription_id)
                | (SaasSubscription.stripe_customer_id == stripe_customer_id)
            )
            .first()
        )
        if row is None:
            # 无匹配记录——跳过（可能是其他系统的 webhook）
            return WebhookEventResponse(received=True, event_type=event_type, processed=False)
        # 更新订阅状态
        if status in VALID_SUBSCRIPTION_STATUSES:
            row.status = status
        if plan in VALID_PLANS and plan != "free":
            row.plan = plan
        row.stripe_subscription_id = stripe_subscription_id
        row.stripe_customer_id = stripe_customer_id
        row.updated_at = datetime.now(UTC).replace(tzinfo=None)
        db.commit()
        return WebhookEventResponse(received=True, event_type=event_type, processed=True)
    finally:
        db.close()
