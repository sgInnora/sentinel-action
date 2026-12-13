"""
Stripe Webhook FastAPI 路由
"""

import logging
from typing import Any, Optional


logger = logging.getLogger(__name__)


def create_webhook_router(stripe_service: Optional[Any] = None) -> None:
    """
    创建Webhook路由（延迟导入FastAPI避免强依赖）

    Args:
        stripe_service: StripeService实例

    Returns:
        FastAPI路由器，如果FastAPI不可用返回None
    """
    try:
        from fastapi import APIRouter, HTTPException, Request
        from fastapi.responses import JSONResponse
    except ImportError:
        logger.warning("FastAPI not available, webhook router disabled")
        return None

    router = APIRouter(prefix="/webhooks", tags=["webhooks"])

    @router.post("/stripe")
    async def stripe_webhook(request: Request) -> Any:
        """
        Stripe Webhook 端点

        接收Stripe事件通知，验证签名后处理:
        - payment_intent.succeeded: 支付成功
        - payment_intent.payment_failed: 支付失败
        - payment_intent.canceled: 支付取消
        - customer.subscription.created/updated/deleted: 订阅变更
        - invoice.paid/payment_failed: 发票状态
        - charge.refunded: 退款处理

        Headers:
            stripe-signature: Stripe签名

        Returns:
            处理结果JSON

        Raises:
            HTTPException: 签名验证失败或服务不可用
        """
        payload = await request.body()
        signature = request.headers.get("stripe-signature", "")

        if not signature:
            raise HTTPException(status_code=400, detail="Missing stripe-signature header")

        if not stripe_service:
            raise HTTPException(status_code=503, detail="Payment service not configured")

        # 验证签名
        event = stripe_service.verify_webhook_signature(payload, signature)
        if not event:
            raise HTTPException(status_code=400, detail="Invalid webhook signature")

        # === Idempotency check (prevents double-processing on Stripe retries / races) ===
        # event.id is Stripe-provided unique (evt_xxx); pre-check optimizes common case,
        # UNIQUE PK on event_id catches concurrent races at DB level.
        try:
            from src.api.services.db_models import WebhookIdempotency
            from src.api.services.saas_db import SessionLocal
        except ImportError as e:
            logger.error(
                f"Idempotency module unavailable; refusing to process to avoid double-execution: {e}"
            )
            raise HTTPException(status_code=503, detail="Idempotency layer unavailable")

        db = SessionLocal()
        try:
            existing = (
                db.query(WebhookIdempotency).filter(WebhookIdempotency.event_id == event.id).first()
            )
            if existing:
                logger.info(
                    f"Webhook event {event.id} already processed at "
                    f"{existing.processed_at}; returning cached response"
                )
                return JSONResponse(
                    content=existing.response_body
                    or {"status": "already_processed", "event_id": event.id},
                    # SQLAlchemy ORM instance attr returns int at runtime; Pyright sees Column[int]
                    # from class descriptor. Long-term fix: migrate WebhookIdempotency to Mapped[int].
                    status_code=int(existing.response_status or 200),  # type: ignore[arg-type]
                )

            # Process event (first time seeing this event.id)
            from .stripe_service import WebhookHandler

            handler = WebhookHandler(stripe_service)
            result = await handler.handle_event(event)

            # Record idempotency. UNIQUE violation = concurrent race; we already
            # have the handler result so return it (other worker will see ours).
            try:
                db.add(
                    WebhookIdempotency(
                        event_id=event.id,
                        event_type=event.type,
                        provider="stripe",
                        response_status=200,
                        response_body=result,
                    )
                )
                db.commit()
            except Exception as e:
                db.rollback()
                logger.warning(
                    f"Idempotency record save failed for event {event.id} "
                    f"(likely concurrent race): {e}"
                )

            return JSONResponse(content=result)
        finally:
            db.close()

    @router.get("/stripe/health")
    async def webhook_health() -> Any:
        """
        Webhook端点健康检查

        Returns:
            健康状态和Stripe配置状态
        """
        return {
            "status": "ok",
            "stripe_configured": stripe_service is not None and stripe_service.is_available,
            "webhook_endpoint": "/webhooks/stripe",
        }

    @router.get("/stripe/supported-events")
    async def supported_events() -> Any:
        """
        获取支持的Webhook事件类型列表

        Returns:
            支持的事件类型列表
        """
        return {
            "supported_events": [
                "payment_intent.succeeded",
                "payment_intent.payment_failed",
                "payment_intent.canceled",
                "customer.subscription.created",
                "customer.subscription.updated",
                "customer.subscription.deleted",
                "invoice.paid",
                "invoice.payment_failed",
                "charge.refunded",
            ],
            "description": {
                "payment_intent.succeeded": "支付成功，发放积分",
                "payment_intent.payment_failed": "支付失败",
                "payment_intent.canceled": "支付取消",
                "customer.subscription.created": "订阅创建",
                "customer.subscription.updated": "订阅更新（升级/降级）",
                "customer.subscription.deleted": "订阅取消",
                "invoice.paid": "发票支付成功（续费）",
                "invoice.payment_failed": "发票支付失败",
                "charge.refunded": "退款处理",
            },
        }

    return router
