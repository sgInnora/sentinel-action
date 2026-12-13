"""
PayPal Webhook FastAPI 路由

提供以下端点:
- POST /webhooks/paypal - Webhook接收端点
- GET /webhooks/paypal/health - 健康检查
- GET /webhooks/paypal/supported-events - 支持事件列表
- POST /payment/create-intent - 创建支付意图
- POST /payment/subscribe - 创建订阅
"""

import logging
from typing import Any, Optional


logger = logging.getLogger(__name__)


def create_paypal_router(paypal_service: Optional[Any] = None) -> None:
    """
    创建PayPal Webhook路由（延迟导入FastAPI避免强依赖）

    Args:
        paypal_service: PayPalService实例

    Returns:
        FastAPI路由器，如果FastAPI不可用返回None
    """
    try:
        from fastapi import APIRouter, HTTPException, Request
        from fastapi.responses import JSONResponse
    except ImportError:
        logger.warning("FastAPI not available, PayPal webhook router disabled")
        return None

    router = APIRouter(prefix="/webhooks/paypal", tags=["paypal-webhooks"])

    # ==================== Webhook 端点 ====================

    @router.post("")
    async def paypal_webhook(request: Request) -> Any:
        """
        PayPal Webhook 端点

        接收PayPal事件通知，验证签名后处理:
        - pay.paid: 支付已支付
        - pay.refunded: 支付已退款
        - subscription.created: 订阅已创建
        - subscription.updated: 订阅已更新
        - subscription.canceled: 订阅已取消
        - bill.outstanding: 账单待支付
        - bill.paid: 账单已支付
        - bill.failed: 账单支付失败
        - bill.updated: 账单已更新

        Headers:
            PayPal-Transmit-Signature: PayPal签名

        Returns:
            处理结果JSON

        Raises:
            HTTPException: 签名验证失败或服务不可用
        """
        payload = await request.body()
        signature = request.headers.get("PayPal-Transmit-Signature", "")

        if not signature:
            raise HTTPException(status_code=400, detail="Missing PayPal-Transmit-Signature header")

        if not paypal_service:
            raise HTTPException(status_code=503, detail="Payment service not configured")

        # 验证签名
        event = paypal_service.verify_webhook_signature(payload, signature)
        if not event:
            raise HTTPException(status_code=400, detail="Invalid webhook signature")

        # 处理事件
        from src.infrastructure.payment.paypal_service import WebhookHandler

        handler = WebhookHandler(paypal_service)
        result = await handler.handle_event(event)

        return JSONResponse(content=result)

    @router.get("/health")
    async def webhook_health() -> Any:
        """
        Webhook端点健康检查

        Returns:
            健康状态和PayPal配置状态
        """
        return {
            "status": "ok",
            "paypal_configured": paypal_service is not None and paypal_service.is_available,
            "environment": paypal_service._env if paypal_service else "not_configured",
            "webhook_endpoint": "/webhooks/paypal",
        }

    @router.get("/supported-events")
    async def supported_events() -> Any:
        """
        获取支持的Webhook事件类型列表

        Returns:
            支持的事件类型列表
        """
        from src.infrastructure.payment.paypal_service import SUPPORTED_WEBHOOK_EVENTS

        return {
            "supported_events": SUPPORTED_WEBHOOK_EVENTS,
            "description": {
                "pay.paid": "支付已支付，发放积分或激活订阅",
                "pay.refunded": "支付已退款",
                "subscription.created": "订阅已创建",
                "subscription.updated": "订阅已更新（升级/降级/续费）",
                "subscription.canceled": "订阅已取消",
                "bill.outstanding": "账单待支付",
                "bill.paid": "账单已支付（续费成功）",
                "bill.failed": "账单支付失败",
                "bill.updated": "账单已更新",
            },
        }

    return router


def create_payment_router(paypal_service: Optional[Any] = None) -> None:
    """
    创建PayPal支付操作路由（延迟导入FastAPI避免强依赖）

    Args:
        paypal_service: PayPalService实例

    Returns:
        FastAPI路由器，如果FastAPI不可用返回None
    """
    try:
        from fastapi import APIRouter, HTTPException
        from fastapi.responses import JSONResponse
    except ImportError:
        logger.warning("FastAPI not available, PayPal payment router disabled")
        return None

    router = APIRouter(prefix="/payment", tags=["paypal-payment"])

    @router.post("/create-intent")
    async def create_payment_intent(
        amount: int,
        currency: str = "cny",
        customer_id: Optional[str] = None,
        metadata: Optional[dict] = None,
    ):
        """
        创建PayPal支付意图（订单）

        Args:
            amount: 金额（最小货币单位，如100表示¥1.00）
            currency: 货币类型（默认cny）
            customer_id: 客户ID（可选）
            metadata: 额外元数据（可选）

        Returns:
            支付意图信息，包含paypal_payment_id和支付链接
        """
        if not paypal_service:
            raise HTTPException(status_code=503, detail="Payment service not configured")

        if not paypal_service.is_available:
            raise HTTPException(status_code=503, detail="Payment service not available")

        try:
            intent = await paypal_service.create_payment_intent(
                amount=amount, currency=currency, customer_id=customer_id, metadata=metadata or {}
            )

            if not intent:
                raise HTTPException(status_code=500, detail="Failed to create payment intent")

            # PayPal使用approve_link进行支付确认
            return JSONResponse(
                content={
                    "status": "created",
                    "paypal_payment_id": intent.paypal_payment_id,
                    "amount": intent.amount,
                    "currency": intent.currency,
                    "metadata": intent.metadata,
                    "payment_action_url": f"https://www.paypal.com/checkoutnow?token={intent.paypal_payment_id}",
                }
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to create payment intent: {e}")
            raise HTTPException(status_code=500, detail="Internal server error")

    @router.post("/subscribe")
    async def create_subscription(
        customer_id: str, plan_key: str, trial_days: int = 0, metadata: Optional[dict] = None
    ):
        """
        创建PayPal订阅

        Args:
            customer_id: 客户ID（产品ID）
            plan_key: 计划键（如 basic_monthly）
            trial_days: 试用天数（默认0）
            metadata: 额外元数据（可选）

        Returns:
            订阅信息和支付链接
        """
        if not paypal_service:
            raise HTTPException(status_code=503, detail="Payment service not configured")

        if not paypal_service.is_available:
            raise HTTPException(status_code=503, detail="Payment service not available")

        try:
            subscription = await paypal_service.create_subscription(
                customer_id=customer_id,
                plan_key=plan_key,
                trial_days=trial_days,
                metadata=metadata or {},
            )

            if not subscription:
                raise HTTPException(status_code=500, detail="Failed to create subscription")

            return JSONResponse(
                content={
                    "status": "created",
                    "paypal_subscription_id": subscription.paypal_subscription_id,
                    "plan": subscription.plan_id,
                    "status": subscription.status.value,
                    "billing_cycle": subscription.billing_cycle,
                    "current_period_end": subscription.current_period_end.isoformat(),
                    "subscription_action_url": f"https://www.paypal.com/subscription/participant?sub_id={subscription.paypal_subscription_id}",
                }
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to create subscription: {e}")
            raise HTTPException(status_code=500, detail="Internal server error")

    @router.post("/capture")
    async def capture_payment(order_id: str) -> Any:
        """
        捕获PayPal订单支付

        Args:
            order_id: PayPal订单ID

        Returns:
            捕获结果
        """
        if not paypal_service:
            raise HTTPException(status_code=503, detail="Payment service not configured")

        if not paypal_service.is_available:
            raise HTTPException(status_code=503, detail="Payment service not available")

        try:
            result = await paypal_service.capture_payment(order_id)

            if not result:
                raise HTTPException(status_code=500, detail="Failed to capture payment")

            return JSONResponse(
                content={"status": "captured", "paypal_order_id": order_id, "result": result}
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to capture payment: {e}")
            raise HTTPException(status_code=500, detail="Internal server error")

    return router
