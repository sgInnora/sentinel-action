"""
Stripe 支付集成服务
处理订阅管理、支付意图、Webhook事件和发票生成
"""

import logging
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Dict, Optional


logger = logging.getLogger(__name__)


class PaymentStatus(Enum):
    """支付状态枚举"""

    PENDING = "pending"
    PROCESSING = "processing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELED = "canceled"
    REFUNDED = "refunded"


class SubscriptionStatus(Enum):
    """订阅状态枚举"""

    ACTIVE = "active"
    PAST_DUE = "past_due"
    CANCELED = "canceled"
    INCOMPLETE = "incomplete"
    TRIALING = "trialing"
    PAUSED = "paused"


@dataclass
class PaymentIntent:
    """支付意图数据类"""

    id: str
    amount: int  # 最小货币单位（分）
    currency: str
    status: PaymentStatus
    client_secret: Optional[str] = None
    metadata: Optional[Dict] = None


@dataclass
class SubscriptionInfo:
    """订阅信息数据类"""

    id: str
    customer_id: str
    plan_id: str
    status: SubscriptionStatus
    current_period_start: datetime
    current_period_end: datetime
    cancel_at_period_end: bool = False
    metadata: Optional[Dict] = None


@dataclass
class WebhookEvent:
    """Webhook事件数据类"""

    id: str
    type: str
    data: Dict[str, Any]
    created: datetime


# Stripe 价格ID映射（需要在Stripe Dashboard中创建对应产品）
PLAN_PRICE_MAP = {
    "basic_monthly": {
        "amount": 9900,  # ¥99.00
        "currency": "cny",
        "interval": "month",
        "credits": 1000,
    },
    "basic_yearly": {
        "amount": 99000,  # ¥990.00 (约83/月)
        "currency": "cny",
        "interval": "year",
        "credits": 12000,
    },
    "professional_monthly": {
        "amount": 29900,
        "currency": "cny",
        "interval": "month",
        "credits": 5000,
    },
    "professional_yearly": {
        "amount": 299000,
        "currency": "cny",
        "interval": "year",
        "credits": 60000,
    },
    "enterprise_monthly": {
        "amount": 99900,
        "currency": "cny",
        "interval": "month",
        "credits": 20000,
    },
    "enterprise_yearly": {
        "amount": 999000,
        "currency": "cny",
        "interval": "year",
        "credits": 240000,
    },
}

# 积分包定价
CREDIT_PACK_MAP = {
    "credits_100": {"amount": 1000, "credits": 100, "currency": "cny"},
    "credits_1000": {"amount": 8500, "credits": 1000, "currency": "cny"},
    "credits_10000": {"amount": 75000, "credits": 10000, "currency": "cny"},
}


class StripeService:
    """
    Stripe支付服务

    封装所有Stripe API交互，包括:
    - 客户管理
    - 订阅管理
    - 支付意图（一次性支付）
    - Webhook事件处理
    """

    def __init__(self, api_key: Optional[str] = None, webhook_secret: Optional[str] = None) -> None:
        """
        初始化Stripe服务

        Args:
            api_key: Stripe API密钥，默认从环境变量读取
            webhook_secret: Webhook签名密钥，默认从环境变量读取
        """
        self._api_key = api_key or os.environ.get("STRIPE_SECRET_KEY", "")
        self._webhook_secret = webhook_secret or os.environ.get("STRIPE_WEBHOOK_SECRET", "")
        self._stripe = None
        self._initialized = False

    def _ensure_stripe(self) -> None:
        """延迟加载stripe SDK"""
        if not self._initialized:
            try:
                import stripe

                stripe.api_key = self._api_key
                self._stripe = stripe
                self._initialized = True
                logger.info("Stripe SDK initialized successfully")
            except ImportError:
                logger.warning("stripe package not installed. Payment features unavailable.")
                self._initialized = False

    @property
    def is_available(self) -> bool:
        """检查Stripe是否可用"""
        self._ensure_stripe()
        return self._initialized and bool(self._api_key)

    # ==================== 客户管理 ====================

    async def create_customer(
        self, email: str, name: str, tenant_id: str, metadata: Optional[Dict] = None
    ) -> Optional[str]:
        """
        创建Stripe客户

        Args:
            email: 客户邮箱
            name: 客户姓名
            tenant_id: 租户ID
            metadata: 额外元数据

        Returns:
            客户ID，失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        try:
            customer = self._stripe.Customer.create(
                email=email,
                name=name,
                metadata={
                    "tenant_id": tenant_id,
                    **(metadata or {}),
                },
            )
            logger.info(f"Created Stripe customer: {customer.id} for tenant: {tenant_id}")
            return customer.id
        except Exception as e:
            logger.error(f"Failed to create Stripe customer: {e}")
            return None

    async def get_customer(self, customer_id: str) -> Optional[Dict]:
        """
        获取客户信息

        Args:
            customer_id: 客户ID

        Returns:
            客户信息字典，失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        try:
            customer = self._stripe.Customer.retrieve(customer_id)
            return {
                "id": customer.id,
                "email": customer.email,
                "name": customer.name,
                "metadata": dict(customer.metadata or {}),
            }
        except Exception as e:
            logger.error(f"Failed to get customer {customer_id}: {e}")
            return None

    async def update_customer(
        self,
        customer_id: str,
        email: Optional[str] = None,
        name: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> bool:
        """
        更新客户信息

        Args:
            customer_id: 客户ID
            email: 新邮箱
            name: 新姓名
            metadata: 新元数据

        Returns:
            是否成功
        """
        self._ensure_stripe()
        if not self._stripe:
            return False

        try:
            params = {}
            if email:
                params["email"] = email
            if name:
                params["name"] = name
            if metadata:
                params["metadata"] = metadata

            self._stripe.Customer.modify(customer_id, **params)
            logger.info(f"Updated Stripe customer: {customer_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to update customer {customer_id}: {e}")
            return False

    # ==================== 订阅管理 ====================

    async def create_subscription(
        self, customer_id: str, plan_key: str, trial_days: int = 0, metadata: Optional[Dict] = None
    ) -> Optional[SubscriptionInfo]:
        """
        创建订阅

        Args:
            customer_id: 客户ID
            plan_key: 计划键（如 basic_monthly）
            trial_days: 试用天数
            metadata: 额外元数据

        Returns:
            订阅信息，失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        plan = PLAN_PRICE_MAP.get(plan_key)
        if not plan:
            logger.error(f"Unknown plan: {plan_key}")
            return None

        try:
            params = {
                "customer": customer_id,
                "items": [
                    {
                        "price_data": {
                            "currency": plan["currency"],
                            "unit_amount": plan["amount"],
                            "recurring": {"interval": plan["interval"]},
                            "product_data": {
                                "name": f"Innora-Sentinel {plan_key}",
                            },
                        }
                    }
                ],
                "metadata": {
                    "plan_key": plan_key,
                    "credits": str(plan["credits"]),
                    **(metadata or {}),
                },
            }

            if trial_days > 0:
                params["trial_period_days"] = trial_days

            sub = self._stripe.Subscription.create(**params)

            return SubscriptionInfo(
                id=sub.id,
                customer_id=customer_id,
                plan_id=plan_key,
                status=SubscriptionStatus(sub.status),
                current_period_start=datetime.fromtimestamp(sub.current_period_start, tz=UTC),
                current_period_end=datetime.fromtimestamp(sub.current_period_end, tz=UTC),
                cancel_at_period_end=sub.cancel_at_period_end,
                metadata=dict(sub.metadata or {}),
            )
        except Exception as e:
            logger.error(f"Failed to create subscription: {e}")
            return None

    async def get_subscription(self, subscription_id: str) -> Optional[SubscriptionInfo]:
        """
        获取订阅信息

        Args:
            subscription_id: 订阅ID

        Returns:
            订阅信息，失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        try:
            sub = self._stripe.Subscription.retrieve(subscription_id)
            metadata = dict(sub.metadata or {})
            plan_key = metadata.get("plan_key", "unknown")

            return SubscriptionInfo(
                id=sub.id,
                customer_id=sub.customer,
                plan_id=plan_key,
                status=SubscriptionStatus(sub.status),
                current_period_start=datetime.fromtimestamp(sub.current_period_start, tz=UTC),
                current_period_end=datetime.fromtimestamp(sub.current_period_end, tz=UTC),
                cancel_at_period_end=sub.cancel_at_period_end,
                metadata=metadata,
            )
        except Exception as e:
            logger.error(f"Failed to get subscription {subscription_id}: {e}")
            return None

    async def cancel_subscription(self, subscription_id: str, at_period_end: bool = True) -> bool:
        """
        取消订阅

        Args:
            subscription_id: 订阅ID
            at_period_end: 是否在周期结束时取消

        Returns:
            是否成功
        """
        self._ensure_stripe()
        if not self._stripe:
            return False

        try:
            if at_period_end:
                self._stripe.Subscription.modify(subscription_id, cancel_at_period_end=True)
            else:
                self._stripe.Subscription.cancel(subscription_id)
            logger.info(f"Canceled subscription: {subscription_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to cancel subscription: {e}")
            return False

    async def update_subscription(
        self, subscription_id: str, new_plan_key: str
    ) -> Optional[SubscriptionInfo]:
        """
        升级/降级订阅

        Args:
            subscription_id: 订阅ID
            new_plan_key: 新计划键

        Returns:
            更新后的订阅信息，失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        plan = PLAN_PRICE_MAP.get(new_plan_key)
        if not plan:
            return None

        try:
            sub = self._stripe.Subscription.retrieve(subscription_id)
            updated = self._stripe.Subscription.modify(
                subscription_id,
                items=[
                    {
                        "id": sub["items"]["data"][0].id,
                        "price_data": {
                            "currency": plan["currency"],
                            "unit_amount": plan["amount"],
                            "recurring": {"interval": plan["interval"]},
                            "product_data": {"name": f"Innora-Sentinel {new_plan_key}"},
                        },
                    }
                ],
                metadata={"plan_key": new_plan_key, "credits": str(plan["credits"])},
                proration_behavior="create_prorations",
            )
            return SubscriptionInfo(
                id=updated.id,
                customer_id=updated.customer,
                plan_id=new_plan_key,
                status=SubscriptionStatus(updated.status),
                current_period_start=datetime.fromtimestamp(updated.current_period_start, tz=UTC),
                current_period_end=datetime.fromtimestamp(updated.current_period_end, tz=UTC),
                cancel_at_period_end=updated.cancel_at_period_end,
            )
        except Exception as e:
            logger.error(f"Failed to update subscription: {e}")
            return None

    # ==================== 一次性支付（积分购买）====================

    async def create_payment_intent(
        self,
        amount: int,
        currency: str = "cny",
        customer_id: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> Optional[PaymentIntent]:
        """
        创建支付意图

        Args:
            amount: 金额（最小货币单位）
            currency: 货币类型
            customer_id: 客户ID
            metadata: 额外元数据

        Returns:
            支付意图，失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        try:
            params = {
                "amount": amount,
                "currency": currency,
                "metadata": metadata or {},
            }
            if customer_id:
                params["customer"] = customer_id

            intent = self._stripe.PaymentIntent.create(**params)

            return PaymentIntent(
                id=intent.id,
                amount=intent.amount,
                currency=intent.currency,
                status=PaymentStatus.PENDING,
                client_secret=intent.client_secret,
                metadata=dict(intent.metadata or {}),
            )
        except Exception as e:
            logger.error(f"Failed to create payment intent: {e}")
            return None

    async def purchase_credits(
        self, customer_id: str, pack_key: str, tenant_id: str
    ) -> Optional[PaymentIntent]:
        """
        购买积分包

        Args:
            customer_id: 客户ID
            pack_key: 积分包键（如 credits_100）
            tenant_id: 租户ID

        Returns:
            支付意图，失败返回None
        """
        pack = CREDIT_PACK_MAP.get(pack_key)
        if not pack:
            logger.error(f"Unknown credit pack: {pack_key}")
            return None

        return await self.create_payment_intent(
            amount=pack["amount"],
            currency=pack["currency"],
            customer_id=customer_id,
            metadata={
                "type": "credit_purchase",
                "pack_key": pack_key,
                "credits": str(pack["credits"]),
                "tenant_id": tenant_id,
            },
        )

    async def get_payment_intent(self, payment_intent_id: str) -> Optional[PaymentIntent]:
        """
        获取支付意图信息

        Args:
            payment_intent_id: 支付意图ID

        Returns:
            支付意图，失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        try:
            intent = self._stripe.PaymentIntent.retrieve(payment_intent_id)
            return PaymentIntent(
                id=intent.id,
                amount=intent.amount,
                currency=intent.currency,
                status=PaymentStatus(intent.status),
                client_secret=intent.client_secret,
                metadata=dict(intent.metadata or {}),
            )
        except Exception as e:
            logger.error(f"Failed to get payment intent {payment_intent_id}: {e}")
            return None

    # ==================== 退款 ====================

    async def create_refund(
        self,
        payment_intent_id: str,
        amount: Optional[int] = None,
        reason: str = "requested_by_customer",
    ) -> bool:
        """
        创建退款

        Args:
            payment_intent_id: 支付意图ID
            amount: 退款金额（None表示全额退款）
            reason: 退款原因

        Returns:
            是否成功
        """
        self._ensure_stripe()
        if not self._stripe:
            return False

        try:
            params = {"payment_intent": payment_intent_id, "reason": reason}
            if amount:
                params["amount"] = amount
            self._stripe.Refund.create(**params)
            logger.info(f"Created refund for: {payment_intent_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to create refund: {e}")
            return False

    # ==================== Webhook ====================

    def verify_webhook_signature(self, payload: bytes, signature: str) -> Optional[WebhookEvent]:
        """
        验证Webhook签名并解析事件

        Args:
            payload: 原始请求体
            signature: Stripe-Signature头

        Returns:
            Webhook事件，验证失败返回None
        """
        self._ensure_stripe()
        if not self._stripe:
            return None

        try:
            event = self._stripe.Webhook.construct_event(payload, signature, self._webhook_secret)
            return WebhookEvent(
                id=event.id,
                type=event.type,
                data=event.data.object if hasattr(event.data, "object") else dict(event.data),
                created=datetime.fromtimestamp(event.created, tz=UTC),
            )
        except self._stripe.error.SignatureVerificationError:
            logger.error("Invalid webhook signature")
            return None
        except Exception as e:
            logger.error(f"Webhook verification failed: {e}")
            return None


class WebhookHandler:
    """
    Stripe Webhook事件处理器
    将Stripe事件映射到业务逻辑
    """

    def __init__(self, stripe_service: StripeService) -> None:
        """
        初始化Webhook处理器

        Args:
            stripe_service: Stripe服务实例
        """
        self.stripe = stripe_service
        self._handlers: Dict[str, Any] = {
            "payment_intent.succeeded": self._handle_payment_succeeded,
            "payment_intent.payment_failed": self._handle_payment_failed,
            "payment_intent.canceled": self._handle_payment_canceled,
            "customer.subscription.created": self._handle_subscription_created,
            "customer.subscription.updated": self._handle_subscription_updated,
            "customer.subscription.deleted": self._handle_subscription_deleted,
            "invoice.paid": self._handle_invoice_paid,
            "invoice.payment_failed": self._handle_invoice_payment_failed,
            "charge.refunded": self._handle_charge_refunded,
        }

    async def handle_event(self, event: WebhookEvent) -> Dict[str, Any]:
        """
        处理Webhook事件

        Args:
            event: Webhook事件

        Returns:
            处理结果字典
        """
        handler = self._handlers.get(event.type)
        if handler:
            logger.info(f"Processing webhook event: {event.type} ({event.id})")
            return await handler(event)
        logger.debug(f"Unhandled webhook event type: {event.type}")
        return {"status": "ignored", "type": event.type}

    async def _handle_payment_succeeded(self, event: WebhookEvent) -> Dict:
        """支付成功: 发放积分或激活订阅"""
        data = event.data
        metadata = data.get("metadata", {})

        result = {"status": "processed", "type": "payment_succeeded"}

        if metadata.get("type") == "credit_purchase":
            credits = int(metadata.get("credits", 0))
            tenant_id = metadata.get("tenant_id")
            result["action"] = "credits_added"
            result["credits"] = credits
            result["tenant_id"] = tenant_id
            logger.info(f"Credits purchase succeeded: {credits} credits for tenant {tenant_id}")

        return result

    async def _handle_payment_failed(self, event: WebhookEvent) -> Dict:
        """支付失败"""
        data = event.data
        logger.warning(f"Payment failed: {data.get('id')}")
        return {"status": "processed", "type": "payment_failed", "payment_id": data.get("id")}

    async def _handle_payment_canceled(self, event: WebhookEvent) -> Dict:
        """支付取消"""
        data = event.data
        logger.info(f"Payment canceled: {data.get('id')}")
        return {"status": "processed", "type": "payment_canceled", "payment_id": data.get("id")}

    async def _handle_subscription_created(self, event: WebhookEvent) -> Dict:
        """订阅创建"""
        data = event.data
        metadata = data.get("metadata", {})
        plan_key = metadata.get("plan_key", "unknown")
        logger.info(f"Subscription created: {data.get('id')} plan={plan_key}")
        return {
            "status": "processed",
            "type": "subscription_created",
            "subscription_id": data.get("id"),
            "plan": plan_key,
        }

    async def _handle_subscription_updated(self, event: WebhookEvent) -> Dict:
        """订阅更新（升级/降级/续费）"""
        data = event.data
        status = data.get("status", "unknown")
        logger.info(f"Subscription updated: {data.get('id')} status={status}")
        return {
            "status": "processed",
            "type": "subscription_updated",
            "subscription_id": data.get("id"),
            "subscription_status": status,
        }

    async def _handle_subscription_deleted(self, event: WebhookEvent) -> Dict:
        """订阅取消"""
        data = event.data
        logger.info(f"Subscription deleted: {data.get('id')}")
        return {
            "status": "processed",
            "type": "subscription_deleted",
            "subscription_id": data.get("id"),
        }

    async def _handle_invoice_paid(self, event: WebhookEvent) -> Dict:
        """发票支付成功: 续费成功，发放积分"""
        data = event.data
        subscription_id = data.get("subscription")
        amount_paid = data.get("amount_paid", 0)
        logger.info(f"Invoice paid: subscription={subscription_id} amount={amount_paid}")
        return {
            "status": "processed",
            "type": "invoice_paid",
            "subscription_id": subscription_id,
            "amount": amount_paid,
        }

    async def _handle_invoice_payment_failed(self, event: WebhookEvent) -> Dict:
        """发票支付失败: 续费失败"""
        data = event.data
        subscription_id = data.get("subscription")
        logger.warning(f"Invoice payment failed: subscription={subscription_id}")
        return {
            "status": "processed",
            "type": "invoice_payment_failed",
            "subscription_id": subscription_id,
        }

    async def _handle_charge_refunded(self, event: WebhookEvent) -> Dict:
        """退款处理"""
        data = event.data
        amount_refunded = data.get("amount_refunded", 0)
        payment_intent = data.get("payment_intent")
        logger.info(f"Charge refunded: payment_intent={payment_intent} amount={amount_refunded}")
        return {
            "status": "processed",
            "type": "charge_refunded",
            "payment_intent": payment_intent,
            "amount_refunded": amount_refunded,
        }
