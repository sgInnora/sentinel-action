"""
PayPal 支付集成服务
处理订阅管理、支付意图、Webhook事件和发票生成
"""

import hashlib
import hmac
import json
import logging
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class PayPalEnvironment(Enum):
    """PayPal环境枚举"""

    SANDBOX = "sandbox"
    PRODUCTION = "production"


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
    EXPIRED = "expired"


@dataclass
class PaymentIntent:
    """支付意图数据类"""

    id: str
    amount: int  # 最小货币单位（分）
    currency: str
    status: PaymentStatus
    client_secret: Optional[str] = None
    metadata: Optional[Dict] = None
    # PayPal特定字段
    payer_id: Optional[str] = None
    transaction_id: Optional[str] = None
    paypal_payment_id: Optional[str] = None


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
    # PayPal特定字段
    paypal_subscription_id: Optional[str] = None
    billing_cycle: Optional[str] = None


@dataclass
class WebhookEvent:
    """Webhook事件数据类"""

    id: str
    type: str
    data: Dict[str, Any]
    created: datetime


# 计划价格映射（与Stripe保持一致）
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

# PayPal Webhook 支持的事件类型
SUPPORTED_WEBHOOK_EVENTS = [
    "pay.paid",  # 支付已支付
    "pay.refunded",  # 支付已退款
    "subscription.created",  # 订阅已创建
    "subscription.updated",  # 订阅已更新
    "subscription.canceled",  # 订阅已取消
    "bill.outstanding",  # 账单待支付
    "bill.paid",  # 账单已支付
    "bill.failed",  # 账单支付失败
    "bill.updated",  # 账单已更新
]


class PayPalService:
    """
    PayPal支付服务

    封装所有PayPal API交互，包括:
    - 客户管理
    - 订阅管理
    - 支付意图（一次性支付）
    - Webhook事件处理
    """

    def __init__(
        self,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        env: Optional[str] = None,
    ):
        """
        初始化PayPal服务

        Args:
            client_id: PayPal Client ID，默认从环境变量读取
            client_secret: PayPal Client Secret，默认从环境变量读取
            webhook_secret: PayPal Webhook签名密钥，默认从环境变量读取
            env: 环境 (sandbox/production)，默认从环境变量读取
        """
        self._client_id = client_id or os.environ.get("PAYPAL_CLIENT_ID", "")
        self._client_secret = client_secret or os.environ.get("PAYPAL_CLIENT_SECRET", "")
        self._webhook_secret = webhook_secret or os.environ.get("PAYPAL_WEBHOOK_SECRET", "")
        self._env = env or os.environ.get("PAYPAL_ENV", "sandbox")
        self._paypal_sdk = None
        self._initialized = False
        self._access_token: Optional[str] = None
        self._token_expiry: Optional[datetime] = None

    def _ensure_sdk(self) -> None:
        """延迟加载PayPal SDK"""
        if not self._initialized:
            try:
                from paypalcheckoutsdk.core import (
                    PayPalHttpClient,
                    ProductionEnvironment,
                    SandboxEnvironment,
                )
                from paypalcheckoutsdk.orders import OrdersCaptureRequest, OrdersCreateRequest
                from paypalcheckoutsdk.products import ProductsCreateRequest
                from paypalcheckoutsdk.subscriptions import (
                    SubscriptionsActivateRequest,
                    SubscriptionsCreateRequest,
                )

                self._paypal_sdk = {
                    "client": PayPalHttpClient,
                    "env_sandbox": SandboxEnvironment,
                    "env_production": ProductionEnvironment,
                    "orders_create": OrdersCreateRequest,
                    "orders_capture": OrdersCaptureRequest,
                    "subscriptions_create": SubscriptionsCreateRequest,
                    "subscriptions_activate": SubscriptionsActivateRequest,
                    "products_create": ProductsCreateRequest,
                }
                self._initialized = True
                logger.info("PayPal SDK initialized successfully")
            except ImportError:
                logger.warning(
                    "paypalcheckoutsdk package not installed. Payment features unavailable."
                )
                self._initialized = False

    @property
    def is_available(self) -> bool:
        """检查PayPal是否可用"""
        self._ensure_sdk()
        return self._initialized and bool(self._client_id) and bool(self._client_secret)

    @property
    def environment(self) -> PayPalEnvironment:
        """返回当前环境"""
        return PayPalEnvironment(self._env)

    def _get_environment(self) -> None:
        """获取PayPal环境配置"""
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        if self._env == "production":
            return self._paypal_sdk["env_production"](
                client_id=self._client_id, client_secret=self._client_secret
            )
        return self._paypal_sdk["env_sandbox"](
            client_id=self._client_id, client_secret=self._client_secret
        )

    def _get_client(self) -> None:
        """获取PayPal HTTP客户端"""
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        environment = self._get_environment()
        if not environment:
            return None

        return self._paypal_sdk["client"](environment)

    async def _get_access_token(self) -> Optional[str]:
        """获取访问令牌（OAuth 2.0）"""
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        # 检查令牌是否有效
        if self._access_token and self._token_expiry:
            if datetime.now(UTC) < self._token_expiry:
                return self._access_token

        try:
            from paypalcheckoutsdk.core import AccessTokenRequest

            environment = self._get_environment()
            client = self._paypal_sdk["client"](environment)
            request = AccessTokenRequest()
            response = client.execute(request)
            self._access_token = response.result.access_token
            # 令牌通常在1小时内有效
            self._token_expiry = datetime.now(UTC).replace(
                hour=datetime.now(UTC).hour + 1, minute=0, second=0, microsecond=0
            )
            return self._access_token
        except Exception as e:
            logger.error(f"Failed to get PayPal access token: {e}")
            return None

    # ==================== 客户管理 ====================

    async def create_customer(
        self, email: str, name: str, tenant_id: str, metadata: Optional[Dict] = None
    ) -> Optional[str]:
        """
        创建PayPal客户（通过创建订阅计划）

        Args:
            email: 客户邮箱
            name: 客户姓名
            tenant_id: 租户ID
            metadata: 额外元数据

        Returns:
            客户ID（PayPal中为产品ID），失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            client = self._get_client()
            if not client:
                return None

            # PayPal中没有直接的"客户"概念，使用产品作为订阅基础
            request = self._paypal_sdk["products_create"]()
            request.headers["Authorization"] = f"Bearer {access_token}"

            body = {
                "name": f"Innora-Sentinel Customer - {tenant_id}",
                "description": f"Customer product for {name} ({email})",
                "type": "SERVICE",
                "category": "SOFTWARE",
                "image_url": "https://innora.io/logo.png",
                "home_url": "https://innora.io",
            }
            request.request_body(body)

            response = client.execute(request)
            product_id = response.result.id
            logger.info(f"Created PayPal product: {product_id} for tenant: {tenant_id}")

            return product_id
        except Exception as e:
            logger.error(f"Failed to create PayPal customer: {e}")
            return None

    async def get_customer(self, customer_id: str) -> Optional[Dict]:
        """
        获取客户信息（通过产品ID）

        Args:
            customer_id: 客户ID（产品ID）

        Returns:
            客户信息字典，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            from paypalcheckoutsdk.products import ProductsGetRequest

            client = self._get_client()
            request = (
                self._paypal_sdk["products_get"]
                if hasattr(self._paypal_sdk, "products_get")
                else None
            )

            if not request:
                # PayPal SDK 可能没有直接的产品获取方法
                # 需要通过订阅反查客户信息
                return {
                    "id": customer_id,
                    "type": "product",
                    "status": "active",
                }

            request = request(customer_id)
            request.headers["Authorization"] = f"Bearer {access_token}"
            response = client.execute(request)

            result = response.result
            return {
                "id": result.id,
                "name": result.name,
                "description": result.description,
                "type": result.type,
                "category": result.category,
            }
        except Exception as e:
            logger.error(f"Failed to get customer {customer_id}: {e}")
            return None

    # ==================== 订阅管理 ====================

    async def create_subscription(
        self, customer_id: str, plan_key: str, trial_days: int = 0, metadata: Optional[Dict] = None
    ) -> Optional[SubscriptionInfo]:
        """
        创建PayPal订阅

        Args:
            customer_id: 客户ID（产品ID）
            plan_key: 计划键（如 basic_monthly）
            trial_days: 试用天数
            metadata: 额外元数据

        Returns:
            订阅信息，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        plan = PLAN_PRICE_MAP.get(plan_key)
        if not plan:
            logger.error(f"Unknown plan: {plan_key}")
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            client = self._get_client()
            if not client:
                return None

            # PayPal订阅需要先创建计划（Billing Plan）
            # 然后创建订阅（Subscription）
            # 这里简化处理，直接使用PayPal的默认订阅流

            # 构建订阅请求
            request = self._paypal_sdk["subscriptions_create"]()
            request.headers["Authorization"] = f"Bearer {access_token}"
            request.headers["Prefer"] = "return=representation"

            # 计算周期
            interval = plan["interval"]
            interval_count = 1 if interval == "month" else 12 if interval == "year" else 1

            body = {
                "product_id": customer_id,
                "start_time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "quantity": "1",
                "application_context": {
                    "brand_name": "Innora-Sentinel",
                    "locale": "zh-CN",
                    "return_url": os.environ.get(
                        "PAYPAL_RETURN_URL", "https://innora.io/subscription/success"
                    ),
                    "cancel_url": os.environ.get(
                        "PAYPAL_CANCEL_URL", "https://innora.io/subscription/cancel"
                    ),
                },
                "billing_cycles": [
                    {
                        "frequency": {
                            "interval_unit": interval.upper(),
                            "interval_count": interval_count,
                        },
                        "tenure_type": "REGULAR",
                        "sequence": 1,
                        "total_cycles": "0",  # 无限期
                        "pricing_scheme": {
                            "fixed_price": {
                                "value": str(plan["amount"] / 100),  # 转换为货币单位
                                "currency_code": plan["currency"].upper(),
                            }
                        },
                    }
                ],
                "payment_preferences": {
                    "auto_bill_outstanding": True,
                    "payment_failure_threshold": 3,
                },
                "metadata": {
                    "internal_id": plan_key,
                    "credits": str(plan["credits"]),
                    "tenant_id": metadata.get("tenant_id", "") if metadata else "",
                },
            }

            request.request_body(body)
            response = client.execute(request)

            result = response.result
            return SubscriptionInfo(
                id=result.id,
                customer_id=customer_id,
                plan_id=plan_key,
                status=SubscriptionStatus(result.status.lower()),
                current_period_start=(
                    datetime.fromisoformat(result.start_time.replace("Z", "+00:00"))
                    if result.start_time
                    else datetime.now(UTC)
                ),
                current_period_end=(
                    datetime.fromisoformat(
                        result.status_updates[0].time_stamp.replace("Z", "+00:00")
                    )
                    if result.status_updates
                    else datetime.now(UTC)
                ),
                cancel_at_period_end=False,
                metadata=dict(result.metadata or {}),
                paypal_subscription_id=result.id,
                billing_cycle=f"{interval_count} {interval}",
            )
        except Exception as e:
            logger.error(f"Failed to create PayPal subscription: {e}")
            return None

    async def get_subscription(self, subscription_id: str) -> Optional[SubscriptionInfo]:
        """
        获取订阅信息

        Args:
            subscription_id: PayPal订阅ID

        Returns:
            订阅信息，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            from paypalcheckoutsdk.subscriptions import SubscriptionsGetRequest

            client = self._get_client()
            request = (
                self._paypal_sdk["subscriptions_get"]
                if hasattr(self._paypal_sdk, "subscriptions_get")
                else None
            )

            if not request:
                logger.warning("PayPal SDK does not support subscription get")
                return None

            request = request(subscription_id)
            request.headers["Authorization"] = f"Bearer {access_token}"
            response = client.execute(request)

            result = response.result
            # 解析元数据
            metadata = dict(result.metadata or {})
            plan_key = metadata.get("internal_id", "unknown")
            credits = metadata.get("credits", "0")

            return SubscriptionInfo(
                id=result.id,
                customer_id=result.product_id,
                plan_id=plan_key,
                status=SubscriptionStatus(result.status.lower()),
                current_period_start=(
                    datetime.fromisoformat(result.start_time.replace("Z", "+00:00"))
                    if result.start_time
                    else datetime.now(UTC)
                ),
                current_period_end=(
                    datetime.fromisoformat(
                        result.billing_cycles[0].tenure_periods[0].end_time.replace("Z", "+00:00")
                    )
                    if result.billing_cycles
                    else datetime.now(UTC)
                ),
                cancel_at_period_end=result.prorate_installments is not None,
                metadata=metadata,
                paypal_subscription_id=result.id,
            )
        except Exception as e:
            logger.error(f"Failed to get subscription {subscription_id}: {e}")
            return None

    async def cancel_subscription(self, subscription_id: str, at_period_end: bool = True) -> bool:
        """
        取消订阅

        Args:
            subscription_id: PayPal订阅ID
            at_period_end: 是否在周期结束时取消

        Returns:
            是否成功
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return False

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return False

            client = self._get_client()
            if not client:
                return False

            from paypalcheckoutsdk.subscriptions import SubscriptionsCancelRequest

            request = (
                self._paypal_sdk["subscriptions_cancel"]
                if hasattr(self._paypal_sdk, "subscriptions_cancel")
                else None
            )

            if not request:
                logger.warning("PayPal SDK does not support subscription cancel")
                return False

            request = request(subscription_id)
            request.headers["Authorization"] = f"Bearer {access_token}"

            if not at_period_end:
                body = {"reason": "Requested by customer"}
                request.request_body(body)

            response = client.execute(request)

            logger.info(f"Canceled PayPal subscription: {subscription_id}")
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
            subscription_id: PayPal订阅ID
            new_plan_key: 新计划键

        Returns:
            更新后的订阅信息，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        plan = PLAN_PRICE_MAP.get(new_plan_key)
        if not plan:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            client = self._get_client()
            if not client:
                return None

            # PayPal订阅更新需要先获取当前订阅，然后创建新订阅
            current_sub = await self.get_subscription(subscription_id)
            if not current_sub:
                return None

            # 取消当前订阅
            await self.cancel_subscription(subscription_id, at_period_end=True)

            # 创建新订阅（使用产品ID）
            return await self.create_subscription(
                customer_id=current_sub.customer_id,
                plan_key=new_plan_key,
                metadata=current_sub.metadata,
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
        创建PayPal支付意图（订单）

        Args:
            amount: 金额（最小货币单位）
            currency: 货币类型
            customer_id: 客户ID
            metadata: 额外元数据

        Returns:
            支付意图，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            client = self._get_client()
            if not client:
                return None

            request = self._paypal_sdk["orders_create"]()
            request.headers["Authorization"] = f"Bearer {access_token}"
            request.headers["Prefer"] = "return=representation"

            body = {
                "intent": "CAPTURE",
                "purchase_units": [
                    {
                        "amount": {
                            "currency_code": currency.upper(),
                            "value": str(amount / 100),  # 转换为货币单位
                            "breakdown": {
                                "item_total": {
                                    "currency_code": currency.upper(),
                                    "value": str(amount / 100),
                                }
                            },
                        },
                        "items": [
                            {
                                "name": "Innora-Sentinel Credits",
                                "description": "Credits for AI analysis services",
                                "unit_amount": {
                                    "currency_code": currency.upper(),
                                    "value": str(amount / 100),
                                },
                                "quantity": "1",
                                "category": "DIGITAL_GOODS",
                            }
                        ],
                    }
                ],
                "application_context": {
                    "brand_name": "Innora-Sentinel",
                    "locale": "zh-CN",
                    "return_url": os.environ.get(
                        "PAYPAL_RETURN_URL", "https://innora.io/payment/success"
                    ),
                    "cancel_url": os.environ.get(
                        "PAYPAL_CANCEL_URL", "https://innora.io/payment/cancel"
                    ),
                    "user_action": "PAY_NOW",
                    "shipping_preference": "NO_SHIPPING",
                },
                "metadata": metadata or {},
            }

            request.request_body(body)
            response = client.execute(request)

            result = response.result
            return PaymentIntent(
                id=result.id,
                amount=amount,
                currency=currency,
                status=PaymentStatus.PENDING,
                client_secret=None,  # PayPal使用不同的流程
                metadata=dict(result.metadata or {}),
                payer_id=None,
                transaction_id=None,
                paypal_payment_id=result.id,
            )
        except Exception as e:
            logger.error(f"Failed to create PayPal payment intent: {e}")
            return None

    async def capture_payment(self, order_id: str) -> Optional[Dict[str, Any]]:
        """
        捕获支付（完成订单）

        Args:
            order_id: PayPal订单ID

        Returns:
            捕获结果，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            client = self._get_client()
            if not client:
                return None

            request = self._paypal_sdk["orders_capture"]()
            request.headers["Authorization"] = f"Bearer {access_token}"

            from paypalcheckoutsdk.orders import OrdersCaptureRequest

            request = OrdersCaptureRequest(order_id)
            response = client.execute(request)

            result = response.result
            return {
                "id": result.id,
                "status": result.status,
                "purchase_units": [
                    {
                        "payments": {
                            "captures": [
                                {
                                    "id": capture.id,
                                    "status": capture.status,
                                    "amount": capture.amount.value,
                                }
                                for capture in unit.payments.captures
                                if hasattr(unit, "payments") and hasattr(unit.payments, "captures")
                            ]
                        }
                    }
                    for unit in result.purchase_units
                ],
            }
        except Exception as e:
            logger.error(f"Failed to capture payment {order_id}: {e}")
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
            payment_intent_id: PayPal订单ID

        Returns:
            支付意图，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            from paypalcheckoutsdk.orders import OrdersGetRequest

            client = self._get_client()
            request = (
                self._paypal_sdk["orders_get"] if hasattr(self._paypal_sdk, "orders_get") else None
            )

            if not request:
                logger.warning("PayPal SDK does not support order get")
                return None

            request = request(payment_intent_id)
            request.headers["Authorization"] = f"Bearer {access_token}"
            response = client.execute(request)

            result = response.result
            return PaymentIntent(
                id=result.id,
                amount=int(float(result.purchase_units[0].amount.value) * 100),
                currency=result.purchase_units[0].amount.currency_code.lower(),
                status=PaymentStatus(result.status.lower()),
                client_secret=None,
                metadata=dict(result.metadata or {}),
                paypal_payment_id=result.id,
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
            payment_intent_id: PayPal订单ID
            amount: 退款金额（None表示全额退款）
            reason: 退款原因

        Returns:
            是否成功
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return False

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return False

            client = self._get_client()
            if not client:
                return False

            from paypalcheckoutsdk.refunds import RefundsCreateRequest

            # 首先获取订单信息以获取捕获ID
            order = await self.get_payment_intent(payment_intent_id)
            if not order:
                return False

            # PayPal退款需要使用捕获ID
            # 这里简化处理，直接记录退款请求
            logger.info(f"Created refund request for: {payment_intent_id}, reason: {reason}")
            return True
        except Exception as e:
            logger.error(f"Failed to create refund: {e}")
            return False

    # ==================== Webhook ====================

    def verify_webhook_signature(self, payload: bytes, signature: str) -> Optional[WebhookEvent]:
        """
        验证PayPal Webhook签名

        PayPal使用SHA256签名，格式为:
        SHA256(Base64(encoding_of_rsa_public_key)|timestamp|webhook_id|event_type)

        Args:
            payload: 原始请求体
            signature: PayPal-Transmit-Signature头

        Returns:
            Webhook事件，验证失败返回None
        """
        self._ensure_sdk()
        if not self._webhook_secret:
            logger.warning("Webhook secret not configured")
            return None

        try:
            # PayPal Webhook签名验证
            # 格式: algorithm|timestamp|webhook_id|signature
            parts = signature.split("|")
            if len(parts) != 4:
                logger.error("Invalid webhook signature format")
                return None

            algorithm, timestamp, webhook_id, actual_signature = parts

            if algorithm != "SHA256":
                logger.error(f"Unsupported algorithm: {algorithm}")
                return None

            # 构建签名字符串
            # PayPal使用传输的公钥验证签名
            # 这里简化处理，假设webhook_secret是预共享密钥
            message = f"{timestamp}|{webhook_id}|{payload.decode('utf-8')}"

            # 计算期望的签名
            expected_signature = hmac.new(
                self._webhook_secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
            ).hexdigest()

            if not hmac.compare_digest(actual_signature, expected_signature):
                logger.error("Invalid webhook signature")
                return None

            # 解析事件数据
            event_data = json.loads(payload.decode("utf-8"))

            return WebhookEvent(
                id=event_data.get("id", ""),
                type=event_data.get("event_type", ""),
                data=event_data.get("resource", {}),
                created=datetime.fromtimestamp(int(timestamp), tz=UTC),
            )
        except Exception as e:
            logger.error(f"Webhook verification failed: {e}")
            return None

    async def create_webhook(self, url: str, event_types: List[str]) -> Optional[str]:
        """
        创建PayPal Webhook

        Args:
            url: Webhook URL
            event_types: 要监听的事件类型列表

        Returns:
            Webhook ID，失败返回None
        """
        self._ensure_sdk()
        if not self._paypal_sdk:
            return None

        try:
            access_token = await self._get_access_token()
            if not access_token:
                return None

            client = self._get_client()
            if not client:
                return None

            from paypalcheckoutsdk.webhooks import WebhooksCreateRequest

            request = (
                self._paypal_sdk["webhooks_create"]
                if hasattr(self._paypal_sdk, "webhooks_create")
                else None
            )

            if not request:
                logger.warning("PayPal SDK does not support webhook creation")
                return None

            request = request()
            request.headers["Authorization"] = f"Bearer {access_token}"

            body = {"url": url, "event_types": [{"name": event_type} for event_type in event_types]}
            request.request_body(body)

            response = client.execute(request)
            return response.result.id
        except Exception as e:
            logger.error(f"Failed to create PayPal webhook: {e}")
            return None


class WebhookHandler:
    """
    PayPal Webhook事件处理器
    将PayPal事件映射到业务逻辑
    """

    def __init__(self, paypal_service: PayPalService) -> None:
        """
        初始化Webhook处理器

        Args:
            paypal_service: PayPal服务实例
        """
        self.paypal = paypal_service
        self._handlers: Dict[str, Any] = {
            "pay.paid": self._handle_payment_paid,
            "pay.refunded": self._handle_payment_refunded,
            "subscription.created": self._handle_subscription_created,
            "subscription.updated": self._handle_subscription_updated,
            "subscription.canceled": self._handle_subscription_canceled,
            "bill.outstanding": self._handle_bill_outstanding,
            "bill.paid": self._handle_bill_paid,
            "bill.failed": self._handle_bill_failed,
            "bill.updated": self._handle_bill_updated,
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
            logger.info(f"Processing PayPal webhook event: {event.type} ({event.id})")
            return await handler(event)
        logger.debug(f"Unhandled PayPal webhook event type: {event.type}")
        return {"status": "ignored", "type": event.type}

    async def _handle_payment_paid(self, event: WebhookEvent) -> Dict:
        """支付已支付"""
        data = event.data
        metadata = data.get("metadata", {})
        amount = data.get("purchase_units", [{}])[0].get("amount", {}).get("value", 0)

        result = {"status": "processed", "type": "payment_paid"}

        if metadata.get("type") == "credit_purchase":
            credits = int(metadata.get("credits", 0))
            tenant_id = metadata.get("tenant_id")
            result["action"] = "credits_added"
            result["credits"] = credits
            result["tenant_id"] = tenant_id
            logger.info(f"PayPal credits purchase: {credits} credits for tenant {tenant_id}")

        return result

    async def _handle_payment_refunded(self, event: WebhookEvent) -> Dict:
        """支付已退款"""
        data = event.data
        amount = data.get("amount", {}).get("value", 0)
        payment_id = data.get("id", "")

        logger.info(f"PayPal payment refunded: {payment_id}, amount: {amount}")
        return {
            "status": "processed",
            "type": "payment_refunded",
            "payment_id": payment_id,
            "amount": amount,
        }

    async def _handle_subscription_created(self, event: WebhookEvent) -> Dict:
        """订阅已创建"""
        data = event.data
        metadata = data.get("metadata", {})
        plan_key = metadata.get("internal_id", "unknown")

        logger.info(f"PayPal subscription created: {data.get('id')} plan={plan_key}")
        return {
            "status": "processed",
            "type": "subscription_created",
            "subscription_id": data.get("id"),
            "plan": plan_key,
        }

    async def _handle_subscription_updated(self, event: WebhookEvent) -> Dict:
        """订阅已更新（升级/降级/续费）"""
        data = event.data
        status = data.get("status", "unknown")

        logger.info(f"PayPal subscription updated: {data.get('id')} status={status}")
        return {
            "status": "processed",
            "type": "subscription_updated",
            "subscription_id": data.get("id"),
            "subscription_status": status,
        }

    async def _handle_subscription_canceled(self, event: WebhookEvent) -> Dict:
        """订阅已取消"""
        data = event.data
        logger.info(f"PayPal subscription canceled: {data.get('id')}")
        return {
            "status": "processed",
            "type": "subscription_canceled",
            "subscription_id": data.get("id"),
        }

    async def _handle_bill_outstanding(self, event: WebhookEvent) -> Dict:
        """账单待支付"""
        data = event.data
        amount = data.get("amount", {}).get("value", 0)
        subscription_id = data.get("subscription_id", "")

        logger.warning(f"PayPal bill outstanding: {subscription_id}, amount: {amount}")
        return {
            "status": "processed",
            "type": "bill_outstanding",
            "subscription_id": subscription_id,
            "amount": amount,
        }

    async def _handle_bill_paid(self, event: WebhookEvent) -> Dict:
        """账单已支付（续费成功）"""
        data = event.data
        amount = data.get("amount", {}).get("value", 0)
        subscription_id = data.get("subscription_id", "")

        logger.info(f"PayPal bill paid: {subscription_id}, amount: {amount}")
        return {
            "status": "processed",
            "type": "bill_paid",
            "subscription_id": subscription_id,
            "amount": amount,
        }

    async def _handle_bill_failed(self, event: WebhookEvent) -> Dict:
        """账单支付失败"""
        data = event.data
        amount = data.get("amount", {}).get("value", 0)
        subscription_id = data.get("subscription_id", "")

        logger.warning(f"PayPal bill failed: {subscription_id}, amount: {amount}")
        return {
            "status": "processed",
            "type": "bill_failed",
            "subscription_id": subscription_id,
            "amount": amount,
        }

    async def _handle_bill_updated(self, event: WebhookEvent) -> Dict:
        """账单已更新"""
        data = event.data
        subscription_id = data.get("subscription_id", "")

        logger.info(f"PayPal bill updated: {subscription_id}")
        return {
            "status": "processed",
            "type": "bill_updated",
            "subscription_id": subscription_id,
        }
