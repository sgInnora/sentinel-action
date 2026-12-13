"""
支付集成模块
Stripe 和 PayPal 支付处理、订阅管理、Webhook 事件处理
"""

from .stripe_service import CREDIT_PACK_MAP, PLAN_PRICE_MAP, StripeService
from .stripe_service import PaymentIntent as StripePaymentIntent
from .stripe_service import PaymentStatus as StripePaymentStatus
from .stripe_service import SubscriptionInfo as StripeSubscriptionInfo
from .stripe_service import SubscriptionStatus as StripeSubscriptionStatus
from .stripe_service import WebhookEvent as StripeWebhookEvent
from .stripe_service import WebhookHandler as StripeWebhookHandler


try:
    from .webhook_router import create_webhook_router
except ImportError:
    create_webhook_router = None

# PayPal 导入
from .paypal_service import SUPPORTED_WEBHOOK_EVENTS, PayPalEnvironment, PayPalService
from .paypal_service import PaymentIntent as PayPalPaymentIntent
from .paypal_service import PaymentStatus as PayPalPaymentStatus
from .paypal_service import SubscriptionInfo as PayPalSubscriptionInfo
from .paypal_service import SubscriptionStatus as PayPalSubscriptionStatus
from .paypal_service import WebhookEvent as PayPalWebhookEvent
from .paypal_service import WebhookHandler as PayPalWebhookHandler


try:
    from ..api.routers.paypal import create_payment_router, create_paypal_router
except ImportError:
    create_paypal_router = None
    create_payment_router = None

__all__ = [
    # Stripe - 核心服务类
    "StripeService",
    "StripeWebhookHandler",
    # Stripe - 数据类
    "StripePaymentIntent",
    "StripeSubscriptionInfo",
    "StripeWebhookEvent",
    # Stripe - 枚举类
    "StripePaymentStatus",
    "StripeSubscriptionStatus",
    # PayPal - 核心服务类
    "PayPalService",
    "PayPalWebhookHandler",
    # PayPal - 数据类
    "PayPalPaymentIntent",
    "PayPalSubscriptionInfo",
    "PayPalWebhookEvent",
    # PayPal - 枚举类
    "PayPalPaymentStatus",
    "PayPalSubscriptionStatus",
    "PayPalEnvironment",
    # PayPal - 配置
    "SUPPORTED_WEBHOOK_EVENTS",
    # 共同配置
    "PLAN_PRICE_MAP",
    "CREDIT_PACK_MAP",
    # 路由创建函数
    "create_webhook_router",
    "create_paypal_router",
    "create_payment_router",
]
