"""
Token计费核心服务
================

提供Token余额管理、原子预扣、异步上报Stripe Usage Records。
核心特性:
- Redis原子预扣(Lua脚本)
- Stripe UsageRecords幂等上报
- Token-First统一计费模型
"""

import asyncio
import hashlib
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from functools import wraps
from typing import Any, Dict, List, Optional

import redis.asyncio as aioredis
from redis.asyncio.connection import ConnectionPool


logger = logging.getLogger(__name__)


class TokenTier(Enum):
    """Token计费层级"""

    STARTER = "starter"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"


@dataclass
class TokenBalance:
    """Token余额"""

    tenant_id: str
    available: int = 0
    reserved: int = 0
    subscription_tokens: int = 0
    purchased_tokens: int = 0
    last_updated: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class TokenDeduction:
    """Token扣除记录"""

    id: str
    tenant_id: str
    amount: int
    operation_type: str
    reference_id: Optional[str] = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    status: str = "pending"
    stripe_usage_record_id: Optional[str] = None


class TokenBillingError(Exception):
    """Token计费错误"""

    pass


class InsufficientTokensError(TokenBillingError):
    """Token不足错误"""

    pass


# Redis Lua脚本 - 原子性Token预扣
DEDUCT_TOKENS_SCRIPT = """
local tenant_id = KEYS[1]
local amount = tonumber(ARGV[1])
local operation_id = ARGV[2]
local timestamp = ARGV[3]

local balance_key = 'token:balance:' .. tenant_id
local available = tonumber(redis.call('HGET', balance_key, 'available') or 0)

if available < amount then
    return {err = 'INSUFFICIENT_TOKENS', available = available, required = amount}
end

local new_balance = redis.call('HINCRBY', balance_key, 'available', -amount)
redis.call('HINCRBY', balance_key, 'reserved', amount)

local deduction_key = 'token:deduction:' .. operation_id
redis.call('HMSET', deduction_key,
    'tenant_id', tenant_id,
    'amount', amount,
    'operation_id', operation_id,
    'timestamp', timestamp,
    'status', 'pending')
redis.call('EXPIRE', deduction_key, 86400)

return {ok = true, new_balance = new_balance, operation_id = operation_id}
"""

CONFIRM_DEDUCTION_SCRIPT = """
local operation_id = KEYS[1]
local tenant_id = ARGV[1]
local stripe_record_id = ARGV[2]

local deduction_key = 'token:deduction:' .. operation_id
local exists = redis.call('EXISTS', deduction_key)

if exists == 0 then
    return {err = 'DEDUCTION_NOT_FOUND', operation_id = operation_id}
end

redis.call('HSET', deduction_key, 'status', 'confirmed')
redis.call('HSET', deduction_key, 'stripe_usage_record_id', stripe_record_id or '')

local balance_key = 'token:balance:' .. tenant_id
local amount = tonumber(redis.call('HGET', deduction_key, 'amount') or 0)
redis.call('HINCRBY', balance_key, 'reserved', -amount)

return {ok = true, operation_id = operation_id}
"""

ROLLBACK_DEDUCTION_SCRIPT = """
local operation_id = KEYS[1]
local tenant_id = ARGV[1]
local reason = ARGV[2]

local deduction_key = 'token:deduction:' .. operation_id
local exists = redis.call('EXISTS', deduction_key)

if exists == 0 then
    return {err = 'DEDUCTION_NOT_FOUND', operation_id = operation_id}
end

local amount = tonumber(redis.call('HGET', deduction_key, 'amount') or 0)

local balance_key = 'token:balance:' .. tenant_id
redis.call('HINCRBY', balance_key, 'available', amount)
redis.call('HINCRBY', balance_key, 'reserved', -amount)

redis.call('HSET', deduction_key, 'status', 'rolled_back')
redis.call('HSET', deduction_key, 'rollback_reason', reason)

return {ok = true, refunded = amount}
"""


class TokenBillingService:
    """Token计费服务

    核心功能:
    - Redis原子预扣
    - 异步上报Stripe Usage Records
    - Token余额管理
    """

    def __init__(
        self,
        redis_url: str = "redis://localhost:6379/0",
        stripe_api_key: Optional[str] = None,
    ):
        self._redis_url = redis_url
        self._redis: Optional[aioredis.Redis] = None
        self._pool: Optional[ConnectionPool] = None
        self._stripe_api_key = stripe_api_key
        self._deduct_script_sha: Optional[str] = None
        self._confirm_script_sha: Optional[str] = None
        self._rollback_script_sha: Optional[str] = None
        self._pending_reports: asyncio.Queue = asyncio.Queue()
        self._reporter_task: Optional[asyncio.Task] = None

    async def initialize(self) -> None:
        """初始化服务"""
        self._pool = ConnectionPool.from_url(
            self._redis_url,
            decode_responses=True,
            max_connections=20,
        )
        self._redis = aioredis.Redis(connection_pool=self._pool)

        # 初始化Stripe
        if self._stripe_api_key:
            import stripe

            stripe.api_key = self._stripe_api_key

        # 注册Lua脚本
        self._deduct_script_sha = await self._redis.script_load(DEDUCT_TOKENS_SCRIPT)
        self._confirm_script_sha = await self._redis.script_load(CONFIRM_DEDUCTION_SCRIPT)
        self._rollback_script_sha = await self._redis.script_load(ROLLBACK_DEDUCTION_SCRIPT)

        # 启动异步上报任务
        self._reporter_task = asyncio.create_task(self._usage_reporter_loop())

        logger.info("TokenBillingService initialized")

    async def shutdown(self) -> None:
        """关闭服务"""
        if self._reporter_task:
            self._reporter_task.cancel()
            try:
                await self._reporter_task
            except asyncio.CancelledError:
                pass

        if self._redis:
            await self._redis.close()
        if self._pool:
            await self._pool.disconnect()

        logger.info("TokenBillingService shutdown complete")

    async def get_balance(self, tenant_id: str) -> TokenBalance:
        """获取Token余额"""
        balance_key = f"token:balance:{tenant_id}"
        data = await self._redis.hgetall(balance_key)

        if not data:
            return TokenBalance(tenant_id=tenant_id)

        return TokenBalance(
            tenant_id=tenant_id,
            available=int(data.get("available", 0)),
            reserved=int(data.get("reserved", 0)),
            subscription_tokens=int(data.get("subscription_tokens", 0)),
            purchased_tokens=int(data.get("purchased_tokens", 0)),
        )

    async def credit_tokens(
        self,
        tenant_id: str,
        amount: int,
        source: str,
        reference_id: Optional[str] = None,
    ) -> int:
        """充值Token"""
        balance_key = f"token:balance:{tenant_id}"

        new_balance = await self._redis.hincrby(balance_key, "available", amount)

        if source == "subscription":
            await self._redis.hincrby(balance_key, "subscription_tokens", amount)
        elif source == "purchase":
            await self._redis.hincrby(balance_key, "purchased_tokens", amount)

        await self._redis.hset(balance_key, "last_updated", datetime.now(UTC).isoformat())

        logger.info(f"Credited {amount} tokens to tenant {tenant_id}")
        return new_balance

    async def deduct_tokens(
        self,
        tenant_id: str,
        amount: int,
        operation_type: str,
        reference_id: Optional[str] = None,
    ) -> TokenDeduction:
        """原子预扣Token"""
        operation_id = f"deduct_{uuid.uuid4().hex}"
        timestamp = datetime.now(UTC).isoformat()

        result = await self._redis.evalsha(
            self._deduct_script_sha,
            1,
            tenant_id,
            amount,
            operation_id,
            timestamp,
        )

        if isinstance(result, dict) and result.get("err"):
            if result["err"] == "INSUFFICIENT_TOKENS":
                raise InsufficientTokensError(
                    f"Insufficient tokens: available={result['available']}, required={result['required']}"
                )
            raise TokenBillingError(f"Deduction failed: {result['err']}")

        return TokenDeduction(
            id=operation_id,
            tenant_id=tenant_id,
            amount=amount,
            operation_type=operation_type,
            reference_id=reference_id,
            status="pending",
        )

    async def confirm_deduction(
        self,
        deduction: TokenDeduction,
        stripe_usage_record_id: Optional[str] = None,
    ) -> bool:
        """确认扣除"""
        result = await self._redis.evalsha(
            self._confirm_script_sha,
            1,
            deduction.id,
            deduction.tenant_id,
            stripe_usage_record_id or "",
        )

        if isinstance(result, dict) and result.get("ok"):
            deduction.status = "confirmed"
            deduction.stripe_usage_record_id = stripe_usage_record_id
            return True
        return False

    async def rollback_deduction(
        self,
        deduction: TokenDeduction,
        reason: str = "operation_failed",
    ) -> int:
        """回滚扣除"""
        result = await self._redis.evalsha(
            self._rollback_script_sha,
            1,
            deduction.id,
            deduction.tenant_id,
            reason,
        )

        if isinstance(result, dict) and result.get("ok"):
            deduction.status = "rolled_back"
            return result.get("refunded", 0)
        return 0

    async def report_usage_to_stripe(
        self,
        tenant_id: str,
        subscription_item_id: str,
        quantity: int,
    ) -> Optional[str]:
        """上报使用量到Stripe"""
        if not self._stripe_api_key:
            return None

        import stripe

        ts = int(datetime.now(UTC).timestamp())
        idempotency_key = hashlib.sha256(
            f"{tenant_id}:{subscription_item_id}:{quantity}:{ts}".encode()
        ).hexdigest()[:32]

        try:
            usage_record = stripe.SubscriptionItem.create_usage_record(
                subscription_item_id,
                quantity=quantity,
                timestamp=ts,
                action="increment",
                idempotency_key=idempotency_key,
            )
            logger.info(f"Reported {quantity} usage to Stripe")
            return usage_record.id
        except Exception as e:
            logger.error(f"Failed to report usage: {e}")
            await self._pending_reports.put(
                {
                    "tenant_id": tenant_id,
                    "subscription_item_id": subscription_item_id,
                    "quantity": quantity,
                }
            )
            return None

    async def _usage_reporter_loop(self) -> None:
        """异步上报循环"""
        while True:
            try:
                report = await asyncio.wait_for(
                    self._pending_reports.get(),
                    timeout=30.0,
                )

                await self.report_usage_to_stripe(
                    tenant_id=report["tenant_id"],
                    subscription_item_id=report["subscription_item_id"],
                    quantity=report["quantity"],
                )

            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Usage reporter error: {e}")
                await asyncio.sleep(5)


# 单例
_token_billing_service: Optional[TokenBillingService] = None


def get_token_billing_service() -> TokenBillingService:
    """获取Token计费服务单例"""
    global _token_billing_service
    if _token_billing_service is None:
        _token_billing_service = TokenBillingService()
    return _token_billing_service


# Token消耗映射
TOKEN_CONSUMPTION = {
    "static_basic": 5,
    "static_deep": 15,
    "dynamic_sandbox": 25,
    "full_analysis": 50,
    "ai_analysis": 30,
    "poc_generation": 20,
    "exploit_test": 40,
}


def require_tokens(action_type: str) -> Any:
    """Token扣除装饰器

    Usage:
        @require_tokens("static_deep")
        async def analyze(file_id: str):
            ...
    """

    def decorator(func: Callable) -> Any:
        @wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 从上下文获取tenant_id
            # 实际实现需要根据您的Auth系统调整
            tenant_id = kwargs.get("tenant_id")
            if not tenant_id:
                # 尝试从request获取
                request = kwargs.get("request")
                if request:
                    tenant_id = getattr(request.state, "tenant_id", None)

            if not tenant_id:
                raise TokenBillingError("tenant_id is required")

            # 获取消耗量
            tokens_required = TOKEN_CONSUMPTION.get(action_type, 5)

            # 预扣Token
            service = get_token_billing_service()
            deduction = await service.deduct_tokens(
                tenant_id=tenant_id,
                amount=tokens_required,
                operation_type=action_type,
            )

            try:
                # 执行原业务逻辑
                result = await func(*args, **kwargs)

                # 成功，确认扣除
                await service.confirm_deduction(deduction)

                return result
            except Exception as e:
                # 失败，回滚
                await service.rollback_deduction(deduction, str(e))
                raise

        return wrapper

    return decorator
