#!/usr/bin/env python3

"""
额度管理模块 v0.3.8

用户免费额度策略与计数服务。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any, Dict, Optional


logger = logging.getLogger("quota_management")


class QuotaType(Enum):
    """额度类型"""

    FREE = "free"
    BASIC = "basic"
    PREMIUM = "premium"
    ENTERPRISE = "enterprise"


class QuotaAction(Enum):
    """额度操作"""

    ANALYZE = "analyze"
    EXPORT = "export"
    API_CALL = "api_call"


@dataclass
class QuotaUsage:
    """额度使用记录"""

    user_id: str
    quota_type: QuotaType
    used: int
    limit: int
    reset_at: datetime
    last_updated: datetime = field(default_factory=datetime.now)


@dataclass
class QuotaCheckResult:
    """额度检查结果"""

    allowed: bool
    remaining: int
    quota_type: QuotaType
    reset_at: datetime
    message: str = ""


class QuotaManager:
    """
    额度管理器

    支持:
    - 免费用户每日50次额度
    - 多级别额度配置
    - 额度重置(TTL)
    - 并发扣减
    """

    # 默认免费额度
    DEFAULT_FREE_LIMIT = 50

    # 额度级别配置
    QUOTA_PLANS = {
        QuotaType.FREE: {
            "daily_limit": 50,
            "monthly_limit": 0,  # 不支持月度
            "concurrent_limit": 1,
        },
        QuotaType.BASIC: {
            "daily_limit": 200,
            "monthly_limit": 2000,
            "concurrent_limit": 3,
        },
        QuotaType.PREMIUM: {
            "daily_limit": 1000,
            "monthly_limit": 10000,
            "concurrent_limit": 10,
        },
        QuotaType.ENTERPRISE: {
            "daily_limit": -1,  # 无限制
            "monthly_limit": -1,
            "concurrent_limit": -1,
        },
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化额度管理器

        Args:
            config: 配置字典
                - default_free_limit: 免费额度默认数量
                - reset_hour: 重置时间(小时 UTC)
                - storage: 存储后端 (memory/redis)
        """
        self.config = config or {}
        self._default_limit = self.config.get("default_free_limit", self.DEFAULT_FREE_LIMIT)
        self._reset_hour = self.config.get("reset_hour", 0)  # UTC midnight

        # 内存存储 (生产环境应使用Redis)
        self._usage: Dict[str, QuotaUsage] = {}

    def get_quota_type(self, user_id: str) -> QuotaType:
        """
        获取用户额度类型

        Args:
            user_id: 用户ID

        Returns:
            QuotaType: 额度类型
        """
        # 这里应该从数据库查询用户级别
        # 简化实现：默认免费
        return QuotaType.FREE

    def _get_reset_time(self) -> datetime:
        """获取下次重置时间(UTC)"""
        now = datetime.now(UTC)
        tomorrow = now + timedelta(days=1)
        reset_time = tomorrow.replace(hour=self._reset_hour, minute=0, second=0, microsecond=0)
        return reset_time

    def get_usage(self, user_id: str) -> QuotaUsage:
        """
        获取用户额度使用情况

        Args:
            user_id: 用户ID

        Returns:
            QuotaUsage: 使用记录
        """
        if user_id not in self._usage:
            # 新用户，创建使用记录
            quota_type = self.get_quota_type(user_id)
            limit = self._get_limit(quota_type)

            self._usage[user_id] = QuotaUsage(
                user_id=user_id,
                quota_type=quota_type,
                used=0,
                limit=limit,
                reset_at=self._get_reset_time(),
            )

        usage = self._usage[user_id]

        # 检查是否需要重置
        now = datetime.now(UTC)
        if now >= usage.reset_at:
            # 重置额度
            usage.used = 0
            usage.reset_at = self._get_reset_time()
            logger.info(f"Quota reset for user {user_id}")

        return usage

    def _get_limit(self, quota_type: QuotaType) -> int:
        """获取额度限制"""
        plan = self.QUOTA_PLANS.get(quota_type, {})
        return plan.get("daily_limit", self._default_limit)

    def check_quota(
        self, user_id: str, action: QuotaAction = QuotaAction.ANALYZE
    ) -> QuotaCheckResult:
        """
        检查用户额度

        Args:
            user_id: 用户ID
            action: 操作类型

        Returns:
            QuotaCheckResult: 检查结果
        """
        usage = self.get_usage(user_id)

        # 无限制用户
        if usage.limit == -1:
            return QuotaCheckResult(
                allowed=True,
                remaining=-1,
                quota_type=usage.quota_type,
                reset_at=usage.reset_at,
                message="Unlimited quota",
            )

        remaining = usage.limit - usage.used

        if remaining > 0:
            return QuotaCheckResult(
                allowed=True,
                remaining=remaining,
                quota_type=usage.quota_type,
                reset_at=usage.reset_at,
                message=f"Quota available: {remaining} remaining",
            )
        return QuotaCheckResult(
            allowed=False,
            remaining=0,
            quota_type=usage.quota_type,
            reset_at=usage.reset_at,
            message=f"Daily limit reached. Resets at {usage.reset_at}",
        )

    def consume_quota(
        self, user_id: str, amount: int = 1, action: QuotaAction = QuotaAction.ANALYZE
    ) -> QuotaCheckResult:
        """
        消耗额度

        Args:
            user_id: 用户ID
            amount: 消耗数量
            action: 操作类型

        Returns:
            QuotaCheckResult: 扣减后的额度状态
        """
        # 先检查
        check_result = self.check_quota(user_id, action)

        if not check_result.allowed:
            logger.warning(f"Quota exceeded for user {user_id}")
            return check_result

        # 扣减额度
        usage = self._usage[user_id]
        usage.used += amount
        usage.last_updated = datetime.now()

        logger.info(
            f"Quota consumed: user={user_id}, amount={amount}, remaining={usage.limit - usage.used}"
        )

        # 返回更新后的状态
        return self.check_quota(user_id, action)

    def get_remaining(self, user_id: str) -> int:
        """
        获取剩余额度

        Args:
            user_id: 用户ID

        Returns:
            int: 剩余次数(-1表示无限制)
        """
        usage = self.get_usage(user_id)

        if usage.limit == -1:
            return -1

        return max(0, usage.limit - usage.used)

    def reset_quota(self, user_id: str) -> None:
        """
        重置用户额度

        Args:
            user_id: 用户ID
        """
        if user_id in self._usage:
            self._usage[user_id].used = 0
            self._usage[user_id].reset_at = self._get_reset_time()
            logger.info(f"Quota reset for user {user_id}")

    def set_quota_type(self, user_id: str, quota_type: QuotaType) -> None:
        """
        设置用户额度类型

        Args:
            user_id: 用户ID
            quota_type: 额度类型
        """
        limit = self._get_limit(quota_type)

        if user_id in self._usage:
            self._usage[user_id].quota_type = quota_type
            self._usage[user_id].limit = limit
        else:
            self._usage[user_id] = QuotaUsage(
                user_id=user_id,
                quota_type=quota_type,
                used=0,
                limit=limit,
                reset_at=self._get_reset_time(),
            )

        logger.info(f"User {user_id} quota type set to {quota_type.value}")

    def get_quota_status(self, user_id: str) -> Dict[str, Any]:
        """
        获取额度状态(API友好格式)

        Args:
            user_id: 用户ID

        Returns:
            Dict: 状态字典
        """
        usage = self.get_usage(user_id)

        return {
            "user_id": user_id,
            "quota_type": usage.quota_type.value,
            "used": usage.used,
            "limit": usage.limit,
            "remaining": self.get_remaining(user_id),
            "reset_at": usage.reset_at.isoformat(),
            "last_updated": usage.last_updated.isoformat(),
        }


# 便捷函数
def create_quota_manager(config: Optional[Dict[str, Any]] = None) -> QuotaManager:
    """创建额度管理器"""
    return QuotaManager(config)


def check_user_quota(user_id: str) -> QuotaCheckResult:
    """检查用户额度便捷函数"""
    manager = QuotaManager()
    return manager.check_quota(user_id)


def consume_user_quota(user_id: str, amount: int = 1) -> QuotaCheckResult:
    """消耗用户额度便捷函数"""
    manager = QuotaManager()
    return manager.consume_quota(user_id, amount)
