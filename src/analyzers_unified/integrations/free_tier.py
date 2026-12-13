"""
Free Tier Manager — 免费层管理
================================

对标: Snyk Free, Semgrep Free
目标: 提供免费层吸引开发者

功能:
1. 免费层配额管理 (10次扫描/月)
2. 免费层功能限制
3. 升级提示
4. 用量跟踪
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class Tier(StrEnum):
    FREE = "free"
    STARTER = "starter"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"
    SOVEREIGN = "sovereign"


@dataclass
class FreeTierLimits:
    """免费层限制"""

    max_scans_per_month: int = 10
    max_file_size_mb: int = 50
    max_users: int = 1
    api_rate_limit_per_hour: int = 20
    concurrent_scans: int = 1
    formats_allowed: list[str] = field(default_factory=lambda: ["apk", "elf"])
    features_enabled: list[str] = field(
        default_factory=lambda: [
            "basic_static_analysis",
            "basic_vulnerability_scan",
            "sarif_report",
            "html_report",
        ]
    )
    features_disabled: list[str] = field(
        default_factory=lambda: [
            "dynamic_sandbox",
            "ai_vuln_discovery",
            "custom_rules",
            "firmware_analysis",
            "supply_chain_audit",
            "deobfuscation",
            "exploit_verification",
            "attack_chain_detection",
            "multi_model_voting",
            "masvs_compliance_report",
            "sbom_generation",
            "priority_support",
        ]
    )


@dataclass
class UsageRecord:
    """用量记录"""

    tenant_id: str
    scans_this_month: int = 0
    last_scan_at: str = ""
    api_calls_this_hour: int = 0
    hour_reset_at: str = ""
    month_reset_at: str = ""


class FreeTierManager:
    """免费层管理器"""

    FREE_LIMITS = FreeTierLimits()

    def __init__(self) -> None:
        self.usage: dict[str, UsageRecord] = {}

    def get_or_create_usage(self, tenant_id: str) -> UsageRecord:
        if tenant_id not in self.usage:
            now = datetime.now(UTC)
            self.usage[tenant_id] = UsageRecord(
                tenant_id=tenant_id,
                month_reset_at=(now.replace(day=1) + timedelta(days=32)).replace(day=1).isoformat(),
                hour_reset_at=(now + timedelta(hours=1)).isoformat(),
            )
        return self.usage[tenant_id]

    def check_scan_quota(self, tenant_id: str, tier: Tier = Tier.FREE) -> dict:
        """检查扫描配额"""
        if tier != Tier.FREE:
            return {"allowed": True, "reason": "paid_tier_no_limit"}

        usage = self.get_or_create_usage(tenant_id)
        now = datetime.now(UTC)

        # 月重置
        if usage.month_reset_at and datetime.fromisoformat(usage.month_reset_at) < now:
            usage.scans_this_month = 0
            usage.month_reset_at = (
                (now.replace(day=1) + timedelta(days=32)).replace(day=1).isoformat()
            )

        if usage.scans_this_month >= self.FREE_LIMITS.max_scans_per_month:
            return {
                "allowed": False,
                "reason": "monthly_quota_exceeded",
                "used": usage.scans_this_month,
                "limit": self.FREE_LIMITS.max_scans_per_month,
                "upgrade_url": "/pricing",
            }
        return {
            "allowed": True,
            "remaining": self.FREE_LIMITS.max_scans_per_month - usage.scans_this_month,
        }

    def check_api_quota(self, tenant_id: str, tier: Tier = Tier.FREE) -> dict:
        """检查API配额"""
        if tier != Tier.FREE:
            return {"allowed": True, "reason": "paid_tier_no_limit"}

        usage = self.get_or_create_usage(tenant_id)
        now = datetime.now(UTC)

        if usage.hour_reset_at and datetime.fromisoformat(usage.hour_reset_at) < now:
            usage.api_calls_this_hour = 0
            usage.hour_reset_at = (now + timedelta(hours=1)).isoformat()

        if usage.api_calls_this_hour >= self.FREE_LIMITS.api_rate_limit_per_hour:
            return {
                "allowed": False,
                "reason": "hourly_rate_limit_exceeded",
                "used": usage.api_calls_this_hour,
                "limit": self.FREE_LIMITS.api_rate_limit_per_hour,
            }
        return {
            "allowed": True,
            "remaining": self.FREE_LIMITS.api_rate_limit_per_hour - usage.api_calls_this_hour,
        }

    def record_scan(self, tenant_id: str) -> None:
        """记录扫描"""
        usage = self.get_or_create_usage(tenant_id)
        usage.scans_this_month += 1
        usage.last_scan_at = datetime.now(UTC).isoformat()

    def record_api_call(self, tenant_id: str) -> None:
        """记录API调用"""
        usage = self.get_or_create_usage(tenant_id)
        usage.api_calls_this_hour += 1

    def check_feature_access(self, feature: str, tier: Tier = Tier.FREE) -> bool:
        """检查功能访问权限"""
        if tier != Tier.FREE:
            return True
        return feature in self.FREE_LIMITS.features_enabled

    def check_format_access(self, fmt: str, tier: Tier = Tier.FREE) -> bool:
        """检查格式访问权限"""
        if tier != Tier.FREE:
            return True
        return fmt.lower() in self.FREE_LIMITS.formats_allowed

    def get_upgrade_message(self, tenant_id: str, tier: Tier = Tier.FREE) -> str:
        """获取升级提示"""
        if tier != Tier.FREE:
            return ""
        usage = self.get_or_create_usage(tenant_id)
        remaining = self.FREE_LIMITS.max_scans_per_month - usage.scans_this_month
        if remaining <= 2:
            return f"You have {remaining} scans left this month. Upgrade to Starter ($1,800/mo) for 50 scans/month: /pricing"
        return ""

    def get_tier_info(self, tier: Tier = Tier.FREE) -> dict:
        """获取层级信息"""
        if tier != Tier.FREE:
            return {"tier": tier.value, "limits": "custom"}
        return {
            "tier": Tier.FREE.value,
            "price": "$0",
            "limits": {
                "max_scans_per_month": self.FREE_LIMITS.max_scans_per_month,
                "max_file_size_mb": self.FREE_LIMITS.max_file_size_mb,
                "max_users": self.FREE_LIMITS.max_users,
                "api_rate_limit_per_hour": self.FREE_LIMITS.api_rate_limit_per_hour,
                "formats_allowed": self.FREE_LIMITS.formats_allowed,
                "features_enabled": self.FREE_LIMITS.features_enabled,
            },
            "upgrade_url": "/pricing",
        }
