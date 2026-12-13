"""
Usage Metering - 使用量计量
==========================

Innora-Sentinel 使用量计量系统

追踪:
- API调用次数
- 扫描次数
- 存储使用
- 带宽使用
"""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional


class MeterType(StrEnum):
    """计量类型"""

    API_CALL = "api_call"
    SCAN = "scan"
    STORAGE_MB = "storage_mb"
    BANDWIDTH_MB = "bandwidth_mb"
    REPORT = "report"


class QuotaExceeded(Exception):
    """配额超限异常"""

    pass


@dataclass
class UsageRecord:
    """使用记录"""

    timestamp: datetime
    meter_type: MeterType
    quantity: float
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class UsageQuota:
    """使用配额"""

    daily_limit: int = -1  # -1 表示无限制
    monthly_limit: int = -1
    reset_at: str = "utc"  # utc, local


class UsageMeter:
    """使用量计量器"""

    def __init__(self, customer_id: str) -> None:
        self.customer_id = customer_id
        self._usage: Dict[str, List[UsageRecord]] = defaultdict(list)
        self._quotas: Dict[MeterType, UsageQuota] = {}

    def set_quota(self, meter_type: MeterType, quota: UsageQuota) -> None:
        """设置配额"""
        self._quotas[meter_type] = quota

    def record_usage(
        self,
        meter_type: MeterType,
        quantity: float = 1.0,
        **metadata: Any,
    ) -> UsageRecord:
        """记录使用量"""
        record = UsageRecord(
            timestamp=datetime.now(UTC),
            meter_type=meter_type,
            quantity=quantity,
            metadata=metadata,
        )
        self._usage[meter_type.value].append(record)
        return record

    def check_quota(self, meter_type: MeterType) -> Dict[str, Any]:
        """检查配额剩余"""
        quota = self._quotas.get(meter_type)
        if not quota:
            return {"unlimited": True}

        today = datetime.now(UTC).date()
        today_usage = sum(
            r.quantity for r in self._usage[meter_type.value] if r.timestamp.date() == today
        )

        remaining = quota.daily_limit - today_usage if quota.daily_limit > 0 else -1

        return {
            "meter_type": meter_type.value,
            "used_today": today_usage,
            "daily_limit": quota.daily_limit,
            "remaining": remaining,
            "limit_reached": remaining <= 0 if remaining >= 0 else False,
        }

    def get_usage_summary(
        self,
        days: int = 30,
    ) -> Dict[str, Any]:
        """获取使用摘要"""
        since = datetime.now(UTC) - timedelta(days=days)

        summary = {}
        for meter_type, records in self._usage.items():
            total = sum(r.quantity for r in records if r.timestamp >= since)
            summary[meter_type] = {
                "total": total,
                "period_days": days,
            }

        return summary


class MultiTenantMetering:
    """多租户计量系统"""

    def __init__(self) -> None:
        self._meters: Dict[str, UsageMeter] = {}

    def get_meter(self, customer_id: str) -> UsageMeter:
        """获取租户计量器"""
        if customer_id not in self._meters:
            self._meters[customer_id] = UsageMeter(customer_id)
        return self._meters[customer_id]

    def record_api_call(
        self,
        customer_id: str,
        endpoint: str,
        **metadata: Any,
    ) -> UsageRecord:
        """记录API调用"""
        meter = self.get_meter(customer_id)
        return meter.record_usage(
            MeterType.API_CALL,
            quantity=1.0,
            endpoint=endpoint,
            **metadata,
        )

    def record_scan(
        self,
        customer_id: str,
        target_type: str,
        file_size_mb: float = 0,
    ) -> UsageRecord:
        """记录扫描"""
        meter = self.get_meter(customer_id)
        record = meter.record_usage(
            MeterType.SCAN,
            quantity=1.0,
            target_type=target_type,
        )

        # 同时记录存储使用
        if file_size_mb > 0:
            meter.record_usage(
                MeterType.STORAGE_MB,
                quantity=file_size_mb,
            )

        return record

    def check_all_quotas(self, customer_id: str) -> Dict[str, Any]:
        """检查所有配额"""
        meter = self.get_meter(customer_id)
        return {meter_type.value: meter.check_quota(meter_type) for meter_type in MeterType}

    def get_billing_info(
        self,
        customer_id: str,
        billing_cycle_days: int = 30,
    ) -> Dict[str, Any]:
        """获取账单信息"""
        meter = self.get_meter(customer_id)
        usage = meter.get_usage_summary(days=billing_cycle_days)

        return {
            "customer_id": customer_id,
            "billing_cycle_days": billing_cycle_days,
            "usage": usage,
            "charges": self._calculate_charges(usage),
        }

    def _calculate_charges(self, usage: Dict[str, Any]) -> Dict[str, float]:
        """计算费用"""
        # 按量计费价格
        prices = {
            "api_call": 0.001,  # $0.001 per call
            "scan": 0.50,  # $0.50 per scan
            "storage_mb": 0.01,  # $0.01 per MB-day
            "bandwidth_mb": 0.05,  # $0.05 per MB
            "report": 0.25,  # $0.25 per report
        }

        charges = {}
        for meter_type, data in usage.items():
            unit_price = prices.get(meter_type, 0)
            charges[meter_type] = data["total"] * unit_price

        charges["total"] = sum(charges.values())
        return charges


# 全局计量系统
_metering: Optional[MultiTenantMetering] = None


def get_metering() -> MultiTenantMetering:
    """获取全局计量系统"""
    global _metering
    if _metering is None:
        _metering = MultiTenantMetering()
    return _metering
