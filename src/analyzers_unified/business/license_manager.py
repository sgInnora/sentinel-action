"""
License Manager - 许可证管理
============================

Innora-Sentinel 许可证系统

支持:
- 许可证生成与验证
- 订阅周期管理
- 功能配额控制
- 使用量计量
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional


class LicenseStatus(StrEnum):
    """许可证状态"""

    ACTIVE = "active"
    EXPIRED = "expired"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class LicenseType(StrEnum):
    """许可证类型"""

    STARTER = "starter"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"
    TRIAL = "trial"


@dataclass
class License:
    """许可证"""

    license_id: str
    customer_id: str
    customer_name: str
    license_type: LicenseType
    status: LicenseStatus
    issued_at: datetime
    expires_at: datetime
    features: List[str] = field(default_factory=list)
    limits: Dict[str, int] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    # 验证密钥
    secret_key: str = ""

    def is_valid(self) -> bool:
        """检查许可证是否有效"""
        if self.status != LicenseStatus.ACTIVE:
            return False
        if datetime.now(UTC) > self.expires_at:
            return False
        return True

    def days_remaining(self) -> int:
        """剩余天数"""
        if not self.is_valid():
            return 0
        delta = self.expires_at - datetime.now(UTC)
        return max(0, delta.days)

    def generate_license_key(self) -> str:
        """生成许可证密钥"""
        data = f"{self.license_id}:{self.customer_id}:{self.expires_at.isoformat()}"
        return hashlib.sha256(data.encode()).hexdigest()[:32]

    def verify(self, license_key: str) -> bool:
        """验证许可证密钥"""
        expected = self.generate_license_key()
        return hmac.compare_digest(license_key, expected)


class LicenseManager:
    """许可证管理器"""

    def __init__(self, master_key: str = "innora-sentinel-2026") -> None:
        self.master_key = master_key
        self._licenses: Dict[str, License] = {}

    def create_license(
        self,
        customer_id: str,
        customer_name: str,
        license_type: LicenseType,
        duration_days: int = 365,
        features: Optional[List[str]] = None,
        limits: Optional[Dict[str, int]] = None,
    ) -> License:
        """创建许可证"""
        license_id = f"LIC-{uuid.uuid4().hex[:12].upper()}"

        # 设置默认功能和限制
        if features is None:
            features = self._get_default_features(license_type)
        if limits is None:
            limits = self._get_default_limits(license_type)

        license_obj = License(
            license_id=license_id,
            customer_id=customer_id,
            customer_name=customer_name,
            license_type=license_type,
            status=LicenseStatus.ACTIVE,
            issued_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=duration_days),
            features=features,
            limits=limits,
        )

        self._licenses[license_id] = license_obj
        return license_obj

    def _get_default_features(self, license_type: LicenseType) -> List[str]:
        """获取默认功能列表"""
        features_map = {
            LicenseType.STARTER: [
                "basic_scan",
                "apk_analysis",
                "elf_analysis",
                "basic_report",
            ],
            LicenseType.PROFESSIONAL: [
                "basic_scan",
                "apk_analysis",
                "elf_analysis",
                "pe_analysis",
                "dynamic_analysis",
                "masvs_report",
                "sbom_generation",
                "api_access",
            ],
            LicenseType.ENTERPRISE: [
                "all_features",
                "unlimited_scans",
                "custom_rules",
                "white_label",
                "soc2_report",
                "priority_support",
            ],
            LicenseType.TRIAL: [
                "basic_scan",
                "apk_analysis",
                "trial_report",
            ],
        }
        return features_map.get(license_type, [])

    def _get_default_limits(self, license_type: LicenseType) -> Dict[str, int]:
        """获取默认限制"""
        limits_map = {
            LicenseType.STARTER: {
                "projects": 5,
                "daily_scans": 10,
                "file_size_mb": 100,
                "team_members": 1,
            },
            LicenseType.PROFESSIONAL: {
                "projects": 100,
                "daily_scans": 100,
                "file_size_mb": 500,
                "team_members": 10,
            },
            LicenseType.ENTERPRISE: {
                "projects": -1,
                "daily_scans": -1,
                "file_size_mb": -1,
                "team_members": -1,
            },
            LicenseType.TRIAL: {
                "projects": 3,
                "daily_scans": 5,
                "file_size_mb": 50,
                "team_members": 1,
            },
        }
        return limits_map.get(license_type, {})

    def verify_license(self, license_id: str, license_key: str) -> Dict[str, Any]:
        """验证许可证"""
        license_obj = self._licenses.get(license_id)

        if not license_obj:
            return {
                "valid": False,
                "error": "License not found",
            }

        if not license_obj.verify(license_key):
            return {
                "valid": False,
                "error": "Invalid license key",
            }

        if not license_obj.is_valid():
            return {
                "valid": False,
                "error": "License expired or suspended",
                "expires_at": license_obj.expires_at.isoformat(),
            }

        return {
            "valid": True,
            "license_id": license_obj.license_id,
            "customer_name": license_obj.customer_name,
            "license_type": license_obj.license_type.value,
            "expires_at": license_obj.expires_at.isoformat(),
            "days_remaining": license_obj.days_remaining(),
            "features": license_obj.features,
            "limits": license_obj.limits,
        }

    def get_license(self, license_id: str) -> Optional[License]:
        """获取许可证"""
        return self._licenses.get(license_id)

    def list_licenses(self, customer_id: Optional[str] = None) -> List[License]:
        """列出许可证"""
        if customer_id:
            return [lic for lic in self._licenses.values() if lic.customer_id == customer_id]
        return list(self._licenses.values())

    def revoke_license(self, license_id: str) -> bool:
        """撤销许可证"""
        license_obj = self._licenses.get(license_id)
        if license_obj:
            license_obj.status = LicenseStatus.REVOKED
            return True
        return False

    def suspend_license(self, license_id: str) -> bool:
        """暂停许可证"""
        license_obj = self._licenses.get(license_id)
        if license_obj:
            license_obj.status = LicenseStatus.SUSPENDED
            return True
        return False

    def export_license(self, license_id: str) -> str:
        """导出许可证数据"""
        license_obj = self._licenses.get(license_id)
        if not license_obj:
            return ""

        data = {
            "license_id": license_obj.license_id,
            "customer_id": license_obj.customer_id,
            "customer_name": license_obj.customer_name,
            "license_type": license_obj.license_type.value,
            "status": license_obj.status.value,
            "issued_at": license_obj.issued_at.isoformat(),
            "expires_at": license_obj.expires_at.isoformat(),
            "features": license_obj.features,
            "limits": license_obj.limits,
            "license_key": license_obj.generate_license_key(),
        }

        # 添加HMAC签名
        json_str = json.dumps(data, sort_keys=True)
        signature = hmac.new(
            self.master_key.encode(),
            json_str.encode(),
            hashlib.sha256,
        ).hexdigest()

        data["signature"] = signature
        return json.dumps(data, indent=2)


# 全局许可证管理器实例
_license_manager: Optional[LicenseManager] = None


def get_license_manager() -> LicenseManager:
    """获取全局许可证管理器"""
    global _license_manager
    if _license_manager is None:
        _license_manager = LicenseManager()
    return _license_manager
