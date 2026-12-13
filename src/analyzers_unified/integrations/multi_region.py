"""
Multi-Region Deployment — 多区域部署配置
==========================================

对标: Snyk多区域, Veracode多区域
目标: 支持多区域部署，数据主权和低延迟
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class Region(StrEnum):
    US_EAST = "us-east-1"
    US_WEST = "us-west-2"
    EU_WEST = "eu-west-1"
    EU_CENTRAL = "eu-central-1"
    AP_SOUTHEAST = "ap-southeast-1"
    AP_NORTHEAST = "ap-northeast-1"
    AP_SOUTH = "ap-south-1"
    ME_CENTRAL = "me-central-1"
    SA_EAST = "sa-east-1"
    CN_NORTH = "cn-north-1"
    GOV_CLOUD = "us-gov-west-1"


class DataSovereignty(StrEnum):
    STANDARD = "standard"
    EU_GDPR = "eu_gdpr"
    CHINA = "china"
    GOV = "gov"
    SOVEREIGN = "sovereign"


@dataclass
class RegionConfig:
    region: Region
    name: str
    api_url: str = ""
    dashboard_url: str = ""
    status: str = "active"
    data_sovereignty: DataSovereignty = DataSovereignty.STANDARD
    latency_ms: int = 0
    capacity: int = 100
    current_load: int = 0
    is_primary: bool = False
    failover_region: str = ""
    compliance_certifications: list[str] = field(default_factory=list)

    @property
    def load_pct(self) -> float:
        return self.current_load / self.capacity * 100 if self.capacity > 0 else 0

    @property
    def is_available(self) -> bool:
        return self.status == "active" and self.current_load < self.capacity


class MultiRegionManager:
    """多区域管理器"""

    def __init__(self) -> None:
        self.regions: dict[str, RegionConfig] = {}

    def add_region(self, config: RegionConfig) -> bool:
        self.regions[config.region.value] = config
        return True

    def get_region(self, region: Region) -> RegionConfig | None:
        return self.regions.get(region.value)

    def list_regions(self, active_only: bool = False) -> list[RegionConfig]:
        regions = list(self.regions.values())
        if active_only:
            regions = [r for r in regions if r.is_available]
        return regions

    def get_primary_region(self) -> RegionConfig | None:
        for r in self.regions.values():
            if r.is_primary:
                return r
        return None

    def set_primary(self, region: Region) -> bool:
        for r in self.regions.values():
            r.is_primary = r.region == region
        return region.value in self.regions

    def get_best_region(
        self, user_location: str = "", sovereignty: DataSovereignty = DataSovereignty.STANDARD
    ) -> RegionConfig | None:
        """获取最佳区域"""
        candidates = [r for r in self.regions.values() if r.is_available]

        if sovereignty != DataSovereignty.STANDARD:
            candidates = [r for r in candidates if r.data_sovereignty == sovereignty]

        if not candidates:
            return None

        # 按负载排序
        candidates.sort(key=lambda r: r.load_pct)
        return candidates[0]

    def get_failover_region(self, region: Region) -> RegionConfig | None:
        """获取故障转移区域"""
        config = self.get_region(region)
        if not config or not config.failover_region:
            return None
        return self.regions.get(config.failover_region)

    def update_load(self, region: Region, load: int) -> bool:
        config = self.get_region(region)
        if not config:
            return False
        config.current_load = load
        return True

    def set_status(self, region: Region, status: str) -> bool:
        config = self.get_region(region)
        if not config:
            return False
        config.status = status
        return True

    def get_region_for_tenant(
        self, tenant_id: str, sovereignty: DataSovereignty = DataSovereignty.STANDARD
    ) -> RegionConfig | None:
        """获取租户适合的区域"""
        return self.get_best_region(sovereignty=sovereignty)

    def check_data_sovereignty(self, region: Region, required: DataSovereignty) -> bool:
        """检查数据主权"""
        config = self.get_region(region)
        if not config:
            return False
        return config.data_sovereignty == required

    def generate_config(self) -> dict:
        """生成配置"""
        return {
            "regions": [
                {
                    "region": r.region.value,
                    "name": r.name,
                    "api_url": r.api_url,
                    "status": r.status,
                    "data_sovereignty": r.data_sovereignty.value,
                    "is_primary": r.is_primary,
                    "failover_region": r.failover_region,
                    "load_pct": round(r.load_pct, 1),
                    "capacity": r.capacity,
                    "compliance": r.compliance_certifications,
                }
                for r in self.regions.values()
            ],
            "primary_region": (
                self.get_primary_region().region.value if self.get_primary_region() else None
            ),
        }

    @classmethod
    def load_default(cls) -> MultiRegionManager:
        """加载默认区域配置"""
        mgr = cls()
        defaults = [
            RegionConfig(
                Region.US_EAST,
                "US East (N. Virginia)",
                "https://api-us-east.innora.ai/v1",
                "https://app-us-east.innora.ai",
                is_primary=True,
                failover_region=Region.US_WEST.value,
                compliance_certifications=["SOC2", "ISO27001"],
            ),
            RegionConfig(
                Region.US_WEST,
                "US West (Oregon)",
                "https://api-us-west.innora.ai/v1",
                "https://app-us-west.innora.ai",
                failover_region=Region.US_EAST.value,
                compliance_certifications=["SOC2", "ISO27001"],
            ),
            RegionConfig(
                Region.EU_WEST,
                "EU West (Ireland)",
                "https://api-eu-west.innora.ai/v1",
                "https://app-eu-west.innora.ai",
                data_sovereignty=DataSovereignty.EU_GDPR,
                failover_region=Region.EU_CENTRAL.value,
                compliance_certifications=["SOC2", "ISO27001", "GDPR"],
            ),
            RegionConfig(
                Region.EU_CENTRAL,
                "EU Central (Frankfurt)",
                "https://api-eu-central.innora.ai/v1",
                "https://app-eu-central.innora.ai",
                data_sovereignty=DataSovereignty.EU_GDPR,
                failover_region=Region.EU_WEST.value,
                compliance_certifications=["SOC2", "ISO27001", "GDPR"],
            ),
            RegionConfig(
                Region.AP_SOUTHEAST,
                "Asia Pacific (Singapore)",
                "https://api-ap-southeast.innora.ai/v1",
                "https://app-ap-southeast.innora.ai",
                failover_region=Region.AP_NORTHEAST.value,
                compliance_certifications=["SOC2", "ISO27001"],
            ),
            RegionConfig(
                Region.AP_NORTHEAST,
                "Asia Pacific (Tokyo)",
                "https://api-ap-northeast.innora.ai/v1",
                "https://app-ap-northeast.innora.ai",
                failover_region=Region.AP_SOUTHEAST.value,
                compliance_certifications=["SOC2", "ISO27001"],
            ),
            RegionConfig(
                Region.CN_NORTH,
                "China (Beijing)",
                "https://api-cn.innora.ai/v1",
                "https://app-cn.innora.ai",
                data_sovereignty=DataSovereignty.CHINA,
                compliance_certifications=["MLPS"],
            ),
            RegionConfig(
                Region.GOV_CLOUD,
                "US GovCloud",
                "https://api-gov.innora.ai/v1",
                "https://app-gov.innora.ai",
                data_sovereignty=DataSovereignty.GOV,
                compliance_certifications=["FedRAMP", "FISMA"],
            ),
        ]
        for r in defaults:
            mgr.add_region(r)
        return mgr
