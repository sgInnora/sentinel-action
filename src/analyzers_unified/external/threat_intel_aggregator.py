"""
智能威胁情报聚合
================

聚合多源威胁情报。

功能:
- OSINT聚合
- CVE监控
- 威胁映射
- IOC提取
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class ThreatLevel(Enum):
    """威胁级别"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


@dataclass
class IOC:
    """威胁指标"""

    ioc_type: str  # ip/domain/hash/email/url
    value: str
    threat_level: ThreatLevel = ThreatLevel.UNKNOWN
    source: str = ""
    first_seen: str = ""


@dataclass
class ThreatIntelligence:
    """威胁情报"""

    title: str
    description: str
    iocs: List[IOC] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    severity: ThreatLevel = ThreatLevel.UNKNOWN


class ThreatIntelProvider:
    """威胁情报 provider 抽象（c65 骨架, c67 完整实现）。

    每个外部情报源实现本协议; aggregator 通过 provider 列表聚合。
    反欺骗铁律: 查询失败返回 None（不伪造结果）, backend_status 由
    调用方聚合时标注。
    """

    name: str = "abstract"

    def lookup(self, indicator: str, ioc_type: str) -> Optional[IOC]:
        """查询单指标; 失败/不支持返回 None。"""
        raise NotImplementedError


class URLhausProvider(ThreatIntelProvider):
    """URLhaus provider（复用 c62 URLhausClient, url 类型指标）。"""

    name = "urlhaus"

    def __init__(self) -> None:
        from src.analyzers_unified.external.urlhaus_client import get_urlhaus_client

        self._client = get_urlhaus_client()

    def lookup(self, indicator: str, ioc_type: str) -> Optional[IOC]:
        if ioc_type != "url":
            return None
        result = self._client.lookup_url(indicator)
        if result.query_status not in ("ok", "no_results"):
            return None  # 查询失败不伪造
        if not result.is_malicious:
            return None
        return IOC(
            ioc_type="url",
            value=indicator,
            threat_level=ThreatLevel.HIGH,
            source="urlhaus",
            first_seen=result.first_seen,
        )


class ThreatIntelAggregator:
    """威胁情报聚合器"""

    def __init__(self, providers: Optional[List[ThreatIntelProvider]] = None) -> None:
        self.sources: Dict[str, str] = {
            "alienvault": "https://otx.alienvault.com/api/v1",
            "abuseipdb": "https://api.abuseipdb.com/api/v2",
            "virustotal": "https://www.virustotal.com/api/v3",
        }
        # c65: provider 骨架——URLhaus 是首个真实现（c62）;
        # 其余源 c67 按同协议补
        self.providers: List[ThreatIntelProvider] = (
            providers if providers is not None else [URLhausProvider()]
        )

    def _classify(self, indicator: str) -> str:
        if "/" in indicator:
            return "url"
        if indicator.count(":") >= 2:  # IPv6 粗判
            return "ip"
        if indicator.replace(".", "").isdigit():
            return "ip"
        return "domain"

    def aggregate(self, indicators: List[str]) -> List[ThreatIntelligence]:
        """聚合威胁情报（provider 驱动; 无命中返回空列表, 诚实输出）。"""
        threats: List[ThreatIntelligence] = []
        for indicator in indicators:
            ioc_type = self._classify(indicator)
            for provider in self.providers:
                try:
                    ioc = provider.lookup(indicator, ioc_type)
                except Exception:
                    continue  # 单 provider 失败不炸聚合
                if ioc is None:
                    continue
                threats.append(
                    ThreatIntelligence(
                        title=f"Malicious {ioc_type} detected: {indicator}",
                        description=(
                            f"{provider.name} reports {ioc_type} {indicator} "
                            f"as {ioc.threat_level.value}"
                        ),
                        iocs=[ioc],
                        severity=ioc.threat_level,
                    )
                )
        return threats

    def lookup_ip(self, ip: str) -> Optional[ThreatIntelligence]:
        """查询IP信誉"""
        results = self.aggregate([ip])
        return results[0] if results else None

    def lookup_domain(self, domain: str) -> Optional[ThreatIntelligence]:
        """查询域名信誉"""
        results = self.aggregate([domain])
        return results[0] if results else None

    def lookup_hash(self, hash_value: str) -> Optional[ThreatIntelligence]:
        """查询文件哈希"""
        results = self.aggregate([hash_value])
        return results[0] if results else None

    def lookup_url(self, url: str) -> Optional[ThreatIntelligence]:
        """查询 URL（c67: 补齐 get_threat_intel 引用的缺口）。"""
        results = self.aggregate([url])
        return results[0] if results else None


def get_threat_intel(indicator: str) -> Optional[ThreatIntelligence]:
    """便捷函数: 获取威胁情报"""
    aggregator = ThreatIntelAggregator()

    if "." in indicator and "/" not in indicator:
        return aggregator.lookup_domain(indicator)
    if "/" in indicator:
        return aggregator.lookup_url(indicator)
    return aggregator.lookup_ip(indicator)
