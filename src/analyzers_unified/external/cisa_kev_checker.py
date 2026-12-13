#!/usr/bin/env python3
"""
CISA Known Exploited Vulnerabilities (KEV) 目录检查器
Innora-Sentinel 漏洞情报集成

功能特性：
- 从 CISA KEV 目录检查 CVE（已知被利用的漏洞）
- 缓存机制（TTL 控制，默认 3600s）
- 异步/同步双 API
- 批量 CVE 检查
- KEV 统计信息查询
- 勒索软件关联检测
- 错误处理：网络超时、API 不可用、无效 CVE 格式

参考来源：
- CISA KEV 数据库 (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
"""

import asyncio
import json
import logging
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


try:
    import httpx

    HTTPX_AVAILABLE = True
except ImportError:
    HTTPX_AVAILABLE = False
    logging.warning("httpx 未安装，KEV 检查器功能受限")

from src.core.exceptions import AnalysisError
from src.core.logging import get_logger


logger = get_logger(__name__)

# CISA KEV API 端点
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KEVStatus(Enum):
    """KEV 检查状态"""

    IN_KEV_CATALOG = "in_kev_catalog"
    NOT_IN_KEV_CATALOG = "not_in_kev_catalog"
    INVALID_CVE_FORMAT = "invalid_cve_format"
    API_UNAVAILABLE = "api_unavailable"
    UNKNOWN = "unknown"


@dataclass
class KEVEntry:
    """CISA KEV 条目数据模型"""

    cve_id: str  # CVE-YYYY-XXXXX
    vendor: str  # 厂商名称
    product: str  # 产品名称
    vulnerability_name: str  # 漏洞名称
    date_added: str  # 添加到 KEV 目录的日期 (YYYY-MM-DD)
    due_date: Optional[str]  # 修复期限 (YYYY-MM-DD)
    known_ransomware: bool  # 是否已知被勒索软件利用
    short_description: str = ""  # 漏洞简短描述
    notes: str = ""  # 备注

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)


@dataclass
class KEVCheckResult:
    """KEV 检查结果"""

    cve_id: str
    status: KEVStatus
    kev_entry: Optional[KEVEntry] = None
    error_message: str = ""
    timestamp: datetime = field(default_factory=datetime.utcnow)
    cached: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "cve_id": self.cve_id,
            "status": self.status.value,
            "kev_entry": self.kev_entry.to_dict() if self.kev_entry else None,
            "error_message": self.error_message,
            "timestamp": self.timestamp.isoformat(),
            "cached": self.cached,
        }


@dataclass
class KEVStats:
    """KEV 统计信息"""

    total_entries: int = 0
    ransomware_entries: int = 0
    last_updated: Optional[datetime] = None
    vendor_distribution: Dict[str, int] = field(default_factory=dict)
    top_products: List[Tuple[str, int]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "total_entries": self.total_entries,
            "ransomware_entries": self.ransomware_entries,
            "last_updated": self.last_updated.isoformat() if self.last_updated else None,
            "vendor_distribution": self.vendor_distribution,
            "top_products": self.top_products,
        }


class CISAKEVChecker:
    """CISA Known Exploited Vulnerabilities 检查器"""

    VALID_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

    def __init__(self, cache_ttl: int = 3600, timeout: int = 30) -> None:
        """
        初始化 CISA KEV 检查器

        Args:
            cache_ttl: 缓存过期时间（秒），默认 3600s
            timeout: HTTP 请求超时时间（秒），默认 30s
        """
        if not HTTPX_AVAILABLE:
            raise ImportError("httpx 库未安装。请运行: pip install httpx")

        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self._cache: Dict[str, Tuple[KEVCheckResult, float]] = {}
        self._kev_catalog: Optional[List[Dict[str, Any]]] = None
        self._catalog_timestamp: Optional[float] = None
        self._kev_index: Dict[str, Dict[str, Any]] = {}

    def _is_valid_cve(self, cve_id: str) -> bool:
        """
        验证 CVE ID 格式

        Args:
            cve_id: CVE ID 字符串

        Returns:
            bool: 是否是有效的 CVE 格式
        """
        return bool(self.VALID_CVE_PATTERN.match(cve_id.upper()))

    def _is_cache_valid(self, timestamp: float) -> bool:
        """
        检查缓存是否有效

        Args:
            timestamp: 缓存创建时间戳

        Returns:
            bool: 缓存是否仍然有效
        """
        return (time.time() - timestamp) < self.cache_ttl

    def _parse_kev_entry(self, entry: Dict[str, Any]) -> KEVEntry:
        """
        解析单个 KEV 条目

        Args:
            entry: 原始 KEV 条目字典

        Returns:
            KEVEntry: 解析后的 KEV 条目

        Raises:
            ValueError: 如果条目格式不正确
        """
        required_fields = ["cveID", "vendor", "product"]
        for field in required_fields:
            if field not in entry:
                raise ValueError(f"Missing required field: {field}")

        return KEVEntry(
            cve_id=entry["cveID"].upper(),
            vendor=entry.get("vendor", ""),
            product=entry.get("product", ""),
            vulnerability_name=entry.get("vulnerabilityName", ""),
            date_added=entry.get("dateAdded", ""),
            due_date=entry.get("dueDate"),
            known_ransomware=entry.get("knownRansomwareCampaignUse", False),
            short_description=entry.get("shortDescription", ""),
            notes=entry.get("notes", ""),
        )

    def _fetch_kev_catalog(self) -> List[Dict[str, Any]]:
        """
        获取 CISA KEV 目录（带缓存）

        Returns:
            List[Dict]: KEV 条目列表

        Raises:
            AnalysisError: 如果无法获取目录
        """
        # 检查缓存
        if (
            self._kev_catalog is not None
            and self._catalog_timestamp is not None
            and self._is_cache_valid(self._catalog_timestamp)
        ):
            logger.debug("Using cached KEV catalog")
            return self._kev_catalog

        # 从 API 获取
        try:
            logger.info(f"Fetching KEV catalog from {CISA_KEV_URL}")
            response = httpx.get(
                CISA_KEV_URL,
                timeout=self.timeout,
                follow_redirects=True,
            )
            response.raise_for_status()

            data = response.json()
            self._kev_catalog = data.get("vulnerabilities", [])
            self._catalog_timestamp = time.time()

            # 构建快速查询索引
            self._kev_index = {
                entry["cveID"].upper(): entry for entry in self._kev_catalog if "cveID" in entry
            }

            logger.info(f"Successfully fetched {len(self._kev_catalog)} KEV entries")
            return self._kev_catalog

        except httpx.TimeoutException as e:
            raise AnalysisError(f"Timeout connecting to CISA KEV API: {e!s}") from e
        except httpx.HTTPError as e:
            raise AnalysisError(f"HTTP error connecting to CISA KEV API: {e!s}") from e
        except json.JSONDecodeError as e:
            raise AnalysisError(f"Failed to parse KEV API response: {e!s}") from e

    async def _fetch_kev_catalog_async(self) -> List[Dict[str, Any]]:
        """
        异步获取 CISA KEV 目录

        Returns:
            List[Dict]: KEV 条目列表
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._fetch_kev_catalog)

    def check_cve(self, cve_id: str) -> KEVCheckResult:
        """
        检查单个 CVE 是否在 KEV 列表中

        Args:
            cve_id: CVE ID（如 'CVE-2024-1234'）

        Returns:
            KEVCheckResult: 检查结果
        """
        cve_id_upper = cve_id.upper()

        # 检查格式
        if not self._is_valid_cve(cve_id_upper):
            return KEVCheckResult(
                cve_id=cve_id_upper,
                status=KEVStatus.INVALID_CVE_FORMAT,
                error_message="Invalid CVE format. Expected CVE-YYYY-XXXXX",
            )

        # 检查本地缓存
        if cve_id_upper in self._cache:
            result, timestamp = self._cache[cve_id_upper]
            if self._is_cache_valid(timestamp):
                result_copy = KEVCheckResult(
                    cve_id=result.cve_id,
                    status=result.status,
                    kev_entry=result.kev_entry,
                    error_message=result.error_message,
                    cached=True,
                )
                return result_copy

        # 尝试获取 KEV 目录
        try:
            catalog = self._fetch_kev_catalog()
        except AnalysisError as e:
            logger.error(f"Failed to fetch KEV catalog: {e!s}")
            return KEVCheckResult(
                cve_id=cve_id_upper,
                status=KEVStatus.API_UNAVAILABLE,
                error_message=str(e),
            )

        # 在目录中查找
        if cve_id_upper in self._kev_index:
            entry_dict = self._kev_index[cve_id_upper]
            try:
                kev_entry = self._parse_kev_entry(entry_dict)
                result = KEVCheckResult(
                    cve_id=cve_id_upper,
                    status=KEVStatus.IN_KEV_CATALOG,
                    kev_entry=kev_entry,
                )
            except ValueError as e:
                logger.error(f"Failed to parse KEV entry: {e!s}")
                result = KEVCheckResult(
                    cve_id=cve_id_upper,
                    status=KEVStatus.UNKNOWN,
                    error_message=str(e),
                )
        else:
            result = KEVCheckResult(
                cve_id=cve_id_upper,
                status=KEVStatus.NOT_IN_KEV_CATALOG,
            )

        # 缓存结果
        self._cache[cve_id_upper] = (result, time.time())

        return result

    def check_cves(self, cve_ids: List[str]) -> List[KEVCheckResult]:
        """
        批量检查多个 CVE

        Args:
            cve_ids: CVE ID 列表

        Returns:
            List[KEVCheckResult]: 检查结果列表
        """
        results = []
        for cve_id in cve_ids:
            result = self.check_cve(cve_id)
            results.append(result)
        return results

    async def check_cve_async(self, cve_id: str) -> KEVCheckResult:
        """
        异步检查单个 CVE

        Args:
            cve_id: CVE ID

        Returns:
            KEVCheckResult: 检查结果
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self.check_cve, cve_id)

    async def check_cves_async(self, cve_ids: List[str]) -> List[KEVCheckResult]:
        """
        异步批量检查 CVE

        Args:
            cve_ids: CVE ID 列表

        Returns:
            List[KEVCheckResult]: 检查结果列表
        """
        tasks = [self.check_cve_async(cve_id) for cve_id in cve_ids]
        return await asyncio.gather(*tasks)

    def get_kev_stats(self) -> KEVStats:
        """
        获取 KEV 统计信息

        Returns:
            KEVStats: KEV 统计信息

        Raises:
            AnalysisError: 如果无法获取目录
        """
        catalog = self._fetch_kev_catalog()

        stats = KEVStats(
            total_entries=len(catalog),
            ransomware_entries=sum(
                1 for entry in catalog if entry.get("knownRansomwareCampaignUse", False)
            ),
            last_updated=datetime.fromtimestamp(self._catalog_timestamp or time.time(), tz=UTC),
        )

        # 统计厂商分布
        vendor_dist: Dict[str, int] = {}
        product_count: Dict[str, int] = {}

        for entry in catalog:
            vendor = entry.get("vendor", "Unknown")
            vendor_dist[vendor] = vendor_dist.get(vendor, 0) + 1

            product = entry.get("product", "Unknown")
            product_count[product] = product_count.get(product, 0) + 1

        stats.vendor_distribution = vendor_dist

        # 获取前 10 的产品
        top_products = sorted(
            product_count.items(),
            key=lambda x: x[1],
            reverse=True,
        )[:10]
        stats.top_products = top_products

        return stats

    def clear_cache(self) -> None:
        """清除所有缓存"""
        self._cache.clear()
        self._kev_catalog = None
        self._catalog_timestamp = None
        self._kev_index.clear()
        logger.info("KEV checker cache cleared")

    def get_cache_info(self) -> Dict[str, Any]:
        """
        获取缓存信息

        Returns:
            Dict: 缓存统计信息
        """
        return {
            "cached_cves": len(self._cache),
            "catalog_cached": self._kev_catalog is not None,
            "catalog_entries": len(self._kev_catalog or []),
            "cache_ttl": self.cache_ttl,
        }
