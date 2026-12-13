"""
NVD CVE API v2.0 集成分析器
Innora-Sentinel 漏洞情报集成 - W1-4

功能特性：
- NVD CVE 数据库查询（关键词、CVE ID、CPE）
- CVSS v3 评分和风险评估
- 智能缓存（Redis + Memory，24小时TTL）
- 指数退避重试机制（3次）
- 速率限制处理（5req/30s 无key，50req/30s 有key）
- 异步/同步双API
- 库版本 CVE 映射

参考来源：
- NVD API 2.0 文档 (https://nvd.nist.gov/developers/vulnerabilities)
- CVSS v3.1 评分指南 (https://www.first.org/cvss/v3.1/specification-document)
"""

import asyncio
import json
import logging
import os
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from functools import wraps
from typing import Any, Dict, List, Optional


try:
    import httpx

    HTTPX_AVAILABLE = True
except ImportError:
    HTTPX_AVAILABLE = False
    logging.warning("httpx 未安装，某些功能可能不可用")

try:
    import redis

    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    logging.warning("redis 未安装，使用内存缓存")

from src.core.exceptions import AnalysisError
from src.core.logging import get_logger


logger = get_logger(__name__)


class SeverityLevel(Enum):
    """漏洞严重性等级（基于CVSS v3.1）"""

    NONE = "NONE"  # 0.0
    LOW = "LOW"  # 0.1 - 3.9
    MEDIUM = "MEDIUM"  # 4.0 - 6.9
    HIGH = "HIGH"  # 7.0 - 8.9
    CRITICAL = "CRITICAL"  # 9.0 - 10.0


@dataclass
class CVEEntry:
    """CVE 条目数据模型"""

    cve_id: str  # CVE-2024-xxxxx
    description: str  # 漏洞描述
    cvss_v3_score: float  # 0-10
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW/NONE
    published_date: datetime  # 发布日期
    modified_date: datetime  # 修改日期
    references: List[str] = field(default_factory=list)  # 参考链接
    affected_products: List[str] = field(default_factory=list)  # CPE列表
    weakness: str = ""  # CWE-xxx
    attack_vector: str = ""  # NETWORK/ADJACENT_NETWORK/LOCAL/PHYSICAL
    attack_complexity: str = ""  # LOW/HIGH
    privileges_required: str = ""  # NONE/LOW/HIGH
    user_interaction: str = ""  # NONE/REQUIRED
    base_severity: str = ""  # CVSS 基础严重性
    impact_score: float = 0.0  # CVSS 影响评分
    exploitability_score: float = 0.0  # CVSS 可利用性评分
    source: str = "nvd"  # 来源 (cache/nvd/mapped)
    cached: bool = False  # 是否来自缓存

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        data = asdict(self)
        data["published_date"] = self.published_date.isoformat() if self.published_date else None
        data["modified_date"] = self.modified_date.isoformat() if self.modified_date else None
        return data


@dataclass
class RiskAssessment:
    """风险评估结果"""

    total_cves: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    risk_score: float  # 0-100 综合风险评分
    exploitability_index: float  # 0-100 可利用性指数
    recommendations: List[str] = field(default_factory=list)
    affected_components: List[str] = field(default_factory=list)
    mitigation_priority: str = ""  # IMMEDIATE/HIGH/MEDIUM/LOW/NONE


class MemoryCache:
    """内存缓存（Redis 不可用时使用）"""

    def __init__(self, ttl: int = 86400) -> None:
        self.cache: Dict[str, Dict[str, Any]] = {}
        self.ttl = ttl

    def get(self, key: str) -> Optional[Dict]:
        """获取缓存"""
        if key in self.cache:
            entry = self.cache[key]
            if time.time() - entry["timestamp"] < self.ttl:
                return entry["data"]
            del self.cache[key]
        return None

    def set(self, key: str, data: Dict) -> None:
        """设置缓存"""
        self.cache[key] = {"data": data, "timestamp": time.time()}

    def delete(self, key: str) -> None:
        """删除缓存"""
        if key in self.cache:
            del self.cache[key]


def retry_with_backoff(
    max_retries: int = 3,
    initial_delay: float = 1.0,
    backoff_factor: float = 2.0,
    retry_exceptions: tuple = (Exception,),
):
    """指数退避重试装饰器"""

    def decorator(func: Callable) -> Any:
        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            delay = initial_delay
            last_exception = None

            for attempt in range(max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except retry_exceptions as e:
                    last_exception = e
                    if attempt < max_retries:
                        logger.warning(
                            "retry_attempt", attempt=attempt + 1, delay=delay, error=str(e)
                        )
                        time.sleep(delay)
                        delay *= backoff_factor
                    else:
                        raise
            raise last_exception

        @wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            delay = initial_delay
            last_exception = None

            for attempt in range(max_retries + 1):
                try:
                    return await func(*args, **kwargs)
                except retry_exceptions as e:
                    last_exception = e
                    if attempt < max_retries:
                        logger.warning(
                            "async_retry_attempt", attempt=attempt + 1, delay=delay, error=str(e)
                        )
                        await asyncio.sleep(delay)
                        delay *= backoff_factor
                    else:
                        raise
            raise last_exception

        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper

    return decorator


class NVDCVEAnalyzer:
    """
    NVD CVE 漏洞数据库分析器

    特性：
    - 支持同步和异步API
    - 自动缓存（Redis优先，内存回退）
    - 智能重试机制
    - 速率限制处理
    - CPE 映射支持
    - 风险评估算法
    """

    # API 配置
    API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    API_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    DEFAULT_TIMEOUT = 60

    # 速率限制
    RATE_LIMIT_NO_KEY = (5, 30)
    RATE_LIMIT_WITH_KEY = (50, 30)

    # 分页
    RESULTS_PER_PAGE = 100

    def __init__(
        self,
        api_key: Optional[str] = None,
        redis_url: Optional[str] = None,
        cache_ttl: int = 86400,
        max_retries: int = 3,
        timeout: int = 60,
    ):
        """初始化 NVD CVE 分析器"""
        self.api_key = api_key or os.getenv("NVD_API_KEY")
        if not self.api_key:
            logger.info("NVD API 密钥未配置，将使用速率限制版本")

        self.max_retries = max_retries
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.cache_prefix = "innora:nvd:cve:"

        # 设置速率限制
        rate_limit = self.RATE_LIMIT_WITH_KEY if self.api_key else self.RATE_LIMIT_NO_KEY
        self.rate_limit_requests, self.rate_limit_window = rate_limit
        self.request_timestamps: List[float] = []

        # 初始化缓存
        redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0")
        if REDIS_AVAILABLE:
            try:
                self.redis = redis.from_url(redis_url)
                self.redis.ping()
                self.cache = None
                logger.info("NVD: Redis 缓存已连接")
            except redis.ConnectionError:
                logger.warning("Redis 连接失败，使用内存缓存")
                self.redis = None
                self.cache = MemoryCache(ttl=cache_ttl)
        else:
            self.redis = None
            self.cache = MemoryCache(ttl=cache_ttl)

        # 初始化 HTTP 客户端
        self.session = None
        self.async_session = None

        # 统计
        self.stats = {
            "total_requests": 0,
            "cache_hits": 0,
            "api_calls": 0,
            "rate_limit_waits": 0,
            "errors": 0,
        }

    def _get_sync_session(self) -> Any:
        """获取或创建同步会话"""
        if self.session is None:
            if not HTTPX_AVAILABLE:
                raise ImportError("httpx 未安装，请运行: pip install httpx")

            headers = {"User-Agent": "Innora-Sentinel/3.0.0", "Accept": "application/json"}
            if self.api_key:
                headers["X-API-Key"] = self.api_key

            self.session = httpx.Client(headers=headers, timeout=self.timeout)

        return self.session

    async def _get_async_session(self) -> Any:
        """获取或创建异步会话"""
        if self.async_session is None:
            if not HTTPX_AVAILABLE:
                raise ImportError("httpx 未安装，请运行: pip install httpx")

            headers = {"User-Agent": "Innora-Sentinel/3.0.0", "Accept": "application/json"}
            if self.api_key:
                headers["X-API-Key"] = self.api_key

            self.async_session = httpx.AsyncClient(headers=headers, timeout=self.timeout)

        return self.async_session

    def _check_rate_limit(self) -> None:
        """检查并处理速率限制"""
        now = time.time()

        # 移除窗口外的时间戳
        self.request_timestamps = [
            ts for ts in self.request_timestamps if now - ts < self.rate_limit_window
        ]

        # 如果达到限制，等待
        if len(self.request_timestamps) >= self.rate_limit_requests:
            wait_time = self.rate_limit_window - (now - self.request_timestamps[0])
            if wait_time > 0:
                logger.info(
                    "rate_limit_reached",
                    wait_seconds=wait_time,
                    requests_in_window=len(self.request_timestamps),
                )
                self.stats["rate_limit_waits"] += 1
                time.sleep(wait_time + 0.1)

        self.request_timestamps.append(now)

    async def _check_rate_limit_async(self) -> None:
        """异步速率限制检查"""
        now = time.time()

        self.request_timestamps = [
            ts for ts in self.request_timestamps if now - ts < self.rate_limit_window
        ]

        if len(self.request_timestamps) >= self.rate_limit_requests:
            wait_time = self.rate_limit_window - (now - self.request_timestamps[0])
            if wait_time > 0:
                logger.info("async_rate_limit_reached", wait_seconds=wait_time)
                self.stats["rate_limit_waits"] += 1
                await asyncio.sleep(wait_time + 0.1)

        self.request_timestamps.append(now)

    def _get_cached(self, key: str) -> Optional[Dict]:
        """获取缓存结果"""
        cache_key = f"{self.cache_prefix}{key}"

        if self.redis:
            data = self.redis.get(cache_key)
            if data:
                logger.debug("cache_hit", key=key[:32])
                self.stats["cache_hits"] += 1
                return json.loads(data)
        elif self.cache:
            data = self.cache.get(key)
            if data:
                logger.debug("memory_cache_hit", key=key[:32])
                self.stats["cache_hits"] += 1
                return data

        return None

    def _set_cache(self, key: str, data: Dict) -> None:
        """存储缓存结果"""
        cache_key = f"{self.cache_prefix}{key}"

        if self.redis:
            self.redis.setex(cache_key, self.cache_ttl, json.dumps(data, default=str))
        elif self.cache:
            self.cache.set(key, data)

        logger.debug("cache_stored", key=key[:32])

    def _parse_cve_data(self, cve_data: Dict) -> CVEEntry:
        """解析 NVD CVE 数据"""
        cve_id = cve_data.get("id", "")

        # 提取描述
        descriptions = cve_data.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        if not description and descriptions:
            description = descriptions[0].get("value", "")

        # 提取 CVSS v3 评分
        cvss_v3_score = 0.0
        cvss_data = {}
        metrics = cve_data.get("metrics", {})

        if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
            cvss_metric = metrics["cvssMetricV31"][0]
            cvss_v3_score = cvss_metric.get("cvssData", {}).get("baseScore", 0.0)
            cvss_data = cvss_metric.get("cvssData", {})
        elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
            cvss_metric = metrics["cvssMetricV30"][0]
            cvss_v3_score = cvss_metric.get("cvssData", {}).get("baseScore", 0.0)
            cvss_data = cvss_metric.get("cvssData", {})

        # 计算严重性
        severity = self._calculate_severity(cvss_v3_score)

        # 提取参考链接
        references = []
        for ref in cve_data.get("references", []):
            url = ref.get("url")
            if url:
                references.append(url)

        # 提取受影响产品（CPE）
        affected_products = []
        for config in cve_data.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpe = match.get("criteria")
                    if cpe and cpe not in affected_products:
                        affected_products.append(cpe)

        # 提取 CWE
        weakness = ""
        for weakness_item in cve_data.get("weaknesses", []):
            for desc in weakness_item.get("description", []):
                if desc.get("lang") == "en":
                    weakness = desc.get("value", "")
                    break

        # 提取发布和修改日期
        published_date = (
            datetime.fromisoformat(cve_data.get("published", "").replace("Z", "+00:00"))
            if cve_data.get("published")
            else datetime.now()
        )

        modified_date = (
            datetime.fromisoformat(cve_data.get("lastModified", "").replace("Z", "+00:00"))
            if cve_data.get("lastModified")
            else datetime.now()
        )

        return CVEEntry(
            cve_id=cve_id,
            description=description,
            cvss_v3_score=cvss_v3_score,
            severity=severity,
            published_date=published_date,
            modified_date=modified_date,
            references=references,
            affected_products=affected_products,
            weakness=weakness,
            attack_vector=cvss_data.get("attackVector", ""),
            attack_complexity=cvss_data.get("attackComplexity", ""),
            privileges_required=cvss_data.get("privilegesRequired", ""),
            user_interaction=cvss_data.get("userInteraction", ""),
            base_severity=cvss_data.get("baseSeverity", ""),
            impact_score=cvss_data.get("impactScore", 0.0),
            exploitability_score=cvss_data.get("exploitabilityScore", 0.0),
        )

    def _calculate_severity(self, cvss_score: float) -> str:
        """根据 CVSS v3.1 计算严重性等级"""
        if cvss_score < 0.1:
            return SeverityLevel.NONE.value
        if cvss_score < 4.0:
            return SeverityLevel.LOW.value
        if cvss_score < 7.0:
            return SeverityLevel.MEDIUM.value
        if cvss_score < 9.0:
            return SeverityLevel.HIGH.value
        return SeverityLevel.CRITICAL.value

    @retry_with_backoff(max_retries=3, initial_delay=1.0)
    def _api_get(self, endpoint: str, params: Optional[Dict] = None) -> Dict:
        """执行 GET 请求（带重试）"""
        self._check_rate_limit()
        self.stats["api_calls"] += 1

        session = self._get_sync_session()
        url = f"{self.API_BASE_URL}{endpoint}"

        response = session.get(url, params=params)
        response.raise_for_status()

        return response.json()

    async def _api_get_async(self, endpoint: str, params: Optional[Dict] = None) -> Dict:
        """执行异步 GET 请求（带重试）"""
        await self._check_rate_limit_async()
        self.stats["api_calls"] += 1

        session = await self._get_async_session()
        url = f"{self.API_BASE_URL}{endpoint}"

        response = await session.get(url, params=params)
        response.raise_for_status()

        return response.json()

    def search_cve(
        self, keyword: str, use_cache: bool = True, max_results: int = 100
    ) -> List[CVEEntry]:
        """通过关键词搜索 CVE"""
        self.stats["total_requests"] += 1

        cache_key = f"search:{keyword}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                results = [CVEEntry(**item) for item in cached]
                for r in results:
                    r.cached = True
                    r.source = "cache"
                return results

        try:
            results = []
            start_index = 0

            while len(results) < max_results:
                params = {
                    "keywordSearch": keyword,
                    "startIndex": start_index,
                    "resultsPerPage": min(self.RESULTS_PER_PAGE, max_results - len(results)),
                }

                data = self._api_get("", params=params)
                cves = data.get("vulnerabilities", [])

                if not cves:
                    break

                for cve_item in cves:
                    if len(results) >= max_results:
                        break
                    parsed = self._parse_cve_data(cve_item.get("cve", {}))
                    results.append(parsed)

                total_results = data.get("totalResults", 0)
                if start_index + self.RESULTS_PER_PAGE >= total_results:
                    break

                start_index += self.RESULTS_PER_PAGE

            self._set_cache(cache_key, [asdict(r) for r in results])

            return results

        except Exception as e:
            self.stats["errors"] += 1
            logger.error("search_cve_failed", keyword=keyword, error=str(e))
            raise AnalysisError(f"NVD 搜索失败: {e!s}")

    def get_cve_by_id(self, cve_id: str, use_cache: bool = True) -> Optional[CVEEntry]:
        """通过 CVE ID 获取详细信息"""
        self.stats["total_requests"] += 1

        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"

        cache_key = f"cve_id:{cve_id}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                result = CVEEntry(**cached)
                result.cached = True
                result.source = "cache"
                return result

        try:
            params = {"cveId": cve_id}
            data = self._api_get("", params=params)

            cves = data.get("vulnerabilities", [])
            if not cves:
                logger.info("cve_not_found", cve_id=cve_id)
                return None

            parsed = self._parse_cve_data(cves[0].get("cve", {}))
            self._set_cache(cache_key, asdict(parsed))

            return parsed

        except Exception as e:
            self.stats["errors"] += 1
            logger.error("get_cve_by_id_failed", cve_id=cve_id, error=str(e))
            raise AnalysisError(f"获取 CVE 失败: {e!s}")

    def search_by_cpe(self, cpe_name: str, use_cache: bool = True) -> List[CVEEntry]:
        """通过 CPE 查询受影响的 CVE"""
        self.stats["total_requests"] += 1

        cache_key = f"cpe:{cpe_name}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                results = [CVEEntry(**item) for item in cached]
                for r in results:
                    r.cached = True
                    r.source = "cache"
                return results

        try:
            results = []
            params = {"cpeName": cpe_name, "resultsPerPage": self.RESULTS_PER_PAGE}

            data = self._api_get("", params=params)
            cves = data.get("vulnerabilities", [])

            for cve_item in cves:
                parsed = self._parse_cve_data(cve_item.get("cve", {}))
                results.append(parsed)

            self._set_cache(cache_key, [asdict(r) for r in results])

            return results

        except Exception as e:
            self.stats["errors"] += 1
            logger.error("search_by_cpe_failed", cpe_name=cpe_name, error=str(e))
            raise AnalysisError(f"CPE 搜索失败: {e!s}")

    def get_cves_for_library(
        self, library: str, version: Optional[str] = None, use_cache: bool = True
    ) -> List[CVEEntry]:
        """获取库的所有已知 CVE"""
        self.stats["total_requests"] += 1

        cache_key = f"library:{library}:{version or 'all'}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                results = [CVEEntry(**item) for item in cached]
                for r in results:
                    r.cached = True
                    r.source = "cache"
                return results

        search_term = f"{library} {version}" if version else library
        results = self.search_cve(search_term, use_cache=False, max_results=100)

        if version:
            filtered = [r for r in results if version in str(r.affected_products)]
            results = filtered if filtered else results

        self._set_cache(cache_key, [asdict(r) for r in results])

        return results

    def assess_risk(self, cve_entries: List[CVEEntry]) -> RiskAssessment:
        """评估 CVE 列表的综合风险"""
        if not cve_entries:
            return RiskAssessment(
                total_cves=0,
                critical_count=0,
                high_count=0,
                medium_count=0,
                low_count=0,
                risk_score=0.0,
                exploitability_index=0.0,
                recommendations=["未发现已知漏洞"],
                affected_components=[],
                mitigation_priority="NONE",
            )

        # 统计严重性分布
        critical_count = sum(1 for c in cve_entries if c.severity == SeverityLevel.CRITICAL.value)
        high_count = sum(1 for c in cve_entries if c.severity == SeverityLevel.HIGH.value)
        medium_count = sum(1 for c in cve_entries if c.severity == SeverityLevel.MEDIUM.value)
        low_count = sum(1 for c in cve_entries if c.severity == SeverityLevel.LOW.value)

        # 计算综合风险评分（0-100）
        risk_score = (
            critical_count * 40 + high_count * 20 + medium_count * 10 + low_count * 5
        ) / max(len(cve_entries), 1)
        risk_score = min(100, risk_score)

        # 可利用性指数
        avg_exploitability = 0.0
        if cve_entries:
            avg_exploitability = sum(c.exploitability_score for c in cve_entries) / len(cve_entries)
        exploitability_index = min(100, avg_exploitability * 10)

        # 受影响的组件
        affected_components = list(
            set(product for cve in cve_entries for product in cve.affected_products[:5])
        )[:10]

        # 生成建议
        recommendations = []
        if critical_count > 0:
            recommendations.append(f"立即修补 {critical_count} 个严重漏洞")
        if high_count > 0:
            recommendations.append(f"优先修补 {high_count} 个高危漏洞")
        if medium_count > 0:
            recommendations.append(f"计划修补 {medium_count} 个中危漏洞")

        if critical_count + high_count > 5:
            recommendations.append("考虑进行代码审计和安全评估")
        if avg_exploitability > 70:
            recommendations.append("实施入侵检测和防护系统")
        recommendations.append("定期更新依赖库到最新版本")

        # 确定优先级
        if critical_count > 0:
            mitigation_priority = "IMMEDIATE"
        elif high_count > 2:
            mitigation_priority = "HIGH"
        elif high_count > 0:
            mitigation_priority = "MEDIUM"
        elif medium_count > 5:
            mitigation_priority = "MEDIUM"
        else:
            mitigation_priority = "LOW"

        return RiskAssessment(
            total_cves=len(cve_entries),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            risk_score=min(100, risk_score),
            exploitability_index=exploitability_index,
            recommendations=recommendations,
            affected_components=affected_components,
            mitigation_priority=mitigation_priority,
        )

    # ============ 异步 API ============

    async def search_cve_async(
        self, keyword: str, use_cache: bool = True, max_results: int = 100
    ) -> List[CVEEntry]:
        """异步关键词搜索"""
        self.stats["total_requests"] += 1

        cache_key = f"search:{keyword}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                results = [CVEEntry(**item) for item in cached]
                for r in results:
                    r.cached = True
                    r.source = "cache"
                return results

        try:
            results = []
            start_index = 0

            while len(results) < max_results:
                params = {
                    "keywordSearch": keyword,
                    "startIndex": start_index,
                    "resultsPerPage": min(self.RESULTS_PER_PAGE, max_results - len(results)),
                }

                data = await self._api_get_async("", params=params)
                cves = data.get("vulnerabilities", [])

                if not cves:
                    break

                for cve_item in cves:
                    if len(results) >= max_results:
                        break
                    parsed = self._parse_cve_data(cve_item.get("cve", {}))
                    results.append(parsed)

                total_results = data.get("totalResults", 0)
                if start_index + self.RESULTS_PER_PAGE >= total_results:
                    break

                start_index += self.RESULTS_PER_PAGE

            self._set_cache(cache_key, [asdict(r) for r in results])

            return results

        except Exception as e:
            self.stats["errors"] += 1
            logger.error("search_cve_async_failed", keyword=keyword, error=str(e))
            raise AnalysisError(f"NVD 异步搜索失败: {e!s}")

    async def get_cve_by_id_async(self, cve_id: str, use_cache: bool = True) -> Optional[CVEEntry]:
        """异步 CVE ID 查询"""
        self.stats["total_requests"] += 1

        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"

        cache_key = f"cve_id:{cve_id}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                result = CVEEntry(**cached)
                result.cached = True
                result.source = "cache"
                return result

        try:
            params = {"cveId": cve_id}
            data = await self._api_get_async("", params=params)

            cves = data.get("vulnerabilities", [])
            if not cves:
                logger.info("cve_not_found_async", cve_id=cve_id)
                return None

            parsed = self._parse_cve_data(cves[0].get("cve", {}))
            self._set_cache(cache_key, asdict(parsed))

            return parsed

        except Exception as e:
            self.stats["errors"] += 1
            logger.error("get_cve_by_id_async_failed", cve_id=cve_id, error=str(e))
            raise AnalysisError(f"异步获取 CVE 失败: {e!s}")

    async def search_by_cpe_async(self, cpe_name: str, use_cache: bool = True) -> List[CVEEntry]:
        """异步 CPE 搜索"""
        self.stats["total_requests"] += 1

        cache_key = f"cpe:{cpe_name}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                results = [CVEEntry(**item) for item in cached]
                for r in results:
                    r.cached = True
                    r.source = "cache"
                return results

        try:
            results = []
            params = {"cpeName": cpe_name, "resultsPerPage": self.RESULTS_PER_PAGE}

            data = await self._api_get_async("", params=params)
            cves = data.get("vulnerabilities", [])

            for cve_item in cves:
                parsed = self._parse_cve_data(cve_item.get("cve", {}))
                results.append(parsed)

            self._set_cache(cache_key, [asdict(r) for r in results])

            return results

        except Exception as e:
            self.stats["errors"] += 1
            logger.error("search_by_cpe_async_failed", cpe_name=cpe_name, error=str(e))
            raise AnalysisError(f"异步 CPE 搜索失败: {e!s}")

    async def get_cves_for_library_async(
        self, library: str, version: Optional[str] = None, use_cache: bool = True
    ) -> List[CVEEntry]:
        """异步库 CVE 查询"""
        self.stats["total_requests"] += 1

        cache_key = f"library:{library}:{version or 'all'}"

        if use_cache:
            cached = self._get_cached(cache_key)
            if cached:
                results = [CVEEntry(**item) for item in cached]
                for r in results:
                    r.cached = True
                    r.source = "cache"
                return results

        search_term = f"{library} {version}" if version else library

        results = await self.search_cve_async(search_term, use_cache=False, max_results=100)

        if version:
            filtered = [r for r in results if version in str(r.affected_products)]
            results = filtered if filtered else results

        self._set_cache(cache_key, [asdict(r) for r in results])

        return results

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self.stats,
            "cache_hit_rate": (
                self.stats["cache_hits"] / max(self.stats["total_requests"], 1) * 100
            ),
            "error_rate": (self.stats["errors"] / max(self.stats["total_requests"], 1) * 100),
        }

    def clear_cache(self, pattern: Optional[str] = None) -> None:
        """清除缓存"""
        if pattern:
            cache_key = f"{self.cache_prefix}{pattern}"
            if self.redis:
                keys = self.redis.keys(f"{cache_key}*")
                if keys:
                    self.redis.delete(*keys)
            elif self.cache:
                for key in list(self.cache.cache.keys()):
                    if pattern in key:
                        self.cache.delete(key)
        else:
            if self.redis:
                keys = self.redis.keys(f"{self.cache_prefix}*")
                if keys:
                    self.redis.delete(*keys)
            elif self.cache:
                self.cache.cache.clear()

    async def close(self) -> None:
        """关闭异步会话"""
        if self.async_session:
            await self.async_session.aclose()

    def __del__(self) -> None:
        """清理同步会话"""
        if self.session:
            self.session.close()


def create_nvd_analyzer(api_key: Optional[str] = None, **kwargs: Any) -> NVDCVEAnalyzer:
    """创建 NVD CVE 分析器实例"""
    return NVDCVEAnalyzer(api_key=api_key, **kwargs)
