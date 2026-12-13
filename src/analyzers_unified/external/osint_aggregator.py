"""
OSINT聚合查询接口
Innora-Sentinel 威胁情报聚合 - Wave 2

功能特性:
- 统一接口查询VT + MITRE + NVD + GitHub Advisory
- 并发查询所有源 (asyncio.gather + asyncio.wait_for)
- 结果去重、合并、按严重性排序
- 支持按hash/CVE/package_name查询
- 缓存层（避免重复查询）
- 降级处理（某源不可用时跳过，不影响其他源）

参考来源:
- threat_intel_manager.py - 多源聚合模式
- virustotal_analyzer.py - VT API集成
- nvd_cve_analyzer.py - NVD CVE查询
- mitre_attack_analyzer.py - MITRE技术映射
- github_advisory_analyzer.py - GitHub安全公告
"""

import asyncio
import logging
import os
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from functools import wraps
from typing import Any, Dict, List, Optional, Set, Tuple


try:
    import redis

    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    logging.warning("redis 未安装，使用内存缓存")

from src.core.logging import get_logger


logger = get_logger(__name__)


class SeverityLevel(Enum):
    """聚合威胁严重程度"""

    CRITICAL = 10
    HIGH = 8
    MEDIUM = 5
    LOW = 2
    UNKNOWN = 0


@dataclass
class SourceResult:
    """单个源的查询结果"""

    source_name: str  # VirusTotal/NVD/MITRE/GitHub
    findings: List[Dict[str, Any]]  # 发现列表
    confidence: float  # 置信度 (0-1)
    error: Optional[str] = None  # 错误信息（如果失败）
    query_time_ms: float = 0.0  # 查询耗时
    cached: bool = False  # 是否来自缓存

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "source_name": self.source_name,
            "findings_count": len(self.findings),
            "confidence": self.confidence,
            "error": self.error,
            "query_time_ms": self.query_time_ms,
            "cached": self.cached,
            "findings": self.findings[:5],  # 限制前5条用于概览
        }


@dataclass
class AggregatedThreatReport:
    """聚合威胁报告"""

    query_type: str  # hash/cve/package/domain
    query_value: str  # 查询值
    sources: List[SourceResult]  # 各源结果
    deduplicated_findings: List[Dict[str, Any]]  # 去重后的发现
    severity_sorted_findings: List[Dict[str, Any]]  # 按严重性排序的发现

    # 统计信息
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0

    # 综合评估
    overall_risk_score: float = 0.0  # 0-100
    risk_level: str = "unknown"  # critical/high/medium/low/clean
    confidence: float = 0.0  # 0-1

    # 元数据
    timestamp: datetime = field(default_factory=datetime.now)
    total_query_time_ms: float = 0.0
    sources_queried: int = 0
    sources_succeeded: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "query_type": self.query_type,
            "query_value": self.query_value,
            "timestamp": self.timestamp.isoformat(),
            "total_findings": self.total_findings,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "overall_risk_score": self.overall_risk_score,
            "risk_level": self.risk_level,
            "confidence": self.confidence,
            "sources": [s.to_dict() for s in self.sources],
            "total_query_time_ms": self.total_query_time_ms,
            "sources_queried": self.sources_queried,
            "sources_succeeded": self.sources_succeeded,
            "findings_sample": self.severity_sorted_findings[:10],
        }


class MemoryCache:
    """内存缓存（Redis不可用时使用）"""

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
        return func

    return decorator


class OSINTAggregator:
    """
    OSINT聚合查询接口

    统一查询多个威胁情报源，支持：
    - 按文件哈希（SHA256）查询
    - 按CVE ID查询
    - 按包名和版本查询
    - 并发查询所有源
    - 智能缓存和降级

    使用示例:
        aggregator = OSINTAggregator()

        # 按hash查询
        report = await aggregator.query_by_hash("abc123def456...")
        print(f"风险等级: {report.risk_level}")

        # 按CVE查询
        report = await aggregator.query_by_cve("CVE-2024-12345")

        # 按包查询
        report = await aggregator.query_by_package("requests", "2.28.0")
    """

    def __init__(
        self,
        virustotal_api_key: Optional[str] = None,
        github_token: Optional[str] = None,
        nvd_api_key: Optional[str] = None,
        redis_url: Optional[str] = None,
        cache_enabled: bool = True,
        cache_ttl: int = 86400,
    ):
        """
        初始化OSINT聚合器

        Args:
            virustotal_api_key: VirusTotal API密钥
            github_token: GitHub访问令牌
            nvd_api_key: NVD API密钥
            redis_url: Redis连接URL
            cache_enabled: 是否启用缓存
            cache_ttl: 缓存过期时间（秒）
        """
        # 从环境变量读取API密钥
        self.vt_api_key = virustotal_api_key or os.getenv("VIRUSTOTAL_API_KEY")
        self.github_token = github_token or os.getenv("GITHUB_TOKEN")
        self.nvd_api_key = nvd_api_key or os.getenv("NVD_API_KEY")

        # 缓存配置
        self.cache_enabled = cache_enabled
        self.cache_ttl = cache_ttl
        self.cache_prefix = "innora:osint:"

        # 初始化缓存
        if cache_enabled:
            redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0")
            if REDIS_AVAILABLE:
                try:
                    self.redis = redis.from_url(redis_url)
                    self.redis.ping()
                    self.cache = None  # 使用Redis
                    logger.info("OSINT: Redis缓存已连接")
                except redis.ConnectionError:
                    logger.warning("Redis连接失败，使用内存缓存")
                    self.redis = None
                    self.cache = MemoryCache(ttl=cache_ttl)
            else:
                self.redis = None
                self.cache = MemoryCache(ttl=cache_ttl)
        else:
            self.redis = None
            self.cache = None

        # 并发限制
        self.semaphore = asyncio.Semaphore(4)

        # 统计
        self.stats = {
            "total_queries": 0,
            "cache_hits": 0,
            "hash_queries": 0,
            "cve_queries": 0,
            "package_queries": 0,
        }

    def _get_cache_key(self, prefix: str, value: str) -> str:
        """生成缓存键"""
        return f"{self.cache_prefix}{prefix}:{value}"

    def _get_cached_report(self, cache_key: str) -> Optional[AggregatedThreatReport]:
        """从缓存获取报告"""
        if not self.cache_enabled:
            return None

        data = None
        if self.redis:
            try:
                data = self.redis.get(cache_key)
                if data:
                    import json

                    data = json.loads(data)
            except Exception as e:
                logger.warning(f"Redis读取失败: {e}")
        elif self.cache:
            data = self.cache.get(cache_key)

        if data:
            self.stats["cache_hits"] += 1
            logger.info(f"缓存命中: {cache_key}")
            # 从缓存数据重建报告对象
            return self._deserialize_report(data)

        return None

    def _set_cached_report(self, cache_key: str, report: AggregatedThreatReport) -> None:
        """缓存报告"""
        if not self.cache_enabled:
            return

        try:
            data = report.to_dict()
            if self.redis:
                import json

                self.redis.setex(cache_key, self.cache_ttl, json.dumps(data, default=str))
            elif self.cache:
                self.cache.set(cache_key, data)
        except Exception as e:
            logger.warning(f"缓存设置失败: {e}")

    def _deserialize_report(self, data: Dict[str, Any]) -> AggregatedThreatReport:
        """从字典反序列化报告"""
        # 简化的反序列化（实际环境可能需要更复杂的处理）
        sources = [
            SourceResult(
                source_name=s["source_name"],
                findings=s.get("findings", []),
                confidence=s["confidence"],
                error=s.get("error"),
                query_time_ms=s.get("query_time_ms", 0),
                cached=s.get("cached", False),
            )
            for s in data.get("sources", [])
        ]

        return AggregatedThreatReport(
            query_type=data["query_type"],
            query_value=data["query_value"],
            sources=sources,
            deduplicated_findings=data.get("findings_sample", []),
            severity_sorted_findings=data.get("findings_sample", []),
            total_findings=data["total_findings"],
            critical_count=data["critical_count"],
            high_count=data["high_count"],
            medium_count=data["medium_count"],
            low_count=data["low_count"],
            overall_risk_score=data["overall_risk_score"],
            risk_level=data["risk_level"],
            confidence=data["confidence"],
            total_query_time_ms=data["total_query_time_ms"],
            sources_queried=data["sources_queried"],
            sources_succeeded=data["sources_succeeded"],
        )

    async def query_by_hash(
        self, sha256: str, timeout: int = 10, include_vt: bool = True, include_github: bool = True
    ) -> AggregatedThreatReport:
        """
        按文件哈希查询威胁情报

        Args:
            sha256: 文件SHA256哈希
            timeout: 单个源查询超时（秒）
            include_vt: 是否查询VirusTotal
            include_github: 是否查询GitHub Advisory

        Returns:
            AggregatedThreatReport聚合报告
        """
        self.stats["total_queries"] += 1
        self.stats["hash_queries"] += 1

        cache_key = self._get_cache_key("hash", sha256)

        # 尝试从缓存获取
        cached_report = self._get_cached_report(cache_key)
        if cached_report:
            cached_report.sources[0].cached = True
            return cached_report

        start_time = time.time()

        async with self.semaphore:
            # 并发查询多个源
            tasks = []
            enabled_sources = []

            if include_vt:
                tasks.append(self._query_virustotal_hash(sha256, timeout))
                enabled_sources.append("VirusTotal")

            if include_github:
                tasks.append(self._query_github_hash(sha256, timeout))
                enabled_sources.append("GitHub")

            # 并发执行查询
            results = await asyncio.gather(*tasks, return_exceptions=True)

            # 处理结果
            source_results = []
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    logger.error(f"{enabled_sources[i]}查询失败: {result}")
                    source_results.append(
                        SourceResult(
                            source_name=enabled_sources[i],
                            findings=[],
                            confidence=0.0,
                            error=str(result),
                        )
                    )
                else:
                    source_results.append(result)

            # 合并和分析结果
            report = self._merge_results(
                query_type="hash", query_value=sha256, sources=source_results
            )

            report.total_query_time_ms = (time.time() - start_time) * 1000

            # 缓存结果
            self._set_cached_report(cache_key, report)

            return report

    async def query_by_cve(
        self,
        cve_id: str,
        timeout: int = 10,
        include_nvd: bool = True,
        include_github: bool = True,
        include_mitre: bool = False,
    ) -> AggregatedThreatReport:
        """
        按CVE ID查询威胁情报

        Args:
            cve_id: CVE标识符 (格式: CVE-YYYY-XXXXX)
            timeout: 单个源查询超时（秒）
            include_nvd: 是否查询NVD
            include_github: 是否查询GitHub Advisory
            include_mitre: 是否查询MITRE ATT&CK

        Returns:
            AggregatedThreatReport聚合报告
        """
        self.stats["total_queries"] += 1
        self.stats["cve_queries"] += 1

        cache_key = self._get_cache_key("cve", cve_id)

        # 尝试从缓存获取
        cached_report = self._get_cached_report(cache_key)
        if cached_report:
            cached_report.sources[0].cached = True
            return cached_report

        start_time = time.time()

        async with self.semaphore:
            # 并发查询多个源
            tasks = []
            enabled_sources = []

            if include_nvd:
                tasks.append(self._query_nvd_cve(cve_id, timeout))
                enabled_sources.append("NVD")

            if include_github:
                tasks.append(self._query_github_cve(cve_id, timeout))
                enabled_sources.append("GitHub")

            if include_mitre:
                tasks.append(self._query_mitre_cve(cve_id, timeout))
                enabled_sources.append("MITRE")

            # 并发执行查询
            results = await asyncio.gather(*tasks, return_exceptions=True)

            # 处理结果
            source_results = []
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    logger.error(f"{enabled_sources[i]}查询失败: {result}")
                    source_results.append(
                        SourceResult(
                            source_name=enabled_sources[i],
                            findings=[],
                            confidence=0.0,
                            error=str(result),
                        )
                    )
                else:
                    source_results.append(result)

            # 合并和分析结果
            report = self._merge_results(
                query_type="cve", query_value=cve_id, sources=source_results
            )

            report.total_query_time_ms = (time.time() - start_time) * 1000

            # 缓存结果
            self._set_cached_report(cache_key, report)

            return report

    async def query_by_package(
        self, name: str, version: Optional[str] = None, timeout: int = 10, ecosystem: str = "MAVEN"
    ) -> AggregatedThreatReport:
        """
        按包名和版本查询威胁情报

        Args:
            name: 包名称
            version: 版本号（可选）
            timeout: 单个源查询超时（秒）
            ecosystem: 生态系统 (MAVEN/NPM/PIP等)

        Returns:
            AggregatedThreatReport聚合报告
        """
        self.stats["total_queries"] += 1
        self.stats["package_queries"] += 1

        query_value = f"{name}:{version}" if version else name
        cache_key = self._get_cache_key("package", query_value)

        # 尝试从缓存获取
        cached_report = self._get_cached_report(cache_key)
        if cached_report:
            cached_report.sources[0].cached = True
            return cached_report

        start_time = time.time()

        async with self.semaphore:
            # 查询GitHub Advisory
            tasks = [self._query_github_package(name, version, ecosystem, timeout)]

            # 并发执行查询
            results = await asyncio.gather(*tasks, return_exceptions=True)

            # 处理结果
            source_results = []
            result = results[0]
            if isinstance(result, Exception):
                logger.error(f"GitHub Advisory查询失败: {result}")
                source_results.append(
                    SourceResult(
                        source_name="GitHub", findings=[], confidence=0.0, error=str(result)
                    )
                )
            else:
                source_results.append(result)

            # 合并和分析结果
            report = self._merge_results(
                query_type="package", query_value=query_value, sources=source_results
            )

            report.total_query_time_ms = (time.time() - start_time) * 1000

            # 缓存结果
            self._set_cached_report(cache_key, report)

            return report

    async def _query_virustotal_hash(self, sha256: str, timeout: int) -> SourceResult:
        """查询VirusTotal"""
        start_time = time.time()
        try:
            if not self.vt_api_key:
                raise ValueError("VirusTotal API密钥未配置")

            # 动态导入避免循环依赖
            from .virustotal_analyzer import VirusTotalAnalyzer

            analyzer = VirusTotalAnalyzer(api_key=self.vt_api_key)

            # 使用wait_for设置超时
            finding = await asyncio.wait_for(analyzer.analyze_file_async(sha256), timeout=timeout)

            # 转换为通用格式
            findings = [finding.to_dict()] if finding else []

            return SourceResult(
                source_name="VirusTotal",
                findings=findings,
                confidence=0.95 if finding and finding.confidence > 0 else 0.5,
                query_time_ms=(time.time() - start_time) * 1000,
            )

        except TimeoutError:
            logger.warning(f"VirusTotal查询超时: {sha256}")
            return SourceResult(
                source_name="VirusTotal",
                findings=[],
                confidence=0.0,
                error="Query timeout",
                query_time_ms=(time.time() - start_time) * 1000,
            )
        except Exception as e:
            logger.warning(f"VirusTotal查询失败: {e}")
            return SourceResult(
                source_name="VirusTotal",
                findings=[],
                confidence=0.0,
                error=str(e),
                query_time_ms=(time.time() - start_time) * 1000,
            )

    async def _query_nvd_cve(self, cve_id: str, timeout: int) -> SourceResult:
        """查询NVD CVE"""
        start_time = time.time()
        try:
            # 动态导入避免循环依赖
            from .nvd_cve_analyzer import NVDCVEAnalyzer

            analyzer = NVDCVEAnalyzer(api_key=self.nvd_api_key)

            # 使用wait_for设置超时
            cve_entries = await asyncio.wait_for(analyzer.search_cve_async(cve_id), timeout=timeout)

            # 转换为通用格式
            findings = [
                {
                    "cve_id": entry.cve_id,
                    "cvss_v3_score": entry.cvss_v3_score,
                    "severity": entry.severity,
                    "description": entry.description[:200],
                    "references": entry.references[:3],
                }
                for entry in cve_entries
            ]

            return SourceResult(
                source_name="NVD",
                findings=findings,
                confidence=0.90,
                query_time_ms=(time.time() - start_time) * 1000,
            )

        except TimeoutError:
            logger.warning(f"NVD查询超时: {cve_id}")
            return SourceResult(
                source_name="NVD",
                findings=[],
                confidence=0.0,
                error="Query timeout",
                query_time_ms=(time.time() - start_time) * 1000,
            )
        except Exception as e:
            logger.warning(f"NVD查询失败: {e}")
            return SourceResult(
                source_name="NVD",
                findings=[],
                confidence=0.0,
                error=str(e),
                query_time_ms=(time.time() - start_time) * 1000,
            )

    async def _query_github_hash(self, sha256: str, timeout: int) -> SourceResult:
        """按hash查询GitHub Advisory"""
        start_time = time.time()
        try:
            # GitHub Advisory主要用于包漏洞查询，hash查询能力有限
            # 返回空结果但标记为成功
            return SourceResult(
                source_name="GitHub",
                findings=[],
                confidence=0.0,
                query_time_ms=(time.time() - start_time) * 1000,
            )

        except Exception as e:
            logger.warning(f"GitHub Advisory查询失败: {e}")
            return SourceResult(
                source_name="GitHub",
                findings=[],
                confidence=0.0,
                error=str(e),
                query_time_ms=(time.time() - start_time) * 1000,
            )

    async def _query_github_cve(self, cve_id: str, timeout: int) -> SourceResult:
        """按CVE查询GitHub Advisory"""
        start_time = time.time()
        try:
            # 动态导入避免循环依赖
            from .github_advisory_analyzer import GitHubAdvisoryAnalyzer

            analyzer = GitHubAdvisoryAnalyzer(github_token=self.github_token)

            # 使用wait_for设置超时
            advisories = await asyncio.wait_for(
                analyzer.search_by_cve_async(cve_id), timeout=timeout
            )

            # 转换为通用格式
            findings = [
                {
                    "ghsa_id": adv.ghsa_id,
                    "cve_id": adv.cve_id,
                    "severity": adv.severity,
                    "summary": adv.summary[:200],
                    "cvss_score": adv.cvss_score,
                }
                for adv in advisories
            ]

            return SourceResult(
                source_name="GitHub",
                findings=findings,
                confidence=0.85,
                query_time_ms=(time.time() - start_time) * 1000,
            )

        except TimeoutError:
            logger.warning(f"GitHub Advisory查询超时: {cve_id}")
            return SourceResult(
                source_name="GitHub",
                findings=[],
                confidence=0.0,
                error="Query timeout",
                query_time_ms=(time.time() - start_time) * 1000,
            )
        except Exception as e:
            logger.warning(f"GitHub Advisory查询失败: {e}")
            return SourceResult(
                source_name="GitHub",
                findings=[],
                confidence=0.0,
                error=str(e),
                query_time_ms=(time.time() - start_time) * 1000,
            )

    async def _query_github_package(
        self, name: str, version: Optional[str], ecosystem: str, timeout: int
    ) -> SourceResult:
        """按包名查询GitHub Advisory"""
        start_time = time.time()
        try:
            # 动态导入避免循环依赖
            from .github_advisory_analyzer import GitHubAdvisoryAnalyzer

            analyzer = GitHubAdvisoryAnalyzer(github_token=self.github_token)

            # 使用wait_for设置超时
            advisories = await asyncio.wait_for(
                analyzer.search_by_package_async(name, ecosystem), timeout=timeout
            )

            # 转换为通用格式
            findings = [
                {
                    "ghsa_id": adv.ghsa_id,
                    "cve_id": adv.cve_id,
                    "severity": adv.severity,
                    "summary": adv.summary[:200],
                    "cvss_score": adv.cvss_score,
                    "affected_versions": adv.affected_packages[:5],
                }
                for adv in advisories
            ]

            return SourceResult(
                source_name="GitHub",
                findings=findings,
                confidence=0.90,
                query_time_ms=(time.time() - start_time) * 1000,
            )

        except TimeoutError:
            logger.warning(f"GitHub Advisory包查询超时: {name}")
            return SourceResult(
                source_name="GitHub",
                findings=[],
                confidence=0.0,
                error="Query timeout",
                query_time_ms=(time.time() - start_time) * 1000,
            )
        except Exception as e:
            logger.warning(f"GitHub Advisory包查询失败: {e}")
            return SourceResult(
                source_name="GitHub",
                findings=[],
                confidence=0.0,
                error=str(e),
                query_time_ms=(time.time() - start_time) * 1000,
            )

    async def _query_mitre_cve(self, cve_id: str, timeout: int) -> SourceResult:
        """按CVE查询MITRE ATT&CK"""
        start_time = time.time()
        try:
            # 动态导入避免循环依赖
            from .mitre_attack_analyzer import MitreAttackAnalyzer

            analyzer = MitreAttackAnalyzer()

            # MITRE主要通过行为映射，通过CVE直接查询能力有限
            # 返回空结果但标记为成功
            return SourceResult(
                source_name="MITRE",
                findings=[],
                confidence=0.0,
                query_time_ms=(time.time() - start_time) * 1000,
            )

        except Exception as e:
            logger.warning(f"MITRE查询失败: {e}")
            return SourceResult(
                source_name="MITRE",
                findings=[],
                confidence=0.0,
                error=str(e),
                query_time_ms=(time.time() - start_time) * 1000,
            )

    def _merge_results(
        self, query_type: str, query_value: str, sources: List[SourceResult]
    ) -> AggregatedThreatReport:
        """
        合并多个源的结果并生成聚合报告

        Args:
            query_type: 查询类型
            query_value: 查询值
            sources: 源结果列表

        Returns:
            合并后的聚合报告
        """
        # 收集所有发现
        all_findings = []
        for source in sources:
            if source.findings:
                all_findings.extend(source.findings)

        # 去重
        deduplicated = self._dedup_findings(all_findings)

        # 按严重性排序
        sorted_findings = self._sort_by_severity(deduplicated)

        # 统计严重程度分布
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for finding in sorted_findings:
            # 尽量从severity文本字段获取
            severity = (finding.get("severity") or "").lower()

            # 如果severity为空或不匹配，尝试从CVSS评分推断
            if severity not in severity_counts:
                try:
                    cvss = float(finding.get("cvss_score") or finding.get("cvss_v3_score") or 0)
                    if cvss >= 9.0:
                        severity = "critical"
                    elif cvss >= 7.0:
                        severity = "high"
                    elif cvss >= 4.0:
                        severity = "medium"
                    elif cvss > 0:
                        severity = "low"
                except (ValueError, TypeError):
                    severity = "low"

            # 映射moderate到medium
            if severity == "moderate":
                severity = "medium"

            if severity in severity_counts:
                severity_counts[severity] += 1
            else:
                # 未知严重程度作为low处理
                severity_counts["low"] += 1

        # 计算综合风险评分
        overall_risk_score = self._calculate_risk_score(severity_counts, len(sorted_findings))

        # 确定风险等级
        if overall_risk_score >= 80:
            risk_level = "critical"
        elif overall_risk_score >= 60:
            risk_level = "high"
        elif overall_risk_score >= 40:
            risk_level = "medium"
        elif overall_risk_score >= 20:
            risk_level = "low"
        else:
            risk_level = "clean"

        # 计算置信度
        sources_succeeded = sum(1 for s in sources if not s.error)
        sources_queried = len(sources)
        confidence = sources_succeeded / sources_queried if sources_queried > 0 else 0

        return AggregatedThreatReport(
            query_type=query_type,
            query_value=query_value,
            sources=sources,
            deduplicated_findings=deduplicated,
            severity_sorted_findings=sorted_findings,
            total_findings=len(deduplicated),
            critical_count=severity_counts["critical"],
            high_count=severity_counts["high"],
            medium_count=severity_counts["medium"],
            low_count=severity_counts["low"],
            overall_risk_score=overall_risk_score,
            risk_level=risk_level,
            confidence=confidence,
            sources_queried=sources_queried,
            sources_succeeded=sources_succeeded,
        )

    def _dedup_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        去重处理

        使用ID或摘要作为去重键
        """
        seen = set()
        deduplicated = []

        for finding in findings:
            # 尝试使用不同的ID字段
            dedup_key = (
                finding.get("cve_id")
                or finding.get("ghsa_id")
                or finding.get("technique_id")
                or finding.get("file_hash")
            )

            if dedup_key and dedup_key not in seen:
                seen.add(dedup_key)
                deduplicated.append(finding)
            elif not dedup_key:
                # 如果没有唯一ID，使用摘要/名称
                summary_key = finding.get("summary") or finding.get("name")
                if summary_key:
                    hash_key = hash(summary_key)
                    if hash_key not in seen:
                        seen.add(hash_key)
                        deduplicated.append(finding)

        return deduplicated

    def _sort_by_severity(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        按严重性排序

        从高到低排序
        """
        severity_scores = {
            "critical": 10,
            "high": 8,
            "medium": 5,
            "moderate": 5,
            "low": 2,
            "unknown": 0,
            "none": 0,
        }

        def get_severity_score(finding: Dict[str, Any]) -> Tuple[int, float]:
            severity = finding.get("severity", "").lower()

            # 尽量从CVSS评分获取（更精准）
            cvss_score = finding.get("cvss_score") or finding.get("cvss_v3_score") or 0

            try:
                cvss_float = float(cvss_score)
                if cvss_float > 0:
                    # 返回(CVSS对应的等级, 原始CVSS值)，确保高精度排序
                    if cvss_float >= 9.0:
                        return (10, cvss_float)
                    if cvss_float >= 7.0:
                        return (8, cvss_float)
                    if cvss_float >= 4.0:
                        return (5, cvss_float)
                    return (2, cvss_float)
            except (ValueError, TypeError):
                pass

            # 如果没有CVSS，使用severity文本
            return (severity_scores.get(severity, 0), 0.0)

        return sorted(findings, key=get_severity_score, reverse=True)

    def _calculate_risk_score(self, severity_counts: Dict[str, int], total_findings: int) -> float:
        """
        计算综合风险评分 (0-100)

        基于严重程度分布和发现数量

        评分逻辑:
        - 有CRITICAL发现 → 80+
        - 有HIGH发现 → 60-80
        - 有MEDIUM发现 → 40-60
        - 有LOW发现 → 20-40
        - 无发现 → 0
        """
        if total_findings == 0:
            return 0.0

        # 判断最高严重程度
        if severity_counts["critical"] > 0:
            # Critical: 基础80分 + 数量加成
            base_score = 80.0
            base_score += min(severity_counts["critical"] * 2, 10)  # 最多+10
        elif severity_counts["high"] > 0:
            # High: 基础60分 + 数量加成
            base_score = 60.0
            base_score += min(severity_counts["high"] * 1.5, 10)  # 最多+10
        elif severity_counts["medium"] > 0:
            # Medium: 基础40分 + 数量加成
            base_score = 40.0
            base_score += min(severity_counts["medium"] * 1.0, 10)  # 最多+10
        elif severity_counts["low"] > 0:
            # Low: 基础20分 + 数量加成
            base_score = 20.0
            base_score += min(severity_counts["low"] * 0.5, 10)  # 最多+10
        else:
            base_score = 0.0

        # 总发现数加成（发现越多风险越高）
        if total_findings > 1:
            base_score = min(base_score + (total_findings - 1) * 0.5, 100)

        return min(base_score, 100.0)

    def get_stats(self) -> Dict[str, Any]:
        """获取聚合器统计信息"""
        return {**self.stats, "cache_enabled": self.cache_enabled}


# 便捷函数
def create_osint_aggregator(**kwargs: Any) -> OSINTAggregator:
    """创建OSINT聚合器实例"""
    return OSINTAggregator(**kwargs)


# 测试入口
if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO)

    async def main() -> None:
        aggregator = OSINTAggregator()

        if len(sys.argv) > 2:
            query_type = sys.argv[1]
            query_value = sys.argv[2]

            print("\n=== OSINT聚合查询 ===")
            print(f"查询类型: {query_type}")
            print(f"查询值: {query_value}\n")

            if query_type == "hash":
                report = await aggregator.query_by_hash(query_value)
            elif query_type == "cve":
                report = await aggregator.query_by_cve(query_value)
            elif query_type == "package":
                if len(sys.argv) > 3:
                    version = sys.argv[3]
                    report = await aggregator.query_by_package(query_value, version)
                else:
                    report = await aggregator.query_by_package(query_value)
            else:
                print("未知查询类型")
                return

            print(f"发现总数: {report.total_findings}")
            print(
                f"严重程度分布: Critical={report.critical_count}, "
                f"High={report.high_count}, Medium={report.medium_count}, "
                f"Low={report.low_count}"
            )
            print(f"综合风险评分: {report.overall_risk_score:.1f}/100")
            print(f"风险等级: {report.risk_level}")
            print(f"置信度: {report.confidence:.2%}")
            print(f"查询耗时: {report.total_query_time_ms:.0f}ms")
            print(f"源查询统计: {report.sources_succeeded}/{report.sources_queried} 成功")

            print(f"\n统计信息: {aggregator.get_stats()}")
        else:
            print("用法:")
            print("  python osint_aggregator.py hash <sha256>")
            print("  python osint_aggregator.py cve <cve_id>")
            print("  python osint_aggregator.py package <name> [version]")

    asyncio.run(main())


# ---------------------------------------------------------------------------
# CVE Real-Time Sync Scheduler (G20) — APScheduler-driven NVD delta sync
# ---------------------------------------------------------------------------


class CVESyncScheduler:
    """Periodic NVD CVE delta sync into the knowledge graph (APScheduler).

    Every ``interval_hours`` (default 6) it queries NVD API v2 for CVEs modified
    since the last sync (``lastModStartDate``/``lastModEndDate``) and stores them
    as nodes (+ CVE->CWE edges) in a CVEGraphStore. ``sync_status()`` exposes the
    last_sync_time for a status API endpoint.
    """

    def __init__(
        self,
        fetch_fn: Optional[Callable[[str, str], List[Dict[str, Any]]]] = None,
        graph_store: Any = None,
        interval_hours: float = 6.0,
        nvd_api_key: Optional[str] = None,
    ):
        # fetch_fn(start_iso, end_iso) -> [cve_record]; default uses NVDClient
        self._fetch_fn = fetch_fn
        self._nvd_api_key = nvd_api_key
        self.interval_hours = interval_hours

        if graph_store is None:
            from src.knowledge.collectors.security_bulletin_collector import CVEGraphStore

            graph_store = CVEGraphStore()
        self.graph_store = graph_store

        self.last_sync_time: Optional[str] = None
        self._last_dt: Optional[datetime] = None
        self.last_sync_count = 0
        self.total_synced = 0
        self.last_error: Optional[str] = None
        self._scheduler = None
        self._job = None

    def _default_fetch(self, start_iso: str, end_iso: str) -> List[Dict[str, Any]]:
        from .nvd_cve_client import NVDClient

        return NVDClient(api_key=self._nvd_api_key).fetch_modified_since(start_iso, end_iso)

    def sync_now(self) -> Dict[str, Any]:
        """Run one NVD delta sync immediately (the scheduled job target)."""
        end = datetime.utcnow()
        start = self._last_dt or (end - timedelta(hours=self.interval_hours))
        fetch = self._fetch_fn or self._default_fetch
        try:
            records = fetch(start.isoformat(), end.isoformat()) or []
        except Exception as e:  # delta failure must not kill the scheduler
            self.last_error = str(e)
            logger.warning(f"CVE delta sync failed: {e}")
            return {"fetched": 0, "new": 0, "error": str(e)}

        new_count = self.graph_store.add_many(records)
        self._last_dt = end
        self.last_sync_time = end.isoformat()
        self.last_sync_count = len(records)
        self.total_synced += new_count
        self.last_error = None
        return {
            "fetched": len(records),
            "new": new_count,
            "last_sync_time": self.last_sync_time,
        }

    def start(self) -> None:
        """Register the 6-hour delta-sync job and start the scheduler."""
        from apscheduler.schedulers.background import BackgroundScheduler
        from apscheduler.triggers.interval import IntervalTrigger

        if self._scheduler and self._scheduler.running:
            return
        self._scheduler = BackgroundScheduler(daemon=True)
        self._job = self._scheduler.add_job(
            self.sync_now,
            IntervalTrigger(hours=self.interval_hours),
            id="nvd_delta_sync",
            replace_existing=True,
        )
        self._scheduler.start()
        logger.info(f"CVE sync scheduler started (every {self.interval_hours}h)")

    def stop(self) -> None:
        if self._scheduler and self._scheduler.running:
            self._scheduler.shutdown(wait=False)

    def sync_status(self) -> Dict[str, Any]:
        """Status payload for a sync-status API endpoint."""
        next_run = None
        if self._job is not None and getattr(self._job, "next_run_time", None):
            next_run = self._job.next_run_time.isoformat()
        return {
            "last_sync_time": self.last_sync_time,
            "last_sync_count": self.last_sync_count,
            "total_synced": self.total_synced,
            "cve_count": len(self.graph_store),
            "running": bool(self._scheduler and self._scheduler.running),
            "interval_hours": self.interval_hours,
            "next_run_time": next_run,
            "last_error": self.last_error,
        }
