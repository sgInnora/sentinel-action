"""
GitHub Security Advisory 分析器
Innora-Sentinel OSINT情报集成 - P0-T1.2

功能：
- 查询GitHub Security Advisory数据库
- 支持按包名、生态系统、严重程度过滤
- APK依赖库漏洞扫描
- 缓存和速率限制处理
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import Severity


logger = logging.getLogger(__name__)


class Ecosystem(Enum):
    """支持的生态系统"""

    MAVEN = "MAVEN"  # Java/Android
    NPM = "NPM"  # Node.js
    PIP = "PIP"  # Python
    GO = "GO"  # Go
    NUGET = "NUGET"  # .NET
    RUBYGEMS = "RUBYGEMS"  # Ruby
    COMPOSER = "COMPOSER"  # PHP
    RUST = "RUST"  # Rust/Cargo
    ACTIONS = "ACTIONS"  # GitHub Actions


@dataclass
class GitHubAdvisory:
    """GitHub安全公告数据模型"""

    ghsa_id: str  # GHSA-xxxx-xxxx-xxxx
    cve_id: Optional[str] = None  # CVE-20XX-XXXXX
    summary: str = ""
    description: str = ""
    severity: str = "UNKNOWN"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None

    # 受影响的包
    affected_packages: List[Dict[str, Any]] = field(default_factory=list)

    # 时间信息
    published_at: Optional[str] = None
    updated_at: Optional[str] = None
    withdrawn_at: Optional[str] = None

    # 参考链接
    references: List[str] = field(default_factory=list)

    # CWE分类
    cwes: List[str] = field(default_factory=list)

    # 来源
    source: str = "github"
    cached: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "ghsa_id": self.ghsa_id,
            "cve_id": self.cve_id,
            "summary": self.summary,
            "description": self.description,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "affected_packages": self.affected_packages,
            "published_at": self.published_at,
            "updated_at": self.updated_at,
            "references": self.references,
            "cwes": self.cwes,
            "source": self.source,
            "cached": self.cached,
        }

    @property
    def severity_score(self) -> int:
        """获取严重程度分数（用于排序）"""
        scores = {
            "CRITICAL": 100,
            "HIGH": 80,
            "MODERATE": 50,
            "MEDIUM": 50,
            "LOW": 20,
            "UNKNOWN": 0,
        }
        return scores.get(self.severity.upper(), 0)


class MemoryCache:
    """内存缓存（与VT共享设计）"""

    def __init__(self, ttl: int = 86400) -> None:
        self._cache: Dict[str, Dict] = {}
        self._ttl = ttl

    def get(self, key: str) -> Optional[Dict]:
        if key in self._cache:
            entry = self._cache[key]
            if time.time() - entry["timestamp"] < self._ttl:
                return entry["data"]
            del self._cache[key]
        return None

    def set(self, key: str, data: Dict) -> None:
        self._cache[key] = {"data": data, "timestamp": time.time()}

    def delete(self, key: str) -> None:
        self._cache.pop(key, None)

    def clear(self) -> None:
        self._cache.clear()


class GitHubAdvisoryAnalyzer:
    """
    GitHub Security Advisory 分析器

    使用示例：
        analyzer = GitHubAdvisoryAnalyzer()

        # 查询特定包的漏洞
        advisories = await analyzer.query_package("com.squareup.okhttp3:okhttp", "MAVEN")

        # 从APK提取依赖并扫描
        results = await analyzer.scan_apk_dependencies(["okhttp:4.9.0", "gson:2.8.6"])

        # 按CVE查询
        advisory = await analyzer.query_cve("CVE-2023-12345")
    """

    # GitHub GraphQL API端点
    GRAPHQL_API = "https://api.github.com/graphql"

    # REST API端点
    REST_API = "https://api.github.com/advisories"

    # 常见Android库到Maven包名的映射
    ANDROID_LIB_MAPPING = {
        "okhttp": "com.squareup.okhttp3:okhttp",
        "retrofit": "com.squareup.retrofit2:retrofit",
        "gson": "com.google.code.gson:gson",
        "glide": "com.github.bumptech.glide:glide",
        "picasso": "com.squareup.picasso:picasso",
        "rxjava": "io.reactivex.rxjava2:rxjava",
        "dagger": "com.google.dagger:dagger",
        "butterknife": "com.jakewharton:butterknife",
        "eventbus": "org.greenrobot:eventbus",
        "leakcanary": "com.squareup.leakcanary:leakcanary-android",
        "timber": "com.jakewharton.timber:timber",
        "moshi": "com.squareup.moshi:moshi",
        "room": "androidx.room:room-runtime",
        "lifecycle": "androidx.lifecycle:lifecycle-runtime",
        "navigation": "androidx.navigation:navigation-runtime",
        "work": "androidx.work:work-runtime",
        "paging": "androidx.paging:paging-runtime",
        "hilt": "com.google.dagger:hilt-android",
        "coil": "io.coil-kt:coil",
        "ktor": "io.ktor:ktor-client-core",
        "kotlin-stdlib": "org.jetbrains.kotlin:kotlin-stdlib",
        "kotlinx-coroutines": "org.jetbrains.kotlinx:kotlinx-coroutines-core",
        "kotlinx-serialization": "org.jetbrains.kotlinx:kotlinx-serialization-json",
        "apache-commons": "org.apache.commons:commons-lang3",
        "bouncycastle": "org.bouncycastle:bcprov-jdk15on",
        "jackson": "com.fasterxml.jackson.core:jackson-databind",
        "log4j": "org.apache.logging.log4j:log4j-core",
        "slf4j": "org.slf4j:slf4j-api",
        "guava": "com.google.guava:guava",
        "protobuf": "com.google.protobuf:protobuf-java",
    }

    def __init__(
        self,
        github_token: Optional[str] = None,
        cache_ttl: int = 86400,  # 24小时
        enable_cache: bool = True,
    ):
        """
        初始化GitHub Advisory分析器

        Args:
            github_token: GitHub Personal Access Token
            cache_ttl: 缓存TTL（秒）
            enable_cache: 是否启用缓存
        """
        self.github_token = github_token or os.getenv("GITHUB_TOKEN")
        self.enable_cache = enable_cache
        self._cache = MemoryCache(ttl=cache_ttl)

        # 速率限制跟踪
        self._rate_limit_remaining = 5000
        self._rate_limit_reset = 0

        # 统计
        self.stats = {
            "total_queries": 0,
            "cache_hits": 0,
            "api_calls": 0,
            "advisories_found": 0,
            "errors": 0,
        }

    def _get_headers(self) -> Dict[str, str]:
        """获取API请求头"""
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "Innora-Sentinel/1.0",
        }
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        return headers

    def _cache_key(self, query_type: str, *args: Any) -> str:
        """生成缓存键"""
        key_str = f"{query_type}:{':'.join(str(a) for a in args)}"
        return hashlib.md5(key_str.encode()).hexdigest()  # nosec B324

    def _get_cached(self, key: str) -> Optional[List[Dict]]:
        """获取缓存数据"""
        if not self.enable_cache:
            return None
        data = self._cache.get(key)
        if data:
            self.stats["cache_hits"] += 1
        return data

    def _set_cache(self, key: str, data: List[Dict]) -> None:
        """设置缓存"""
        if self.enable_cache:
            self._cache.set(key, data)

    async def _api_request(
        self,
        url: str,
        method: str = "GET",
        params: Optional[Dict] = None,
        json_data: Optional[Dict] = None,
    ) -> Optional[Dict]:
        """执行API请求"""
        import aiohttp

        self.stats["api_calls"] += 1

        # 速率限制检查
        if self._rate_limit_remaining <= 0:
            if time.time() < self._rate_limit_reset:
                wait_time = self._rate_limit_reset - time.time()
                logger.warning(f"GitHub API速率限制，等待 {wait_time:.0f}秒")
                await asyncio.sleep(min(wait_time, 60))

        try:
            async with aiohttp.ClientSession() as session:
                async with session.request(
                    method,
                    url,
                    headers=self._get_headers(),
                    params=params,
                    json=json_data,
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as response:
                    # 更新速率限制信息
                    self._rate_limit_remaining = int(
                        response.headers.get("X-RateLimit-Remaining", 5000)
                    )
                    reset_time = response.headers.get("X-RateLimit-Reset")
                    if reset_time:
                        self._rate_limit_reset = int(reset_time)

                    if response.status == 200:
                        return await response.json()
                    if response.status == 404:
                        return None
                    if response.status == 403:
                        logger.warning("GitHub API访问被拒绝，可能需要Token")
                        self.stats["errors"] += 1
                        return None
                    if response.status == 429:
                        retry_after = int(response.headers.get("Retry-After", 60))
                        logger.warning(f"GitHub API速率限制，{retry_after}秒后重试")
                        await asyncio.sleep(retry_after)
                        return await self._api_request(url, method, params, json_data)
                    logger.error(f"GitHub API错误: {response.status}")
                    self.stats["errors"] += 1
                    return None
        except TimeoutError:
            logger.error("GitHub API请求超时")
            self.stats["errors"] += 1
            return None
        except Exception as e:
            logger.error(f"GitHub API请求失败: {e}")
            self.stats["errors"] += 1
            return None

    def _api_request_sync(self, url: str, params: Optional[Dict] = None) -> Optional[Dict]:
        """同步API请求"""
        import requests

        self.stats["api_calls"] += 1

        try:
            response = requests.get(url, headers=self._get_headers(), params=params, timeout=30)

            # 更新速率限制信息
            self._rate_limit_remaining = int(response.headers.get("X-RateLimit-Remaining", 5000))

            if response.status_code == 200:
                return response.json()
            if response.status_code == 404:
                return None
            logger.error(f"GitHub API错误: {response.status_code}")
            self.stats["errors"] += 1
            return None
        except Exception as e:
            logger.error(f"GitHub API请求失败: {e}")
            self.stats["errors"] += 1
            return None

    def _parse_advisory(self, data: Dict) -> GitHubAdvisory:
        """解析API响应为GitHubAdvisory对象"""
        # 处理GraphQL和REST API的不同响应格式
        ghsa_id = data.get("ghsa_id") or data.get("ghsaId") or ""

        # 提取CVE ID
        cve_id = data.get("cve_id")
        if not cve_id:
            identifiers = data.get("identifiers", [])
            for ident in identifiers:
                if ident.get("type") == "CVE":
                    cve_id = ident.get("value")
                    break

        # 提取CVSS信息
        cvss = data.get("cvss") or {}
        cvss_score = cvss.get("score") or data.get("cvss_score")
        cvss_vector = cvss.get("vectorString") or data.get("cvss_vector_string")

        # 提取受影响的包
        affected = []
        vulnerabilities = data.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            pkg = vuln.get("package", {})
            affected.append(
                {
                    "ecosystem": pkg.get("ecosystem", ""),
                    "name": pkg.get("name", ""),
                    "vulnerable_versions": vuln.get("vulnerable_version_range", ""),
                    "patched_versions": vuln.get("first_patched_version", {}).get("identifier", ""),
                    "vulnerable_functions": vuln.get("vulnerable_functions", []),
                }
            )

        # 提取CWE
        cwes = []
        for cwe in data.get("cwes", []):
            if isinstance(cwe, dict):
                cwes.append(cwe.get("cwe_id", ""))
            else:
                cwes.append(str(cwe))

        # 提取参考链接
        references = []
        for ref in data.get("references", []):
            if isinstance(ref, dict):
                references.append(ref.get("url", ""))
            else:
                references.append(str(ref))

        return GitHubAdvisory(
            ghsa_id=ghsa_id,
            cve_id=cve_id,
            summary=data.get("summary", ""),
            description=data.get("description", ""),
            severity=data.get("severity", "UNKNOWN"),
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            affected_packages=affected,
            published_at=data.get("published_at"),
            updated_at=data.get("updated_at"),
            withdrawn_at=data.get("withdrawn_at"),
            references=references,
            cwes=cwes,
        )

    async def query_advisories(
        self,
        ecosystem: Optional[str] = None,
        severity: Optional[str] = None,
        package: Optional[str] = None,
        cve_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[GitHubAdvisory]:
        """
        查询安全公告

        Args:
            ecosystem: 生态系统（MAVEN, NPM, PIP等）
            severity: 严重程度（CRITICAL, HIGH, MEDIUM, LOW）
            package: 包名
            cve_id: CVE ID
            limit: 返回数量限制

        Returns:
            GitHubAdvisory列表
        """
        self.stats["total_queries"] += 1

        # 检查缓存
        cache_key = self._cache_key("advisories", ecosystem, severity, package, cve_id)
        cached = self._get_cached(cache_key)
        if cached:
            return [self._parse_advisory(a) for a in cached]

        # 构建查询参数
        params = {
            "per_page": min(limit, 100),
            "type": "reviewed",  # 只返回已审核的公告
        }

        if ecosystem:
            params["ecosystem"] = ecosystem.upper()
        if severity:
            params["severity"] = severity.upper()
        if cve_id:
            params["cve_id"] = cve_id

        # 如果指定了包名，需要使用GraphQL API
        if package and self.github_token:
            return await self._query_package_graphql(package, ecosystem, severity)

        # 使用REST API
        result = await self._api_request(self.REST_API, params=params)

        if not result:
            return []

        advisories = []
        for item in result:
            try:
                advisory = self._parse_advisory(item)
                advisories.append(advisory)
                self.stats["advisories_found"] += 1
            except Exception as e:
                logger.warning(f"解析公告失败: {e}")

        # 缓存结果
        self._set_cache(cache_key, result)

        return advisories

    async def _query_package_graphql(
        self, package: str, ecosystem: Optional[str] = None, severity: Optional[str] = None
    ) -> List[GitHubAdvisory]:
        """使用GraphQL API查询特定包"""

        # GraphQL查询
        query = """
        query($ecosystem: SecurityAdvisoryEcosystem, $package: String!, $first: Int!) {
            securityVulnerabilities(
                ecosystem: $ecosystem,
                package: $package,
                first: $first
            ) {
                nodes {
                    advisory {
                        ghsaId
                        summary
                        description
                        severity
                        publishedAt
                        updatedAt
                        withdrawnAt
                        identifiers {
                            type
                            value
                        }
                        cvss {
                            score
                            vectorString
                        }
                        cwes(first: 10) {
                            nodes {
                                cweId
                                name
                            }
                        }
                        references {
                            url
                        }
                    }
                    package {
                        ecosystem
                        name
                    }
                    vulnerableVersionRange
                    firstPatchedVersion {
                        identifier
                    }
                }
            }
        }
        """

        variables = {"package": package, "first": 100}

        if ecosystem:
            variables["ecosystem"] = ecosystem.upper()

        result = await self._api_request(
            self.GRAPHQL_API, method="POST", json_data={"query": query, "variables": variables}
        )

        if not result or "data" not in result:
            return []

        advisories = []
        nodes = result.get("data", {}).get("securityVulnerabilities", {}).get("nodes", [])

        for node in nodes:
            adv_data = node.get("advisory", {})
            if not adv_data:
                continue

            # 转换格式
            parsed = {
                "ghsa_id": adv_data.get("ghsaId"),
                "summary": adv_data.get("summary"),
                "description": adv_data.get("description"),
                "severity": adv_data.get("severity"),
                "published_at": adv_data.get("publishedAt"),
                "updated_at": adv_data.get("updatedAt"),
                "identifiers": adv_data.get("identifiers", []),
                "cvss": adv_data.get("cvss"),
                "cwes": [cwe.get("cweId") for cwe in adv_data.get("cwes", {}).get("nodes", [])],
                "references": adv_data.get("references", []),
                "vulnerabilities": [
                    {
                        "package": node.get("package", {}),
                        "vulnerable_version_range": node.get("vulnerableVersionRange"),
                        "first_patched_version": node.get("firstPatchedVersion"),
                    }
                ],
            }

            # 如果指定了严重程度，过滤
            if severity and parsed["severity"] != severity.upper():
                continue

            try:
                advisory = self._parse_advisory(parsed)
                advisories.append(advisory)
                self.stats["advisories_found"] += 1
            except Exception as e:
                logger.warning(f"解析GraphQL公告失败: {e}")

        return advisories

    async def query_package(
        self, package_name: str, ecosystem: str = "MAVEN", include_all_severities: bool = True
    ) -> List[GitHubAdvisory]:
        """
        查询特定包的安全公告

        Args:
            package_name: 包名（如 com.squareup.okhttp3:okhttp）
            ecosystem: 生态系统
            include_all_severities: 是否包含所有严重程度

        Returns:
            相关安全公告列表
        """
        return await self.query_advisories(package=package_name, ecosystem=ecosystem)

    async def query_cve(self, cve_id: str) -> Optional[GitHubAdvisory]:
        """
        通过CVE ID查询安全公告

        Args:
            cve_id: CVE ID（如 CVE-2023-12345）

        Returns:
            GitHubAdvisory或None
        """
        advisories = await self.query_advisories(cve_id=cve_id, limit=1)
        return advisories[0] if advisories else None

    def query_cve_sync(self, cve_id: str) -> Optional[GitHubAdvisory]:
        """同步查询CVE"""
        self.stats["total_queries"] += 1

        cache_key = self._cache_key("cve", cve_id)
        cached = self._get_cached(cache_key)
        if cached:
            return self._parse_advisory(cached[0]) if cached else None

        result = self._api_request_sync(self.REST_API, params={"cve_id": cve_id, "per_page": 1})

        if not result or len(result) == 0:
            return None

        self._set_cache(cache_key, result)
        self.stats["advisories_found"] += 1

        return self._parse_advisory(result[0])

    async def scan_dependencies(
        self, dependencies: List[str], ecosystem: str = "MAVEN"
    ) -> Dict[str, List[GitHubAdvisory]]:
        """
        扫描依赖列表中的已知漏洞

        Args:
            dependencies: 依赖列表（格式：name:version 或 group:artifact:version）
            ecosystem: 生态系统

        Returns:
            {依赖名: [漏洞列表]}
        """
        results: Dict[str, List[GitHubAdvisory]] = {}

        # 解析依赖
        packages = set()
        for dep in dependencies:
            parts = dep.split(":")
            if len(parts) >= 2:
                # Maven格式: group:artifact:version 或 group:artifact
                if ecosystem == "MAVEN" and len(parts) >= 2:
                    packages.add(f"{parts[0]}:{parts[1]}")
                else:
                    packages.add(parts[0])
            else:
                # 尝试从映射表查找
                mapped = self.ANDROID_LIB_MAPPING.get(dep.lower())
                if mapped:
                    packages.add(mapped)
                else:
                    packages.add(dep)

        # 并行查询
        tasks = [self.query_package(pkg, ecosystem) for pkg in packages]

        package_results = await asyncio.gather(*tasks, return_exceptions=True)

        for pkg, advisories in zip(packages, package_results):
            if isinstance(advisories, Exception):
                logger.warning(f"查询 {pkg} 失败: {advisories}")
                continue
            if advisories:
                results[pkg] = advisories

        return results

    async def scan_apk_dependencies(
        self, library_names: List[str]
    ) -> Dict[str, List[GitHubAdvisory]]:
        """
        扫描APK中提取的库名

        Args:
            library_names: 从APK提取的库名列表

        Returns:
            发现的漏洞
        """
        # 将库名映射到Maven包名
        mapped_packages = []
        for lib in library_names:
            # 清理库名
            clean_name = lib.lower().replace("-", "").replace("_", "")

            # 查找映射
            for key, value in self.ANDROID_LIB_MAPPING.items():
                if key.replace("-", "").replace("_", "") in clean_name:
                    mapped_packages.append(value)
                    break
            else:
                # 如果没有映射，尝试原始名称
                mapped_packages.append(lib)

        return await self.scan_dependencies(mapped_packages, "MAVEN")

    async def get_recent_critical(
        self, ecosystem: Optional[str] = None, days: int = 30, limit: int = 50
    ) -> List[GitHubAdvisory]:
        """
        获取最近的严重漏洞

        Args:
            ecosystem: 限定生态系统
            days: 最近多少天
            limit: 返回数量

        Returns:
            严重漏洞列表
        """
        advisories = await self.query_advisories(
            ecosystem=ecosystem, severity="CRITICAL", limit=limit
        )

        # 按时间过滤
        cutoff = datetime.now() - timedelta(days=days)
        recent = []

        for adv in advisories:
            if adv.published_at:
                try:
                    pub_date = datetime.fromisoformat(adv.published_at.replace("Z", "+00:00"))
                    if pub_date.replace(tzinfo=None) >= cutoff:
                        recent.append(adv)
                except Exception:
                    recent.append(adv)

        return recent

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self.stats,
            "rate_limit_remaining": self._rate_limit_remaining,
            "cache_enabled": self.enable_cache,
            "has_token": bool(self.github_token),
        }


# 便捷函数
def create_github_analyzer(**kwargs: Any) -> GitHubAdvisoryAnalyzer:
    """创建GitHub Advisory分析器实例"""
    return GitHubAdvisoryAnalyzer(**kwargs)


# 测试入口
if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO)

    async def main() -> None:
        analyzer = GitHubAdvisoryAnalyzer()

        if len(sys.argv) > 1:
            query = sys.argv[1]

            # 判断查询类型
            if query.startswith("CVE-"):
                print(f"\n=== 查询CVE: {query} ===\n")
                advisory = await analyzer.query_cve(query)
                if advisory:
                    print(f"GHSA ID: {advisory.ghsa_id}")
                    print(f"严重程度: {advisory.severity}")
                    print(f"摘要: {advisory.summary}")
                    print(f"CVSS评分: {advisory.cvss_score}")
                else:
                    print("未找到相关公告")
            else:
                print(f"\n=== 查询包: {query} ===\n")
                advisories = await analyzer.query_package(query)
                print(f"发现 {len(advisories)} 个安全公告")
                for adv in advisories[:5]:
                    print(f"\n- {adv.ghsa_id} ({adv.severity})")
                    print(f"  {adv.summary[:100]}...")
        else:
            # 演示：获取最近的严重漏洞
            print("\n=== 最近30天严重漏洞 (Maven) ===\n")
            critical = await analyzer.get_recent_critical("MAVEN", days=30, limit=10)
            for adv in critical:
                print(f"- {adv.ghsa_id}: {adv.summary[:60]}...")

        print(f"\n统计: {analyzer.get_stats()}")

    asyncio.run(main())
