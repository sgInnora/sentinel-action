"""
VirusTotal API v3 集成分析器
Innora-Sentinel OSINT情报集成 - P0-T1.1

功能特性：
- 自动缓存（Redis + 24小时TTL）
- 智能重试（指数退避）
- 速率限制处理
- APK专用增强（权限、行为、签名）
- 大文件支持（>32MB）

参考来源：
- VirusTotal官方文档 (https://docs.virustotal.com/reference/overview)
- vt-py官方SDK (https://github.com/VirusTotal/vt-py)
- MobSF集成案例
"""

import asyncio
import hashlib
import json
import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


logger = logging.getLogger(__name__)

# 尝试导入vt-py，如果不存在则使用requests回退
try:
    import vt

    VT_SDK_AVAILABLE = True
except ImportError:
    VT_SDK_AVAILABLE = False
    logger.warning("vt-py未安装，使用requests回退模式")

try:
    import redis

    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    logger.warning("redis未安装，使用内存缓存")

import requests


class ThreatLevel(Enum):
    """威胁等级"""

    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class VirusTotalFinding:
    """VirusTotal检测结果数据模型"""

    file_hash: str
    file_name: Optional[str] = None
    file_size: Optional[int] = None
    file_type: Optional[str] = None

    # 扫描统计
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    undetected_count: int = 0
    total_engines: int = 0

    # 威胁评估
    threat_level: ThreatLevel = ThreatLevel.CLEAN
    detection_ratio: str = "0/0"
    confidence: float = 0.0

    # 详细结果
    malicious_verdicts: List[str] = field(default_factory=list)
    suspicious_verdicts: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    # APK专用
    android_permissions: List[str] = field(default_factory=list)
    android_activities: List[str] = field(default_factory=list)
    android_services: List[str] = field(default_factory=list)
    android_receivers: List[str] = field(default_factory=list)
    signature_info: Dict[str, Any] = field(default_factory=dict)
    behaviour_summary: Dict[str, Any] = field(default_factory=dict)

    # 元数据
    scan_date: Optional[str] = None
    permalink: Optional[str] = None
    source: str = "virustotal"  # cache, virustotal, new_scan
    cached: bool = False

    def __post_init__(self) -> None:
        """计算派生字段"""
        if self.total_engines > 0:
            self.detection_ratio = f"{self.malicious_count}/{self.total_engines}"
            detection_rate = self.malicious_count / self.total_engines

            if detection_rate > 0.5:
                self.threat_level = ThreatLevel.CRITICAL
                self.confidence = 0.95
            elif detection_rate > 0.3:
                self.threat_level = ThreatLevel.HIGH
                self.confidence = 0.85
            elif detection_rate > 0.1:
                self.threat_level = ThreatLevel.MEDIUM
                self.confidence = 0.70
            elif detection_rate > 0.02:
                self.threat_level = ThreatLevel.LOW
                self.confidence = 0.50
            else:
                self.threat_level = ThreatLevel.CLEAN
                self.confidence = 0.90

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_hash": self.file_hash,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "file_type": self.file_type,
            "malicious_count": self.malicious_count,
            "suspicious_count": self.suspicious_count,
            "harmless_count": self.harmless_count,
            "total_engines": self.total_engines,
            "threat_level": self.threat_level.value,
            "detection_ratio": self.detection_ratio,
            "confidence": self.confidence,
            "malicious_verdicts": self.malicious_verdicts,
            "suspicious_verdicts": self.suspicious_verdicts,
            "tags": self.tags,
            "android_permissions": self.android_permissions,
            "signature_info": self.signature_info,
            "behaviour_summary": self.behaviour_summary,
            "scan_date": self.scan_date,
            "permalink": self.permalink,
            "source": self.source,
            "cached": self.cached,
        }


class MemoryCache:
    """内存缓存（Redis不可用时使用）"""

    def __init__(self, ttl: int = 86400) -> None:
        self.cache: Dict[str, Dict[str, Any]] = {}
        self.ttl = ttl

    def get(self, key: str) -> Optional[Dict]:
        if key in self.cache:
            entry = self.cache[key]
            if time.time() - entry["timestamp"] < self.ttl:
                return entry["data"]
            del self.cache[key]
        return None

    def set(self, key: str, data: Dict) -> None:
        self.cache[key] = {"data": data, "timestamp": time.time()}

    def delete(self, key: str) -> None:
        if key in self.cache:
            del self.cache[key]


def retry_with_backoff(
    max_retries: int = 3,
    initial_delay: float = 1.0,
    backoff_factor: float = 2.0,
    retry_exceptions: tuple = (requests.RequestException,),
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
                        logger.warning(f"尝试 {attempt + 1} 失败: {e}, {delay}秒后重试...")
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
                        logger.warning(f"尝试 {attempt + 1} 失败: {e}, {delay}秒后重试...")
                        await asyncio.sleep(delay)
                        delay *= backoff_factor
                    else:
                        raise
            raise last_exception

        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper

    return decorator


class VirusTotalAnalyzer:
    """
    VirusTotal API v3 集成分析器

    特性：
    - 支持同步和异步API
    - 自动缓存（Redis优先，内存回退）
    - 智能重试机制
    - APK专用分析增强
    - 速率限制处理

    使用示例：
        analyzer = VirusTotalAnalyzer(api_key="your_key")

        # 同步分析
        result = analyzer.analyze_file("sample.apk")

        # 异步分析
        result = await analyzer.analyze_file_async("sample.apk")

        # APK专用分析
        result = await analyzer.analyze_apk("sample.apk")
    """

    # API配置
    API_BASE_URL = "https://www.virustotal.com/api/v3"
    DEFAULT_TIMEOUT = 60
    MAX_FILE_SIZE_DIRECT = 32 * 1024 * 1024  # 32MB

    def __init__(
        self,
        api_key: Optional[str] = None,
        redis_url: Optional[str] = None,
        cache_ttl: int = 86400,
        max_retries: int = 3,
        timeout: int = 60,
    ):
        """
        初始化VirusTotal分析器

        Args:
            api_key: VirusTotal API密钥，默认从环境变量读取
            redis_url: Redis连接URL，默认从环境变量读取
            cache_ttl: 缓存过期时间（秒），默认24小时
            max_retries: 最大重试次数
            timeout: API请求超时时间
        """
        self.api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY")
        if not self.api_key:
            logger.warning("VirusTotal API密钥未配置，某些功能可能不可用")

        self.max_retries = max_retries
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.cache_prefix = "innora:vt:"

        # 初始化缓存
        redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0")
        if REDIS_AVAILABLE:
            try:
                self.redis = redis.from_url(redis_url)
                self.redis.ping()
                self.cache = None  # 使用Redis
                logger.info("VirusTotal: Redis缓存已连接")
            except redis.ConnectionError:
                logger.warning("Redis连接失败，使用内存缓存")
                self.redis = None
                self.cache = MemoryCache(ttl=cache_ttl)
        else:
            self.redis = None
            self.cache = MemoryCache(ttl=cache_ttl)

        # 初始化HTTP会话
        self.session = requests.Session()
        self.session.headers.update(
            {
                "x-apikey": self.api_key or "",
                "User-Agent": "Innora-Sentinel/1.0",
                "Accept": "application/json",
            }
        )

        # 统计
        self.stats = {
            "total_requests": 0,
            "cache_hits": 0,
            "api_calls": 0,
            "new_uploads": 0,
            "errors": 0,
        }

    def _compute_hash(self, file_path: str, algorithm: str = "sha256") -> str:
        """计算文件哈希"""
        hash_func = hashlib.new(algorithm)
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                hash_func.update(chunk)
        return hash_func.hexdigest()

    def _get_cached(self, file_hash: str) -> Optional[Dict]:
        """获取缓存结果"""
        key = f"{self.cache_prefix}{file_hash}"

        if self.redis:
            data = self.redis.get(key)
            if data:
                logger.debug(f"缓存命中: {file_hash[:16]}...")
                self.stats["cache_hits"] += 1
                return json.loads(data)
        elif self.cache:
            data = self.cache.get(file_hash)
            if data:
                logger.debug(f"内存缓存命中: {file_hash[:16]}...")
                self.stats["cache_hits"] += 1
                return data

        return None

    def _set_cache(self, file_hash: str, data: Dict) -> None:
        """存储缓存结果"""
        key = f"{self.cache_prefix}{file_hash}"

        if self.redis:
            self.redis.setex(key, self.cache_ttl, json.dumps(data, default=str))
        elif self.cache:
            self.cache.set(file_hash, data)

        logger.debug(f"缓存存储: {file_hash[:16]}...")

    def _parse_scan_result(
        self, data: Dict, file_hash: str, source: str = "virustotal"
    ) -> VirusTotalFinding:
        """解析VT扫描结果"""
        attrs = data.get("data", {}).get("attributes", {}) or data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        results = attrs.get("last_analysis_results", {})

        # 提取恶意和可疑检测
        malicious_verdicts = []
        suspicious_verdicts = []

        for engine, result in results.items():
            if result.get("category") == "malicious":
                malicious_verdicts.append(f"{engine}: {result.get('result', 'detected')}")
            elif result.get("category") == "suspicious":
                suspicious_verdicts.append(f"{engine}: {result.get('result', 'suspicious')}")

        # 解析Android信息
        android_info = attrs.get("androguard", {})
        permissions = android_info.get("permissions", [])
        if isinstance(permissions, dict):
            permissions = list(permissions.keys())

        return VirusTotalFinding(
            file_hash=file_hash,
            file_name=(
                attrs.get("meaningful_name") or attrs.get("names", [""])[0]
                if attrs.get("names")
                else None
            ),
            file_size=attrs.get("size"),
            file_type=attrs.get("type_description") or attrs.get("magic"),
            malicious_count=stats.get("malicious", 0),
            suspicious_count=stats.get("suspicious", 0),
            harmless_count=stats.get("harmless", 0),
            undetected_count=stats.get("undetected", 0),
            total_engines=sum(stats.values()) if stats else 0,
            malicious_verdicts=malicious_verdicts[:10],  # 限制数量
            suspicious_verdicts=suspicious_verdicts[:10],
            tags=attrs.get("tags", []),
            android_permissions=permissions,
            android_activities=android_info.get("activities", []),
            android_services=android_info.get("services", []),
            android_receivers=android_info.get("receivers", []),
            scan_date=attrs.get("last_analysis_date"),
            permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
            source=source,
        )

    @retry_with_backoff(max_retries=3, initial_delay=2.0)
    def _api_get(self, endpoint: str) -> Dict:
        """执行GET请求（带重试）"""
        url = f"{self.API_BASE_URL}{endpoint}"
        self.stats["api_calls"] += 1

        response = self.session.get(url, timeout=self.timeout)

        if response.status_code == 429:
            # 速率限制
            reset_time = int(response.headers.get("X-RateLimit-Reset", 60))
            logger.warning(f"VT速率限制，等待{reset_time}秒...")
            time.sleep(min(reset_time, 60))
            response = self.session.get(url, timeout=self.timeout)

        response.raise_for_status()
        return response.json()

    @retry_with_backoff(max_retries=3, initial_delay=2.0)
    def _api_post_file(self, file_path: str) -> Dict:
        """上传文件进行扫描"""
        file_size = Path(file_path).stat().st_size
        self.stats["new_uploads"] += 1

        # 大文件需要先获取上传URL
        if file_size > self.MAX_FILE_SIZE_DIRECT:
            url_response = self.session.get(
                f"{self.API_BASE_URL}/files/upload_url", timeout=self.timeout
            )
            url_response.raise_for_status()
            upload_url = url_response.json()["data"]
        else:
            upload_url = f"{self.API_BASE_URL}/files"

        with open(file_path, "rb") as f:
            files = {"file": (Path(file_path).name, f)}
            response = self.session.post(
                upload_url,
                files=files,
                timeout=self.timeout * 3,  # 上传超时更长
            )

        response.raise_for_status()
        return response.json()

    def analyze_hash(self, file_hash: str, use_cache: bool = True) -> VirusTotalFinding:
        """
        通过哈希查询VirusTotal报告

        Args:
            file_hash: 文件哈希（SHA-256/SHA-1/MD5）
            use_cache: 是否使用缓存

        Returns:
            VirusTotalFinding对象
        """
        self.stats["total_requests"] += 1

        # 检查缓存
        if use_cache:
            cached = self._get_cached(file_hash)
            if cached:
                finding = self._parse_scan_result(cached, file_hash, source="cache")
                finding.cached = True
                return finding

        try:
            data = self._api_get(f"/files/{file_hash}")

            # 存储缓存
            self._set_cache(file_hash, data)

            return self._parse_scan_result(data, file_hash)

        except requests.HTTPError as e:
            if e.response.status_code == 404:
                logger.info(f"VT未找到文件: {file_hash[:16]}...")
                return VirusTotalFinding(file_hash=file_hash, source="not_found")
            self.stats["errors"] += 1
            raise

    def analyze_file(
        self,
        file_path: str,
        use_cache: bool = True,
        upload_if_missing: bool = False,
        wait_for_result: bool = True,
    ) -> VirusTotalFinding:
        """
        分析文件

        Args:
            file_path: 文件路径
            use_cache: 是否使用缓存
            upload_if_missing: VT没有报告时是否上传
            wait_for_result: 上传后是否等待扫描完成

        Returns:
            VirusTotalFinding对象
        """
        if not Path(file_path).exists():
            raise FileNotFoundError(f"文件不存在: {file_path}")

        # 计算哈希
        file_hash = self._compute_hash(file_path)

        # 查询现有报告
        result = self.analyze_hash(file_hash, use_cache=use_cache)

        # 如果没有报告且允许上传
        if result.source == "not_found" and upload_if_missing:
            logger.info(f"上传新文件到VT: {file_path}")

            upload_result = self._api_post_file(file_path)
            analysis_id = upload_result["data"]["id"]

            if wait_for_result:
                # 等待扫描完成（最多5分钟）
                for _ in range(30):
                    time.sleep(10)
                    try:
                        analysis = self._api_get(f"/analyses/{analysis_id}")
                        if analysis["data"]["attributes"]["status"] == "completed":
                            break
                    except Exception:
                        pass

                # 获取最终报告
                result = self.analyze_hash(file_hash, use_cache=False)
                result.source = "new_scan"
            else:
                result = VirusTotalFinding(
                    file_hash=file_hash,
                    file_name=Path(file_path).name,
                    file_size=Path(file_path).stat().st_size,
                    source="uploading",
                )

        return result

    def analyze_apk(
        self, apk_path: str, use_cache: bool = True, include_behaviour: bool = True
    ) -> VirusTotalFinding:
        """
        APK专用分析（增强版）

        额外获取：
        - Android权限详情
        - 行为分析摘要
        - 签名信息

        Args:
            apk_path: APK文件路径
            use_cache: 是否使用缓存
            include_behaviour: 是否包含行为分析

        Returns:
            增强的VirusTotalFinding对象
        """
        # 基础分析
        result = self.analyze_file(apk_path, use_cache=use_cache)

        if result.source in ("not_found", "uploading"):
            return result

        file_hash = result.file_hash

        # 获取行为分析
        if include_behaviour:
            try:
                behaviour = self._api_get(f"/files/{file_hash}/behaviour_summary")
                result.behaviour_summary = behaviour.get("data", {})
            except Exception as e:
                logger.debug(f"获取行为分析失败: {e}")

        # 获取签名信息
        try:
            sig_info = self._api_get(f"/files/{file_hash}/signature_info")
            result.signature_info = sig_info.get("data", {})
        except Exception as e:
            logger.debug(f"获取签名信息失败: {e}")

        return result

    # ============ 异步API ============

    async def analyze_hash_async(self, file_hash: str, use_cache: bool = True) -> VirusTotalFinding:
        """异步哈希查询"""
        if not VT_SDK_AVAILABLE:
            # 回退到同步方法
            return self.analyze_hash(file_hash, use_cache)

        self.stats["total_requests"] += 1

        # 检查缓存
        if use_cache:
            cached = self._get_cached(file_hash)
            if cached:
                finding = self._parse_scan_result(cached, file_hash, source="cache")
                finding.cached = True
                return finding

        async with vt.Client(self.api_key) as client:
            try:
                file_obj = await client.get_object_async(f"/files/{file_hash}")

                data = {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": file_obj.last_analysis_stats,
                            "last_analysis_results": file_obj.last_analysis_results,
                            "last_analysis_date": str(file_obj.last_analysis_date),
                            "size": getattr(file_obj, "size", None),
                            "type_description": getattr(file_obj, "type_description", None),
                            "names": getattr(file_obj, "names", []),
                            "tags": getattr(file_obj, "tags", []),
                            "androguard": getattr(file_obj, "androguard", {}),
                        }
                    }
                }

                self._set_cache(file_hash, data)
                self.stats["api_calls"] += 1

                return self._parse_scan_result(data, file_hash)

            except vt.APIError as e:
                if e.code == "NotFoundError":
                    return VirusTotalFinding(file_hash=file_hash, source="not_found")
                self.stats["errors"] += 1
                raise

    async def analyze_file_async(
        self, file_path: str, use_cache: bool = True, upload_if_missing: bool = False
    ) -> VirusTotalFinding:
        """异步文件分析"""
        if not Path(file_path).exists():
            raise FileNotFoundError(f"文件不存在: {file_path}")

        file_hash = self._compute_hash(file_path)
        result = await self.analyze_hash_async(file_hash, use_cache)

        if result.source == "not_found" and upload_if_missing and VT_SDK_AVAILABLE:
            async with vt.Client(self.api_key) as client:
                with open(file_path, "rb") as f:
                    analysis = await client.scan_file_async(f)

                # 等待完成
                for _ in range(30):
                    await asyncio.sleep(10)
                    analysis = await client.get_object_async(f"/analyses/{analysis.id}")
                    if analysis.status == "completed":
                        break

                result = await self.analyze_hash_async(file_hash, use_cache=False)
                result.source = "new_scan"

        return result

    async def analyze_apk_async(self, apk_path: str, use_cache: bool = True) -> VirusTotalFinding:
        """异步APK分析"""
        result = await self.analyze_file_async(apk_path, use_cache)

        if result.source in ("not_found", "uploading"):
            return result

        file_hash = result.file_hash

        if VT_SDK_AVAILABLE:
            async with vt.Client(self.api_key) as client:
                try:
                    behaviour = await client.get_json_async(f"/files/{file_hash}/behaviour_summary")
                    result.behaviour_summary = behaviour.get("data", {})
                except vt.APIError:
                    pass

                try:
                    sig = await client.get_json_async(f"/files/{file_hash}/signature_info")
                    result.signature_info = sig.get("data", {})
                except vt.APIError:
                    pass

        return result

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self.stats,
            "cache_hit_rate": (
                self.stats["cache_hits"] / self.stats["total_requests"] * 100
                if self.stats["total_requests"] > 0
                else 0
            ),
        }

    def clear_cache(self, file_hash: Optional[str] = None) -> None:
        """清除缓存"""
        if file_hash:
            key = f"{self.cache_prefix}{file_hash}"
            if self.redis:
                self.redis.delete(key)
            elif self.cache:
                self.cache.delete(file_hash)
        else:
            if self.redis:
                keys = self.redis.keys(f"{self.cache_prefix}*")
                if keys:
                    self.redis.delete(*keys)
            elif self.cache:
                self.cache.cache.clear()


# 便捷函数
def create_virustotal_analyzer(api_key: Optional[str] = None, **kwargs: Any) -> VirusTotalAnalyzer:
    """创建VirusTotal分析器实例"""
    return VirusTotalAnalyzer(api_key=api_key, **kwargs)


# 测试入口
if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO)

    analyzer = VirusTotalAnalyzer()

    if len(sys.argv) > 1:
        file_path = sys.argv[1]

        if file_path.endswith(".apk"):
            result = analyzer.analyze_apk(file_path)
        else:
            result = analyzer.analyze_file(file_path)

        print("\n=== VirusTotal分析结果 ===")
        print(f"文件哈希: {result.file_hash}")
        print(f"威胁等级: {result.threat_level.value}")
        print(f"检测率: {result.detection_ratio}")
        print(f"置信度: {result.confidence:.2%}")
        print(f"来源: {result.source}")

        if result.malicious_verdicts:
            print(f"\n恶意检测 ({len(result.malicious_verdicts)}):")
            for v in result.malicious_verdicts[:5]:
                print(f"  - {v}")

        if result.android_permissions:
            print(f"\nAndroid权限 ({len(result.android_permissions)}):")
            for p in result.android_permissions[:5]:
                print(f"  - {p}")

        print(f"\n链接: {result.permalink}")
        print(f"\n统计: {analyzer.get_stats()}")
    else:
        print("用法: python virustotal_analyzer.py <file_path>")
