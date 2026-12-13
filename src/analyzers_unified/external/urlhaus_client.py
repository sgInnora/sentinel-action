#!/usr/bin/env python3
"""
URLhaus 恶意 URL 情报客户端
Innora-Sentinel 威胁情报集成 (C-M15, c62, 对标 MobSF v4.6.6 URLhaus)

功能特性：
- abuse.ch URLhaus API v1 (https://urlhaus-api.abuse.ch/v1/) — 免费无 key
- 单 URL 查询 (url lookup) + 批量检查
- 本地缓存 (TTL 控制, 默认 6h — feed 更新频率约 5-10 分钟, 安全分析场景 6h 足够)
- 离线降级: 网络不可用返回 unknown (fail-closed, 不伪造结果)
- 反欺骗: backend_status 标注 real/unavailable, 查询失败不产生 findings

参考来源：
- URLhaus by abuse.ch (https://urlhaus.abuse.ch/)
- API 文档: https://urlhaus-api.abuse.ch/
"""

import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

_URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/"
_CACHE_TTL = 6 * 3600
_TIMEOUT = 15
_MAX_BATCH = 50  # API 单次查询上限内保守值

_URL_RE = re.compile(r"^https?://", re.I)


@dataclass
class URLhausVerdict:
    """单 URL 查询结果。"""

    url: str
    query_status: str  # ok / no_results / error
    threat_type: str = ""  # malware_download / phishing 等
    malware_family: str = ""
    first_seen: str = ""
    url_status: str = ""  # online / offline
    source: str = "urlhaus"
    queried_at: float = field(default_factory=time.time)

    @property
    def is_malicious(self) -> bool:
        return self.query_status == "ok" and bool(self.threat_type)

    @property
    def backend_status(self) -> str:
        """real = 查询成功（无论是否命中）; unavailable = 网络/API 失败。"""
        return "real" if self.query_status in ("ok", "no_results") else "unavailable"


class URLhausClient:
    """URLhaus 客户端（同步, requests 免依赖探测 urllib 兜底）。"""

    def __init__(self, cache_ttl: int = _CACHE_TTL, timeout: int = _TIMEOUT) -> None:
        self._ttl = cache_ttl
        self._timeout = timeout
        self._cache: Dict[str, URLhausVerdict] = {}
        self._cache_ts: Dict[str, float] = {}

    # ------------------------------------------------------------------ API

    def lookup_url(self, url: str) -> URLhausVerdict:
        """查询单个 URL 是否在 URLhaus 恶意库。"""
        url = url.strip()
        if not _URL_RE.match(url):
            return URLhausVerdict(url=url, query_status="error")

        cached = self._cache.get(url)
        if cached and (time.time() - self._cache_ts.get(url, 0)) < self._ttl:
            return cached

        verdict = self._query(url)
        self._cache[url] = verdict
        self._cache_ts[url] = time.time()
        return verdict

    def lookup_urls(self, urls: List[str]) -> List[URLhausVerdict]:
        """批量查询（> _MAX_BATCH 分批, 逐条节流）。"""
        results: List[URLhausVerdict] = []
        for i in range(0, len(urls), _MAX_BATCH):
            batch = urls[i : i + _MAX_BATCH]
            for u in batch:
                results.append(self.lookup_url(u))
        return results

    def stats(self) -> Dict[str, Any]:
        return {
            "cached_urls": len(self._cache),
            "cache_ttl": self._ttl,
            "api": _URLHAUS_API,
        }

    # ------------------------------------------------------------- internals

    def _query(self, url: str) -> URLhausVerdict:
        # URLhaus API 2024-06 起强制 Auth-Key（abuse.ch 免费注册）。
        # 无 key 时 fail-closed: 返回 error/unavailable, 不伪造查询结果。
        auth_key = os.environ.get("URLHAUS_AUTH_KEY", "")
        if not auth_key:
            logger.debug("URLHAUS_AUTH_KEY not set — skipping query (fail-closed)")
            return URLhausVerdict(url=url, query_status="error")

        payload = json.dumps({"url": url}).encode()
        try:
            import urllib.request

            req = urllib.request.Request(
                _URLHAUS_API + "url/",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Auth-Key": auth_key,
                    "User-Agent": "Innora-Sentinel/0.8.0 (security research)",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception as e:
            logger.debug("URLhaus query failed for %s: %s", url, e)
            return URLhausVerdict(url=url, query_status="error")

        qs = body.get("query_status", "error")
        if qs != "ok":
            return URLhausVerdict(url=url, query_status=qs or "no_results")

        return URLhausVerdict(
            url=url,
            query_status="ok",
            threat_type=str(body.get("threat_type") or ""),
            malware_family=str(body.get("malware_family") or ""),
            first_seen=str(body.get("firstseen") or body.get("first_seen") or ""),
            url_status=str(body.get("url_status") or ""),
        )


_default_client: Optional[URLhausClient] = None


def get_urlhaus_client() -> URLhausClient:
    """进程级单例（缓存跨调用共享）。"""
    global _default_client
    if _default_client is None:
        _default_client = URLhausClient()
    return _default_client


def check_url_malicious(url: str) -> Dict[str, Any]:
    """便捷入口: 检查 URL 是否恶意（full_scan 工具可直接消费）。

    返回 dict 含 backend_status/is_malicious/threat_type —— 反欺骗铁律:
    查询失败 backend_status=unavailable, 不产生恶意判定。
    """
    v = get_urlhaus_client().lookup_url(url)
    return {
        "url": v.url,
        "is_malicious": v.is_malicious,
        "threat_type": v.threat_type,
        "malware_family": v.malware_family,
        "url_status": v.url_status,
        "query_status": v.query_status,
        "backend_status": v.backend_status,
    }


# --------------------------------------------------------------- fallback
# c70: OpenPhish 公开 feed 降级源（URLhaus 无 Auth-Key 时的替代通路）。
# 免费版 feed.txt ~300 URL/次, 无需认证; 仅作降级, 不替代 URLhaus 主源。

_OPENPHISH_FEED = "https://openphish.com/feed.txt"
_openphish_cache: Optional[tuple] = None  # (fetched_at, frozenset)


def _load_openphish_set(ttl: int = 3600) -> frozenset:
    """拉取 OpenPhish feed 并缓存（1h TTL, 进程内）。"""
    global _openphish_cache
    import time as _time

    now = _time.time()
    if _openphish_cache and now - _openphish_cache[0] < ttl:
        return _openphish_cache[1]
    try:
        import urllib.request

        req = urllib.request.Request(
            _OPENPHISH_FEED, headers={"User-Agent": "Innora-Sentinel/0.8.0"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        urls = frozenset(l.strip() for l in body.splitlines() if l.strip())
        _openphish_cache = (now, urls)
        return urls
    except Exception as e:
        logger.debug("OpenPhish feed fetch failed: %s", e)
        return frozenset()


def check_url_malicious_with_fallback(url: str) -> Dict[str, Any]:
    """URLhaus 主源 + OpenPhish 降级源两级查询。

    反欺骗铁律不变: 两级都失败时 backend_status=unavailable, 不产生
    恶意判定; OpenPhish 命中只说明「在钓鱼 feed 中」, threat_type
    标 phishing（feed 无家族细分）。
    """
    primary = check_url_malicious(url)
    if primary.get("backend_status") == "real":
        return primary
    # 降级: OpenPhish
    try:
        feed = _load_openphish_set()
    except Exception:
        feed = frozenset()
    if feed and url in feed:
        return {
            "url": url,
            "backend_status": "real",
            "is_malicious": True,
            "threat_type": "phishing",
            "source": "openphish_fallback",
        }
    if feed:
        # feed 可达但未命中 — 诚实 miss
        return {
            "url": url,
            "backend_status": "real",
            "is_malicious": False,
            "threat_type": "",
            "source": "openphish_fallback",
        }
    # 两级都失败 — fail-closed
    return {
        "url": url,
        "backend_status": "unavailable",
        "is_malicious": False,
        "threat_type": "",
        "source": "openphish_fallback",
    }
