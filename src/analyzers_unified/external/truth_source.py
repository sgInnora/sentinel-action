"""外部真值源（truth source）— c74 自证循环防线①。

用途: 为 FP 判定/检测器验证提供与被测实现来源隔离的外部真值。

来源隔离声明（c73 大反思 think_round2 裁决）:
- 本模块的真值源是 OpenPhish 社区版 feed（openphish.com/feed.txt）。
- Sentinel 的钓鱼/URL 检测实现（secret_scan/URLhausClient/
  ThreatIntelProvider）**从未引用 OpenPhish 数据**——检测规则来自
  CWE/OWASP 模式与 FP 抽样, 与 feed 无同源关系。
- 因此用 OpenPhish 命中/未命中作为检测器外部验证不构成同源循环。
- 已知局限: 社区版 feed 仅 URL 无标签/家族归因; 覆盖面是活跃
  钓鱼子集非全量。

反欺骗铁律: feed 不可达时返回 backend_status=unavailable, 不产生
任何真值判定。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from src.analyzers_unified.external.urlhaus_client import _load_openphish_set


logger = logging.getLogger(__name__)

TRUTH_SOURCE_NAME = "openphish_community_feed"
ISOLATION_STATEMENT = (
    "Sentinel 检测实现从未引用 OpenPhish 数据; 真值源与被测实现来源隔离（c73 think_round2 裁决）"
)


def get_phishing_truth_sample(limit: int = 50) -> Dict[str, Any]:
    """从外部真值源取钓鱼 URL 样本（用于检测器外部验证）。

    返回: {backend_status, source, isolation, urls: [...], count}
    feed 不可达时 backend_status=unavailable, urls 为空（不伪造）。
    """
    feed = _load_openphish_set()
    if not feed:
        return {
            "backend_status": "unavailable",
            "source": TRUTH_SOURCE_NAME,
            "isolation": ISOLATION_STATEMENT,
            "urls": [],
            "count": 0,
        }
    urls: List[str] = sorted(feed)[:limit]
    return {
        "backend_status": "real",
        "source": TRUTH_SOURCE_NAME,
        "isolation": ISOLATION_STATEMENT,
        "urls": urls,
        "count": len(urls),
    }


def verify_url_against_truth(url: str) -> Dict[str, Any]:
    """单 URL 对外部真值源验证（hit/miss/unavailable 三态）。"""
    feed = _load_openphish_set()
    if not feed:
        return {
            "url": url,
            "backend_status": "unavailable",
            "in_truth_source": None,
            "source": TRUTH_SOURCE_NAME,
        }
    return {
        "url": url,
        "backend_status": "real",
        "in_truth_source": url in feed,
        "source": TRUTH_SOURCE_NAME,
    }
