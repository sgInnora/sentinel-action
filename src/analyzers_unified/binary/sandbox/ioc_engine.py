"""
IOC Extractor & Scoring Engine - IOC 提取与评分引擎
==================================================

此模块提供高级 IOC 提取和风险评分功能：
1. 结构化 IOC 提取
2. IOC 关联分析
3. 风险评分算法
4. 威胁情报匹配
5. 评分报告生成
"""

import hashlib
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类
# ============================================================================


class IOCCategory(Enum):
    """IOC 类别"""

    FILE = "file"
    NETWORK = "network"
    REGISTRY = "registry"
    PROCESS = "process"
    MEMORY = "memory"
    EMAIL = "email"


class IOCType(Enum):
    """IOC 类型"""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    FILE_PATH = "file_path"
    REG_KEY = "registry_key"
    PROCESS_NAME = "process_name"


class ThreatLevel(Enum):
    """威胁等级"""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class IOCItem:
    """IOC 项目"""

    ioc_type: IOCType
    value: str
    category: IOCCategory
    source: str  # 来自哪个分析阶段
    confidence: float = 1.0
    tags: List[str] = field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None


@dataclass
class ScoredIOC:
    """评分后的 IOC"""

    ioc: IOCItem
    threat_level: ThreatLevel
    risk_score: float  # 0-100
    reasons: List[str] = field(default_factory=list)
    related_iocs: List[str] = field(default_factory=list)


# ============================================================================
# IOC 提取器
# ============================================================================


class IOCExtractor:
    """IOC 提取器"""

    # 正则模式
    PATTERNS = {
        IOCType.IP: [
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
        ],
        IOCType.DOMAIN: [
            r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
        ],
        IOCType.URL: [
            r'https?://[^\s<>"{}|\\^`\[\]]+',
        ],
        IOCType.EMAIL: [
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        ],
        IOCType.MD5: [
            r"\b[a-fA-F0-9]{32}\b",
        ],
        IOCType.SHA1: [
            r"\b[a-fA-F0-9]{40}\b",
        ],
        IOCType.SHA256: [
            r"\b[a-fA-F0-9]{64}\b",
        ],
    }

    # 可疑 TLD
    SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "pw", "cc", "ws"}

    # 可疑端口
    SUSPICIOUS_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 31337}

    def __init__(self) -> None:
        self.iocs: List[IOCItem] = []
        self.ioc_index: Dict[IOCTYPE, Set[str]] = defaultdict(set)

    def extract_from_text(self, text: str, source: str = "text") -> List[IOCItem]:
        """从文本中提取 IOC"""
        found = []

        for ioc_type, patterns in self.PATTERNS.items():
            for pattern in patterns:
                matches = re.findall(pattern, text)
                for match in matches:
                    # 过滤假阳性
                    if self._is_false_positive(ioc_type, match):
                        continue

                    # 去重
                    if match.lower() in self.ioc_index[ioc_type]:
                        continue

                    self.ioc_index[ioc_type].add(match.lower())

                    ioc = IOCItem(
                        ioc_type=ioc_type,
                        value=match,
                        category=self._categorize(ioc_type),
                        source=source,
                    )
                    found.append(ioc)

        return found

    def extract_from_report(self, report: Dict, source: str = "report") -> List[IOCItem]:
        """从报告中提取 IOC"""
        found = []

        # 网络 IOC
        network = report.get("network", {})

        # DNS
        for entry in network.get("dns", []):
            if "request" in entry:
                ioc = IOCItem(
                    ioc_type=IOCTYPE.DOMAIN,
                    value=entry["request"],
                    category=IOCCategory.NETWORK,
                    source=source,
                )
                found.append(ioc)

        # HTTP
        for entry in network.get("http", []):
            if "host" in entry:
                ioc = IOCItem(
                    ioc_type=IOCTYPE.DOMAIN,
                    value=entry["host"],
                    category=IOCCategory.NETWORK,
                    source=source,
                )
                found.append(ioc)

        # IP
        for ip in network.get("hosts", []):
            if isinstance(ip, dict) and "ip" in ip:
                ioc = IOCItem(
                    ioc_type=IOCTYPE.IP,
                    value=ip["ip"],
                    category=IOCCategory.NETWORK,
                    source=source,
                )
                found.append(ioc)

        # 文件哈希
        target = report.get("target", {}).get("file", {})
        for hash_type in ["md5", "sha1", "sha256"]:
            if hash_type in target:
                ioc_type = getattr(IOCTYPE, hash_type.upper())
                ioc = IOCItem(
                    ioc_type=ioc_type,
                    value=target[hash_type],
                    category=IOCCategory.FILE,
                    source=source,
                )
                found.append(ioc)

        # 注册表
        behavior = report.get("behavior", {}).get("summary", {})
        for reg_key in behavior.get("registry_set", []):
            ioc = IOCItem(
                ioc_type=IOCTYPE.REG_KEY,
                value=reg_key,
                category=IOCCategory.REGISTRY,
                source=source,
            )
            found.append(ioc)

        return found

    def _is_false_positive(self, ioc_type: IOCTYPE, value: str) -> bool:
        """过滤假阳性"""
        if ioc_type == IOCTYPE.DOMAIN:
            # 过滤常见合法域名
            common_domains = {
                "google.com",
                "microsoft.com",
                "amazon.com",
                "github.com",
                "apple.com",
                "facebook.com",
                "twitter.com",
                "adobe.com",
            }
            value_lower = value.lower()
            if value_lower in common_domains:
                return True
            # 过滤可疑 TLD
            tld = value_lower.split(".")[-1]
            if tld in self.SUSPICIOUS_TLDS:
                return False  # 可疑 TLD 不算假阳性
        return False

    def _categorize(self, ioc_type: IOCTYPE) -> IOCCategory:
        """分类 IOC"""
        mapping = {
            IOCTYPE.IP: IOCCategory.NETWORK,
            IOCTYPE.DOMAIN: IOCCategory.NETWORK,
            IOCTYPE.URL: IOCCategory.NETWORK,
            IOCTYPE.EMAIL: IOCCategory.EMAIL,
            IOCTYPE.MD5: IOCCategory.FILE,
            IOCTYPE.SHA1: IOCCategory.FILE,
            IOCTYPE.SHA256: IOCCategory.FILE,
            IOCTYPE.FILE_PATH: IOCCategory.FILE,
            IOCTYPE.REG_KEY: IOCCategory.REGISTRY,
            IOCTYPE.PROCESS_NAME: IOCCategory.PROCESS,
        }
        return mapping.get(ioc_type, IOCCategory.FILE)


# ============================================================================
# 评分引擎
# ============================================================================


class ScoringEngine:
    """IOC 评分引擎"""

    # 已知恶意模式
    MALICIOUS_PATTERNS = {
        "ip": ["192.0.2.", "10.", "172.16.", "127."],
        "domain": [".tk$", ".ml$", ".ga$", ".cf$", "malware", "c2", "payload"],
    }

    def score(self, ioc: IOCItem) -> ScoredIOC:
        """评分单个 IOC"""
        score = 0.0
        reasons = []

        # 基于类型的评分
        type_score = self._score_by_type(ioc)
        score += type_score["score"]
        reasons.extend(type_score["reasons"])

        # 基于上下文的评分
        context_score = self._score_by_context(ioc)
        score += context_score["score"]
        reasons.extend(context_score["reasons"])

        # 基于可信度调整
        score *= ioc.confidence

        # 限制在 0-100
        score = min(100.0, max(0.0, score))

        # 确定威胁等级
        threat_level = self._determine_threat_level(score)

        return ScoredIOC(
            ioc=ioc,
            threat_level=threat_level,
            risk_score=score,
            reasons=reasons,
        )

    def _score_by_type(self, ioc: IOCItem) -> Dict:
        """基于类型评分"""
        scores = {
            IOCTYPE.SHA256: 20,
            IOCTYPE.SHA1: 20,
            IOCTYPE.MD5: 15,
            IOCTYPE.IP: 25,
            IOCTYPE.DOMAIN: 30,
            IOCTYPE.URL: 35,
            IOCTYPE.EMAIL: 25,
        }
        score = scores.get(ioc.ioc_type, 10)
        return {"score": score, "reasons": [f"Type baseline: {ioc.ioc_type.value}"]}

    def _score_by_context(self, ioc: IOCItem) -> Dict:
        """基于上下文评分"""
        score = 0.0
        reasons = []

        # 检查恶意模式
        if ioc.ioc_type == IOCTYPE.IP:
            for pattern in self.MALICIOUS_PATTERNS["ip"]:
                if ioc.value.startswith(pattern):
                    score += 30
                    reasons.append("Private/suspicious IP range")

        elif ioc.ioc_type == IOCTYPE.DOMAIN:
            for pattern in self.MALICIOUS_PATTERNS["domain"]:
                if re.search(pattern, ioc.value, re.IGNORECASE):
                    score += 40
                    reasons.append("Known malicious domain pattern")

            # 检查可疑 TLD
            tld = ioc.value.split(".")[-1]
            if tld in IOCExtractor.SUSPICIOUS_TLDS:
                score += 20
                reasons.append(f"Suspicious TLD: {tld}")

        elif ioc.ioc_type == IOCTYPE.URL:
            score += 15
            reasons.append("URL often used for C2")

        return {"score": score, "reasons": reasons}

    def _determine_threat_level(self, score: float) -> ThreatLevel:
        """确定威胁等级"""
        if score >= 80:
            return ThreatLevel.CRITICAL
        if score >= 60:
            return ThreatLevel.HIGH
        if score >= 40:
            return ThreatLevel.MEDIUM
        if score >= 20:
            return ThreatLevel.LOW
        return ThreatLevel.INFO


# ============================================================================
# 报告生成器
# ============================================================================


class IOCReportGenerator:
    """IOC 报告生成器"""

    def __init__(self) -> None:
        self.extractor = IOCExtractor()
        self.scorer = ScoringEngine()

    def generate(
        self,
        report: Dict,
        additional_text: str = "",
    ) -> Dict[str, Any]:
        """生成 IOC 报告"""
        # 提取 IOC
        iocs = self.extractor.extract_from_report(report, "cape_report")
        if additional_text:
            iocs.extend(self.extractor.extract_from_text(additional_text, "text"))

        # 去重
        seen = set()
        unique_iocs = []
        for ioc in iocs:
            key = f"{ioc.ioc_type.value}:{ioc.value.lower()}"
            if key not in seen:
                seen.add(key)
                unique_iocs.append(ioc)

        # 评分
        scored_iocs = []
        for ioc in unique_iocs:
            scored = self.scorer.score(ioc)
            scored_iocs.append(scored)

        # 按威胁等级排序
        scored_iocs.sort(key=lambda x: x.risk_score, reverse=True)

        # 生成统计
        by_type = defaultdict(int)
        by_category = defaultdict(int)
        by_threat = defaultdict(int)

        for scored in scored_iocs:
            by_type[scored.ioc.ioc_type.value] += 1
            by_category[scored.ioc.category.value] += 1
            by_threat[scored.threat_level.name] += 1

        # 生成摘要
        summary = {
            "total_iocs": len(scored_iocs),
            "by_type": dict(by_type),
            "by_category": dict(by_category),
            "by_threat_level": dict(by_threat),
            "critical_count": by_threat["CRITICAL"],
            "high_count": by_threat["HIGH"],
            "risk_score": sum(s.risk_score for s in scored_iocs) / max(len(scored_iocs), 1),
        }

        return {
            "summary": summary,
            "iocs": [
                {
                    "type": s.ioc.ioc_type.value,
                    "value": s.ioc.value,
                    "category": s.ioc.category.value,
                    "threat_level": s.threat_level.name,
                    "risk_score": round(s.risk_score, 2),
                    "reasons": s.reasons,
                }
                for s in scored_iocs
            ],
        }


def create_ioc_engine() -> IOCReportGenerator:
    """创建 IOC 引擎"""
    return IOCReportGenerator()
