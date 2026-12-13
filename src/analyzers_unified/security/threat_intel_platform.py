"""
高级威胁情报平台
================

专业级威胁情报收集与分析能力。

功能:
- 多源情报聚合
- 威胁指标IOC提取
- APT组织追踪
- 攻击趋势分析
"""

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class ThreatLevel(Enum):
    """威胁等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class IOCType(Enum):
    """威胁指标类型"""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"
    EMAIL = "email"
    CVE = "cve"
    MALWARE = "malware"


@dataclass
class IOC:
    """威胁指标"""

    value: str
    ioc_type: IOCType
    threat_level: ThreatLevel
    source: str
    first_seen: datetime
    last_seen: datetime
    tags: List[str] = field(default_factory=list)
    confidence: float = 0.8


@dataclass
class ThreatActor:
    """威胁组织"""

    name: str
    aliases: List[str]
    motivation: str
    target_sectors: List[str]
    ttps: List[str]  # MITRE ATT&CK
    associated_iocs: List[str]
    risk_level: ThreatLevel


class IOCExtractor:
    """IOC提取器"""

    # IOC正则模式
    IOC_PATTERNS = {
        IOCType.IP: [
            r"\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b"
        ],
        IOCType.DOMAIN: [
            r"\\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}\\b"
        ],
        IOCType.URL: [r"https?://[^\\s<>'\"{}|\\\\^`\\[\\]]+"],
        IOCType.EMAIL: [r"\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Z|a-z]{2,}\\b"],
        IOCType.FILE_HASH: [
            r"\\b[a-fA-F0-9]{32}\\b",  # MD5
            r"\\b[a-fA-F0-9]{40}\\b",  # SHA1
            r"\\b[a-fA-F0-9]{64}\\b",  # SHA256
        ],
    }

    def extract_from_text(self, text: str) -> List[IOC]:
        """从文本提取IOC"""
        iocs = []

        for ioc_type, patterns in self.IOC_PATTERNS.items():
            for pattern in patterns:
                matches = re.finditer(pattern, text)
                for match in matches:
                    value = match.group()

                    # 过滤误报
                    if self._is_false_positive(value, ioc_type):
                        continue

                    iocs.append(
                        IOC(
                            value=value,
                            ioc_type=ioc_type,
                            threat_level=ThreatLevel.UNKNOWN,
                            source="text_extraction",
                            first_seen=datetime.now(),
                            last_seen=datetime.now(),
                            confidence=0.7,
                        )
                    )

        return iocs

    def extract_from_file(self, file_path: str) -> List[IOC]:
        """从文件提取IOC"""
        iocs = []

        try:
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                content = f.read()
                iocs = self.extract_from_text(content)
        except Exception as e:
            logger.error(f"Failed to extract IOC from file: {e}")

        return iocs

    def _is_false_positive(self, value: str, ioc_type: IOCType) -> bool:
        """过滤误报"""
        # 过滤私有IP
        if ioc_type == IOCType.IP:
            if value.startswith(("10.", "192.168.", "172.16.", "127.")):
                return True

        # 过滤常见域名
        common_domains = ["google.com", "github.com", "microsoft.com", "amazon.com"]
        if ioc_type == IOCType.DOMAIN:
            if value in common_domains:
                return True

        return False


class ThreatIntelAggregator:
    """威胁情报聚合器"""

    # 已知APT组织
    APT_GROUPS = {
        "APT29": {
            "aliases": ["Cozy Bear", "The Dukes", "YTTRIUM"],
            "motivation": "Espionage",
            "target_sectors": ["Government", "Healthcare", "Energy"],
            "ttps": ["T1083", "T1005", "T1082"],
        },
        "APT28": {
            "aliases": ["Fancy Bear", "STRONTIUM", "Sofacy"],
            "motivation": "Espionage",
            "target_sectors": ["Government", "Defense", "Energy"],
            "ttps": ["T1083", "T1059", "T1048"],
        },
        "APT41": {
            "aliases": ["Winnti", "Barium", "Wicked Panda"],
            "motivation": "Espionage + Financial",
            "target_sectors": ["Healthcare", "Pharma", "Gaming"],
            "ttps": ["T1200", "T1059", "T1047"],
        },
        "Lazarus": {
            "aliases": ["Hidden Cobra", "ZINC", "Guardians of the Peace"],
            "motivation": "Financial + Espionage",
            "target_sectors": ["Finance", "Government", "Defense"],
            "ttps": ["T1204", "T1082", "T1048"],
        },
    }

    def __init__(self) -> None:
        self.ioc_extractor = IOCExtractor()
        self.ioc_database: Dict[str, IOC] = {}

    def aggregate_intel(self, sources: List[Dict]) -> Dict:
        """聚合多源情报"""
        all_iocs = []
        all_actors = []

        for source in sources:
            # 提取IOC
            if "text" in source:
                iocs = self.ioc_extractor.extract_from_text(source["text"])
                all_iocs.extend(iocs)
            elif "file" in source:
                iocs = self.ioc_extractor.extract_from_file(source["file"])
                all_iocs.extend(iocs)

            # 提取威胁组织
            actors = self._identify_threat_actors(source.get("text", ""))
            all_actors.extend(actors)

        # 合并重复
        unique_iocs = self._deduplicate_iocs(all_iocs)

        return {
            "total_iocs": len(unique_iocs),
            "iocs": [self._ioc_to_dict(i) for i in unique_iocs],
            "threat_actors": [self._actor_to_dict(a) for a in all_actors],
            "summary": self._generate_summary(unique_iocs, all_actors),
        }

    def _identify_threat_actors(self, text: str) -> List[ThreatActor]:
        """识别威胁组织"""
        actors = []

        for apt_name, info in self.APT_GROUPS.items():
            # 检查别名
            for alias in info["aliases"]:
                if alias.lower() in text.lower():
                    actors.append(
                        ThreatActor(
                            name=apt_name,
                            aliases=info["aliases"],
                            motivation=info["motivation"],
                            target_sectors=info["target_sectors"],
                            ttps=info["ttps"],
                            associated_iocs=[],
                            risk_level=ThreatLevel.CRITICAL,
                        )
                    )
                    break

        return actors

    def _deduplicate_iocs(self, iocs: List[IOC]) -> List[IOC]:
        """去重"""
        seen = set()
        unique = []

        for ioc in iocs:
            key = f"{ioc.ioc_type.value}:{ioc.value}"
            if key not in seen:
                seen.add(key)
                unique.append(ioc)

        return unique

    def _generate_summary(self, iocs: List[IOC], actors: List[ThreatActor]) -> Dict:
        """生成摘要"""
        ip_count = sum(1 for i in iocs if i.ioc_type == IOCType.IP)
        domain_count = sum(1 for i in iocs if i.ioc_type == IOCType.DOMAIN)
        url_count = sum(1 for i in iocs if i.ioc_type == IOCType.URL)
        hash_count = sum(1 for i in iocs if i.ioc_type == IOCType.FILE_HASH)

        return {
            "ip_count": ip_count,
            "domain_count": domain_count,
            "url_count": url_count,
            "hash_count": hash_count,
            "actor_count": len(actors),
            "critical_indicators": sum(1 for i in iocs if i.threat_level == ThreatLevel.CRITICAL),
        }

    def _ioc_to_dict(self, ioc: IOC) -> Dict:
        """转换IOC为字典"""
        return {
            "value": ioc.value,
            "type": ioc.ioc_type.value,
            "threat_level": ioc.threat_level.value,
            "source": ioc.source,
            "first_seen": ioc.first_seen.isoformat(),
            "last_seen": ioc.last_seen.isoformat(),
            "confidence": ioc.confidence,
            "tags": ioc.tags,
        }

    def _actor_to_dict(self, actor: ThreatActor) -> Dict:
        """转换组织为字典"""
        return {
            "name": actor.name,
            "aliases": actor.aliases,
            "motivation": actor.motivation,
            "target_sectors": actor.target_sectors,
            "ttps": actor.ttps,
            "risk_level": actor.risk_level.value,
        }


class TrendAnalyzer:
    """趋势分析器"""

    def analyze_trends(self, historical_data: List[Dict]) -> Dict:
        """分析趋势"""
        if not historical_data:
            return {"trends": [], "predictions": []}

        # 分析攻击类型趋势
        attack_trends = self._analyze_attack_trends(historical_data)

        # 预测未来威胁
        predictions = self._predict_future_threats(historical_data)

        return {
            "attack_trends": attack_trends,
            "predictions": predictions,
            "insights": self._generate_insights(historical_data),
        }

    def _analyze_attack_trends(self, data: List[Dict]) -> List[Dict]:
        """分析攻击趋势"""
        trends = []

        # 简化实现
        attack_types = {}
        for item in data:
            attack_type = item.get("attack_type", "unknown")
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1

        for attack_type, count in sorted(attack_types.items(), key=lambda x: x[1], reverse=True):
            trends.append(
                {
                    "type": attack_type,
                    "count": count,
                    "trend": "increasing" if count > 10 else "stable",
                }
            )

        return trends[:10]

    def _predict_future_threats(self, data: List[Dict]) -> List[Dict]:
        """预测未来威胁"""
        # 反欺骗止血: 原仅凭 len(data)>30 即返硬编码预测 (Ransomware 0.85/Supply Chain 0.75/
        # AI-Powered 0.70), 预测内容与 data 实际内容无关 = 伪造 (概率/威胁名为常量, 非真实
        # 趋势外推)。真实预测需 ML 模型或基于实际 attack_type 分布的趋势外推。实现前诚实返回空。
        _ = data
        return []

    def _generate_insights(self, data: List[Dict]) -> List[str]:
        """生成洞察"""
        insights = []

        # 反欺骗止血: 原 len(data)>100 即硬编码 "increased by 25%" (与实际数据无关) = 伪造, 移除。
        # 下方 critical_count 是真实计算 (按实际 severity 统计), 保留。
        critical_count = sum(1 for d in data if d.get("severity") == "critical")
        if critical_count > 10:
            insights.append(
                f"Critical severity incidents: {critical_count} - Immediate action required"
            )

        return insights


class ThreatIntelPlatform:
    """威胁情报平台"""

    def __init__(self) -> None:
        self.aggregator = ThreatIntelAggregator()
        self.trend_analyzer = TrendAnalyzer()
        self.ioc_extractor = IOCExtractor()

    def analyze(self, sources: List[Dict], historical_data: List[Dict] = None) -> Dict:
        """完整分析"""
        # 聚合情报
        intel = self.aggregator.aggregate_intel(sources)

        # 趋势分析
        if historical_data:
            trends = self.trend_analyzer.analyze_trends(historical_data)
            intel["trends"] = trends

        # 生成IOC报告
        intel["ioc_report"] = self._generate_ioc_report(intel["iocs"])

        return intel

    def _generate_ioc_report(self, iocs: List[Dict]) -> Dict:
        """生成IOC报告"""
        critical = [i for i in iocs if i.get("threat_level") == "critical"]
        high = [i for i in iocs if i.get("threat_level") == "high"]

        return {
            "total": len(iocs),
            "critical": len(critical),
            "high": len(high),
            "action_required": len(critical) > 0,
            "recommendations": self._get_recommendations(critical, high),
        }

    def _get_recommendations(self, critical: List[Dict], high: List[Dict]) -> List[str]:
        """获取建议"""
        recommendations = []

        if critical:
            recommendations.append("Immediately block critical IOCs at network perimeter")

        if high:
            recommendations.append("Add high-risk IOCs to watchlist and monitor")

        recommendations.append("Update detection rules with new IOCs")

        return recommendations


# 便捷函数
def extract_iocs(text: str) -> List[IOC]:
    """便捷函数: 提取IOC"""
    extractor = IOCExtractor()
    return extractor.extract_from_text(text)


def aggregate_threat_intel(sources: List[Dict]) -> Dict:
    """便捷函数: 聚合威胁情报"""
    platform = ThreatIntelPlatform()
    return platform.analyze(sources)


def analyze_threat_trends(historical_data: List[Dict]) -> Dict:
    """便捷函数: 分析威胁趋势"""
    analyzer = TrendAnalyzer()
    return analyzer.analyze_trends(historical_data)


__all__ = [
    "ThreatLevel",
    "IOCType",
    "IOC",
    "ThreatActor",
    "IOCExtractor",
    "ThreatIntelAggregator",
    "TrendAnalyzer",
    "ThreatIntelPlatform",
    "extract_iocs",
    "aggregate_threat_intel",
    "analyze_threat_trends",
]
