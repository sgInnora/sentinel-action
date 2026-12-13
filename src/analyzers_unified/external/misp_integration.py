"""
MISP 威胁情报集成引擎
Innora-Sentinel MISP 集成 - N17

功能特性:
- MISP事件创建和查询（模拟API）
- IoC（Indicator of Compromise）管理
- IoC类型映射（IP/域名/URL/文件哈希/邮件）
- MISP属性类型支持
- 威胁等级评估和TLP标记（WHITE/GREEN/AMBER/RED）
- MISP Taxonomy标签支持（tlp, admiralty-scale, threat-level）
- 样本关联：将分析结果关联到MISP事件
- 批量IoC查询和去重
- 风险评分（0-10）和摘要
"""

import hashlib
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class TLPLevel(Enum):
    """TLP（流量灯协议）等级"""

    WHITE = "WHITE"  # 可公开分享
    GREEN = "GREEN"  # 可在社区内分享
    AMBER = "AMBER"  # 可受信任方分享
    RED = "RED"  # 不可分享，仅限已知接收方


class IoCType(Enum):
    """IoC 类型"""

    IP = "ip-dst"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    FILENAME = "filename"
    EMAIL = "email-src"
    REGISTRY_KEY = "regkey"
    MUTEX = "mutex"


class ThreatLevel(Enum):
    """威胁等级"""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class MISPIndicator:
    """MISP 指示器（IoC）"""

    ioc_type: IoCType  # IoC 类型
    value: str  # IoC 值
    threat_level: ThreatLevel  # 威胁等级
    tlp: TLPLevel  # TLP 级别
    tags: List[str] = field(default_factory=list)  # 标签
    first_seen: Optional[datetime] = None  # 首次发现时间
    last_seen: Optional[datetime] = None  # 最后看到时间
    related_events: List[str] = field(default_factory=list)  # 相关事件ID列表
    detection_count: int = 0  # 检测次数
    source: str = "unknown"  # 来源
    confidence: float = 0.0  # 置信度 (0-1)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "ioc_type": self.ioc_type.value,
            "value": self.value,
            "threat_level": self.threat_level.value,
            "tlp": self.tlp.value,
            "tags": self.tags,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "related_events": self.related_events,
            "detection_count": self.detection_count,
            "source": self.source,
            "confidence": self.confidence,
        }

    def get_hash(self) -> str:
        """获取指示器的哈希值"""
        return hashlib.sha256(f"{self.ioc_type.value}:{self.value}".encode()).hexdigest()


@dataclass
class MISPEvent:
    """MISP 事件"""

    event_id: str  # 事件ID
    title: str  # 事件标题
    threat_level: ThreatLevel  # 威胁等级
    tlp: TLPLevel  # TLP 级别
    indicators: List[MISPIndicator] = field(default_factory=list)  # 包含的指示器
    tags: List[str] = field(default_factory=list)  # 事件标签
    description: str = ""  # 事件描述
    created_time: datetime = field(default_factory=datetime.now)  # 创建时间
    updated_time: datetime = field(default_factory=datetime.now)  # 更新时间
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "event_id": self.event_id,
            "title": self.title,
            "threat_level": self.threat_level.value,
            "tlp": self.tlp.value,
            "indicators_count": len(self.indicators),
            "tags": self.tags,
            "description": self.description,
            "created_time": self.created_time.isoformat(),
            "updated_time": self.updated_time.isoformat(),
            "metadata": self.metadata,
        }

    def add_indicator(self, indicator: MISPIndicator) -> None:
        """添加指示器"""
        # 检查是否已存在相同的指示器
        for existing in self.indicators:
            if existing.ioc_type == indicator.ioc_type and existing.value == indicator.value:
                # 更新现有指示器
                existing.detection_count += 1
                if indicator.last_seen and (
                    existing.last_seen is None or indicator.last_seen > existing.last_seen
                ):
                    existing.last_seen = indicator.last_seen
                return
        self.indicators.append(indicator)


@dataclass
class MISPQueryResult:
    """MISP 查询结果"""

    matched_indicators: List[MISPIndicator] = field(default_factory=list)  # 匹配的指示器
    events: List[MISPEvent] = field(default_factory=list)  # 关联的事件
    risk_score: float = 0.0  # 风险评分 (0-10)
    risk_summary: str = ""  # 风险摘要
    total_matches: int = 0  # 总匹配数
    high_confidence_matches: int = 0  # 高置信度匹配数
    query_time: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "matched_indicators_count": len(self.matched_indicators),
            "events_count": len(self.events),
            "risk_score": self.risk_score,
            "risk_summary": self.risk_summary,
            "total_matches": self.total_matches,
            "high_confidence_matches": self.high_confidence_matches,
            "query_time": self.query_time.isoformat(),
        }

    def get_summary(self) -> str:
        """获取查询结果摘要"""
        summary_parts = [
            "MISP 查询结果摘要",
            f"匹配指示器数: {len(self.matched_indicators)}",
            f"关联事件数: {len(self.events)}",
            f"风险评分: {self.risk_score}/10",
            f"高置信度匹配: {self.high_confidence_matches}",
            f"风险等级: {self._get_risk_level()}",
            f"摘要: {self.risk_summary}",
        ]
        return "\n".join(summary_parts)

    def _get_risk_level(self) -> str:
        """根据风险评分获取风险等级"""
        if self.risk_score >= 8:
            return "CRITICAL"
        if self.risk_score >= 6:
            return "HIGH"
        if self.risk_score >= 4:
            return "MEDIUM"
        return "LOW"


class MISPIntegration:
    """MISP 集成引擎"""

    def __init__(self) -> None:
        """初始化 MISP 集成引擎"""
        # 模拟的内存数据库
        self._events: Dict[str, MISPEvent] = {}
        self._indicators: Dict[str, MISPIndicator] = {}
        self._event_counter = 0

        # W1-B4⑥ 去桩: 删除 mock 数据种子 (反欺骗铁律 — simulated 不计 findings)
        # 原实现: self._initialize_mock_data() 填充 192.168.1.100/evil.com 等假数据
        # 现状: 无真实 MISP API key → backend_status=unavailable, 查询返回空结果
        self.backend_status = "unavailable"

    def _initialize_mock_data(self) -> None:
        """初始化模拟数据 (W1-B4⑥: 已弃用 — 保留方法体供测试 fixture 显式调用)"""
        # 创建几个模拟事件用于测试
        mock_events = [
            {
                "title": "Malware C2 Campaign",
                "threat_level": ThreatLevel.CRITICAL,
                "tlp": TLPLevel.AMBER,
                "description": "Advanced malware C2 communication campaign",
                "indicators": [
                    {"type": IoCType.IP, "value": "192.168.1.100", "threat": ThreatLevel.CRITICAL},
                    {"type": IoCType.DOMAIN, "value": "evil.com", "threat": ThreatLevel.CRITICAL},
                    {
                        "type": IoCType.URL,
                        "value": "http://evil.com/payload.exe",
                        "threat": ThreatLevel.CRITICAL,
                    },
                ],
            },
            {
                "title": "Ransomware Family Detection",
                "threat_level": ThreatLevel.HIGH,
                "tlp": TLPLevel.GREEN,
                "description": "Known ransomware family indicators",
                "indicators": [
                    {"type": IoCType.SHA256, "value": "abc123def456", "threat": ThreatLevel.HIGH},
                    {"type": IoCType.MD5, "value": "a1b2c3d4e5f6", "threat": ThreatLevel.HIGH},
                ],
            },
        ]

        for event_data in mock_events:
            event = MISPEvent(
                event_id=f"event_{self._event_counter}",
                title=event_data["title"],
                threat_level=event_data["threat_level"],
                tlp=event_data["tlp"],
                description=event_data["description"],
                tags=["malware", "c2"],
            )

            for indicator_data in event_data["indicators"]:
                indicator = MISPIndicator(
                    ioc_type=indicator_data["type"],
                    value=indicator_data["value"],
                    threat_level=indicator_data["threat"],
                    tlp=event_data["tlp"],
                    tags=["malware"],
                    source="misp_mock",
                    confidence=0.9,
                    detection_count=1,
                )
                event.add_indicator(indicator)
                self._indicators[indicator.get_hash()] = indicator

            self._events[event.event_id] = event
            self._event_counter += 1

    def create_event(
        self,
        title: str,
        threat_level: ThreatLevel,
        tlp: TLPLevel,
        description: str = "",
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MISPEvent:
        """
        创建新的 MISP 事件

        Args:
            title: 事件标题
            threat_level: 威胁等级
            tlp: TLP 级别
            description: 事件描述
            tags: 事件标签
            metadata: 元数据

        Returns:
            MISPEvent: 创建的事件
        """
        event_id = f"event_{self._event_counter}"
        self._event_counter += 1

        event = MISPEvent(
            event_id=event_id,
            title=title,
            threat_level=threat_level,
            tlp=tlp,
            description=description,
            tags=tags or [],
            metadata=metadata or {},
        )

        self._events[event_id] = event
        logger.info(f"Created MISP event: {event_id} - {title}")
        return event

    def add_ioc_to_event(
        self,
        event_id: str,
        ioc_type: IoCType,
        value: str,
        threat_level: ThreatLevel,
        tlp: Optional[TLPLevel] = None,
        tags: Optional[List[str]] = None,
        source: str = "unknown",
        confidence: float = 0.5,
    ) -> Optional[MISPIndicator]:
        """
        将 IoC 添加到事件

        Args:
            event_id: 事件ID
            ioc_type: IoC 类型
            value: IoC 值
            threat_level: 威胁等级
            tlp: TLP 级别（可选）
            tags: 标签
            source: IoC 来源
            confidence: 置信度

        Returns:
            MISPIndicator: 添加的指示器，或 None（如果事件不存在）
        """
        if event_id not in self._events:
            logger.warning(f"Event {event_id} not found")
            return None

        event = self._events[event_id]
        tlp = tlp or event.tlp

        indicator = MISPIndicator(
            ioc_type=ioc_type,
            value=value,
            threat_level=threat_level,
            tlp=tlp,
            tags=tags or [],
            source=source,
            confidence=confidence,
        )

        event.add_indicator(indicator)
        self._indicators[indicator.get_hash()] = indicator

        logger.info(f"Added IoC to event {event_id}: {ioc_type.value}={value}")
        return indicator

    def query_iocs(self, indicators: List[Tuple[IoCType, str]]) -> MISPQueryResult:
        """
        查询 IoC 在 MISP 中的匹配情况

        Args:
            indicators: 要查询的 IoC 列表 [(IoCType, value), ...]

        Returns:
            MISPQueryResult: 查询结果
        """
        result = MISPQueryResult()
        matched_set: Set[str] = set()
        related_events: Set[str] = set()

        for ioc_type, value in indicators:
            # 模拟查询逻辑
            for event in self._events.values():
                for indicator in event.indicators:
                    if indicator.ioc_type == ioc_type and indicator.value == value:
                        if indicator.get_hash() not in matched_set:
                            result.matched_indicators.append(indicator)
                            matched_set.add(indicator.get_hash())
                            related_events.add(event.event_id)
                            result.total_matches += 1
                            if indicator.confidence >= 0.8:
                                result.high_confidence_matches += 1

        # 添加相关事件
        for event_id in related_events:
            result.events.append(self._events[event_id])

        # 计算风险评分
        result.risk_score = self._calculate_risk_score(result)
        result.risk_summary = self._generate_risk_summary(result)

        return result

    def query_by_attribute(self, attribute_type: str, attribute_value: str) -> MISPQueryResult:
        """
        按属性类型查询

        Args:
            attribute_type: 属性类型（如 md5, sha256, domain 等）
            attribute_value: 属性值

        Returns:
            MISPQueryResult: 查询结果
        """
        # 将属性类型映射到 IoCType
        ioc_type_map = {
            "md5": IoCType.MD5,
            "sha1": IoCType.SHA1,
            "sha256": IoCType.SHA256,
            "domain": IoCType.DOMAIN,
            "ip-dst": IoCType.IP,
            "url": IoCType.URL,
            "email-src": IoCType.EMAIL,
            "filename": IoCType.FILENAME,
            "regkey": IoCType.REGISTRY_KEY,
            "mutex": IoCType.MUTEX,
        }

        ioc_type = ioc_type_map.get(attribute_type)
        if not ioc_type:
            logger.warning(f"Unknown attribute type: {attribute_type}")
            return MISPQueryResult()

        return self.query_iocs([(ioc_type, attribute_value)])

    def correlate_findings(self, analysis_result: Dict[str, Any]) -> MISPQueryResult:
        """
        将分析结果与 MISP 关联

        Args:
            analysis_result: 分析结果字典，包含：
                - "hashes": {"md5": "...", "sha256": "..."}
                - "domains": ["domain1", "domain2"]
                - "ips": ["192.168.1.1"]
                - "urls": ["http://example.com"]
                - "emails": ["attacker@example.com"]

        Returns:
            MISPQueryResult: 关联结果
        """
        indicators: List[Tuple[IoCType, str]] = []

        # 提取哈希值
        hashes = analysis_result.get("hashes", {})
        if hashes.get("md5"):
            indicators.append((IoCType.MD5, hashes["md5"]))
        if hashes.get("sha1"):
            indicators.append((IoCType.SHA1, hashes["sha1"]))
        if hashes.get("sha256"):
            indicators.append((IoCType.SHA256, hashes["sha256"]))

        # 提取域名
        for domain in analysis_result.get("domains", []):
            indicators.append((IoCType.DOMAIN, domain))

        # 提取 IP 地址
        for ip in analysis_result.get("ips", []):
            indicators.append((IoCType.IP, ip))

        # 提取 URL
        for url in analysis_result.get("urls", []):
            indicators.append((IoCType.URL, url))

        # 提取邮箱
        for email in analysis_result.get("emails", []):
            indicators.append((IoCType.EMAIL, email))

        # 执行查询
        return self.query_iocs(indicators)

    def batch_query_iocs(self, indicator_list: List[Dict[str, str]]) -> MISPQueryResult:
        """
        批量查询 IoC

        Args:
            indicator_list: IoC 列表，每个元素为 {"type": "md5", "value": "..."}

        Returns:
            MISPQueryResult: 批量查询结果
        """
        ioc_type_map = {
            "md5": IoCType.MD5,
            "sha1": IoCType.SHA1,
            "sha256": IoCType.SHA256,
            "domain": IoCType.DOMAIN,
            "ip": IoCType.IP,
            "url": IoCType.URL,
            "email": IoCType.EMAIL,
            "filename": IoCType.FILENAME,
            "regkey": IoCType.REGISTRY_KEY,
            "mutex": IoCType.MUTEX,
        }

        indicators: List[Tuple[IoCType, str]] = []
        for item in indicator_list:
            ioc_type = ioc_type_map.get(item.get("type"))
            ioc_value = item.get("value")
            if ioc_type and ioc_value:
                indicators.append((ioc_type, ioc_value))

        return self.query_iocs(indicators)

    def deduplicate_iocs(self, indicators: List[MISPIndicator]) -> List[MISPIndicator]:
        """
        IoC 去重

        Args:
            indicators: 指示器列表

        Returns:
            List[MISPIndicator]: 去重后的指示器列表
        """
        seen = set()
        deduplicated = []

        for indicator in indicators:
            hash_val = indicator.get_hash()
            if hash_val not in seen:
                seen.add(hash_val)
                deduplicated.append(indicator)

        return deduplicated

    def get_events_by_threat_level(self, threat_level: ThreatLevel) -> List[MISPEvent]:
        """
        按威胁等级获取事件

        Args:
            threat_level: 威胁等级

        Returns:
            List[MISPEvent]: 事件列表
        """
        return [event for event in self._events.values() if event.threat_level == threat_level]

    def get_events_by_tag(self, tag: str) -> List[MISPEvent]:
        """
        按标签获取事件

        Args:
            tag: 标签

        Returns:
            List[MISPEvent]: 事件列表
        """
        return [event for event in self._events.values() if tag in event.tags]

    def update_event(self, event_id: str, **kwargs: Any) -> Optional[MISPEvent]:
        """
        更新事件

        Args:
            event_id: 事件ID
            **kwargs: 要更新的字段

        Returns:
            MISPEvent: 更新后的事件，或 None（如果事件不存在）
        """
        if event_id not in self._events:
            logger.warning(f"Event {event_id} not found")
            return None

        event = self._events[event_id]

        if "title" in kwargs:
            event.title = kwargs["title"]
        if "threat_level" in kwargs:
            event.threat_level = kwargs["threat_level"]
        if "tlp" in kwargs:
            event.tlp = kwargs["tlp"]
        if "description" in kwargs:
            event.description = kwargs["description"]
        if "tags" in kwargs:
            event.tags = kwargs["tags"]

        event.updated_time = datetime.now()

        logger.info(f"Updated MISP event: {event_id}")
        return event

    def delete_event(self, event_id: str) -> bool:
        """
        删除事件

        Args:
            event_id: 事件ID

        Returns:
            bool: 是否删除成功
        """
        if event_id in self._events:
            del self._events[event_id]
            logger.info(f"Deleted MISP event: {event_id}")
            return True
        return False

    def get_event(self, event_id: str) -> Optional[MISPEvent]:
        """
        获取事件

        Args:
            event_id: 事件ID

        Returns:
            MISPEvent: 事件对象，或 None（如果不存在）
        """
        return self._events.get(event_id)

    def list_events(self) -> List[MISPEvent]:
        """
        列出所有事件

        Returns:
            List[MISPEvent]: 事件列表
        """
        return list(self._events.values())

    def _calculate_risk_score(self, result: MISPQueryResult) -> float:
        """
        计算风险评分

        Args:
            result: 查询结果

        Returns:
            float: 风险评分 (0-10)
        """
        if not result.matched_indicators:
            return 0.0

        # 计算风险评分
        threat_weights = {
            ThreatLevel.CRITICAL: 10,
            ThreatLevel.HIGH: 7,
            ThreatLevel.MEDIUM: 4,
            ThreatLevel.LOW: 1,
        }

        total_score = 0
        for indicator in result.matched_indicators:
            weight = threat_weights.get(indicator.threat_level, 0)
            # 根据置信度调整权重
            score = weight * indicator.confidence
            total_score += score

        # 归一化到 0-10
        avg_score = total_score / len(result.matched_indicators) if result.matched_indicators else 0
        return min(10.0, max(0.0, avg_score))

    def _generate_risk_summary(self, result: MISPQueryResult) -> str:
        """
        生成风险摘要

        Args:
            result: 查询结果

        Returns:
            str: 风险摘要
        """
        if not result.matched_indicators:
            return "No threats detected"

        # 统计威胁等级分布
        threat_counts = {
            ThreatLevel.CRITICAL: 0,
            ThreatLevel.HIGH: 0,
            ThreatLevel.MEDIUM: 0,
            ThreatLevel.LOW: 0,
        }

        for indicator in result.matched_indicators:
            threat_counts[indicator.threat_level] += 1

        summary_parts = []
        if threat_counts[ThreatLevel.CRITICAL] > 0:
            summary_parts.append(f"Critical threats: {threat_counts[ThreatLevel.CRITICAL]}")
        if threat_counts[ThreatLevel.HIGH] > 0:
            summary_parts.append(f"High threats: {threat_counts[ThreatLevel.HIGH]}")
        if threat_counts[ThreatLevel.MEDIUM] > 0:
            summary_parts.append(f"Medium threats: {threat_counts[ThreatLevel.MEDIUM]}")
        if threat_counts[ThreatLevel.LOW] > 0:
            summary_parts.append(f"Low threats: {threat_counts[ThreatLevel.LOW]}")

        return ", ".join(summary_parts) if summary_parts else "Unknown threats"

    def get_summary(self) -> str:
        """
        获取 MISP 集成引擎摘要

        Returns:
            str: 摘要信息
        """
        summary_parts = [
            "MISP Integration Engine Summary",
            f"Total Events: {len(self._events)}",
            f"Total Indicators: {len(self._indicators)}",
        ]

        # 统计事件的威胁等级分布
        threat_counts = {}
        for event in self._events.values():
            level = event.threat_level.value
            threat_counts[level] = threat_counts.get(level, 0) + 1

        if threat_counts:
            summary_parts.append(f"Events by threat level: {threat_counts}")

        return "\n".join(summary_parts)
