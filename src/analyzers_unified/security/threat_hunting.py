"""
AI驱动的高级威胁猎杀引擎
=======================

企业级自动化威胁猎杀能力。

功能:
- 威胁情报关联
- 行为异常检测
- 攻击者画像
- 自动化威胁追踪
- AI辅助分析
"""

import hashlib
import json
import logging
import time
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
    INFO = "info"


class AttackStage(Enum):
    """攻击阶段"""

    RECONNAISSANCE = "reconnaissance"
    WEAPONIZATION = "weaponization"
    DELIVERY = "delivery"
    EXPLOITATION = "exploitation"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


@dataclass
class ThreatIndicator:
    """威胁指标"""

    indicator_type: str  # ip, domain, hash, email, etc.
    value: str
    source: str
    confidence: float
    first_seen: datetime
    last_seen: datetime
    tags: List[str] = field(default_factory=list)


@dataclass
class AttackPattern:
    """攻击模式"""

    mitre_id: str
    name: str
    stage: AttackStage
    techniques: List[str]
    confidence: float
    evidence: List[str]


@dataclass
class ThreatActor:
    """威胁行为者"""

    id: str
    name: str
    aliases: List[str]
    motivation: str
    capabilities: str
    target_sectors: List[str]
    ttps: List[str]  # Tactics, Techniques, Procedures
    indicators: List[ThreatIndicator]


class ThreatIntelligence:
    """威胁情报库"""

    # MITRE ATT&CK 战术/技术映射
    ATTACK_MATRIX = {
        "T1566": {"name": "Phishing", "tactic": AttackStage.DELIVERY},
        "T1190": {"name": "Exploit Public-Facing App", "tactic": AttackStage.EXPLOITATION},
        "T1059": {"name": "Command and Scripting", "tactic": AttackStage.EXPLOITATION},
        "T1547": {"name": "Boot or Logon Autostart", "tactic": AttackStage.PERSISTENCE},
        "T1068": {"name": "Privilege Escalation", "tactic": AttackStage.PRIVILEGE_ESCALATION},
        "T1078": {"name": "Valid Accounts", "tactic": AttackStage.PRIVILEGE_ESCALATION},
        "T1562": {"name": "Defensive Evasion", "tactic": AttackStage.DEFENSE_EVASION},
        "T1110": {"name": "Brute Force", "tactic": AttackStage.CREDENTIAL_ACCESS},
        "T1087": {"name": "Account Discovery", "tactic": AttackStage.DISCOVERY},
        "T1082": {"name": "System Information Discovery", "tactic": AttackStage.DISCOVERY},
        "T1021": {"name": "Lateral Movement", "tactic": AttackStage.LATERAL_MOVEMENT},
        "T1041": {"name": "Exfiltration Over C2", "tactic": AttackStage.EXFILTRATION},
        "T1486": {"name": "Data Encrypted for Impact", "tactic": AttackStage.IMPACT},
    }

    def __init__(self) -> None:
        self.indicators: Dict[str, List[ThreatIndicator]] = {}
        self.threat_actors: Dict[str, ThreatActor] = {}
        self.campaigns: List[Dict] = []

    def add_indicator(self, indicator: ThreatIndicator) -> None:
        """添加威胁指标"""
        if indicator.indicator_type not in self.indicators:
            self.indicators[indicator.indicator_type] = []
        self.indicators[indicator.indicator_type].append(indicator)

    def lookup_indicator(self, value: str, indicator_type: str = "ip") -> Optional[ThreatIndicator]:
        """查询威胁指标"""
        indicators = self.indicators.get(indicator_type, [])
        for ind in indicators:
            if ind.value == value:
                return ind
        return None

    def get_actor_by_ttp(self, ttp: str) -> List[ThreatActor]:
        """按TTP查找威胁行为者"""
        actors = []
        for actor in self.threat_actors.values():
            if ttp in actor.ttps:
                actors.append(actor)
        return actors


class BehavioralAnalyzer:
    """行为分析器"""

    def __init__(self) -> None:
        self.baseline_behaviors = {}
        self.anomaly_scores = []

    def build_baseline(self, user_id: str, behaviors: List[Dict]) -> None:
        """建立行为基线"""
        self.baseline_behaviors[user_id] = {
            "login_times": self._extract_login_times(behaviors),
            "access_locations": self._extract_locations(behaviors),
            " accessed_resources": self._extract_resources(behaviors),
            "network_patterns": self._extract_network_patterns(behaviors),
        }

    def detect_anomaly(self, user_id: str, current_behavior: Dict) -> Dict:
        """检测异常"""
        if user_id not in self.baseline_behaviors:
            return {"is_anomaly": False, "score": 0, "reasons": []}

        baseline = self.baseline_behaviors[user_id]
        anomalies = []
        score = 0

        # 检查登录时间
        current_hour = current_behavior.get("login_hour", 12)
        if current_hour not in baseline["login_times"]:
            anomalies.append("Unusual login time")
            score += 0.3

        # 检查位置
        current_location = current_behavior.get("location", "")
        if current_location and current_location not in baseline["access_locations"]:
            anomalies.append("Unusual location")
            score += 0.5

        # 检查资源访问
        current_resource = current_behavior.get("resource", "")
        if current_resource and current_resource not in baseline[" accessed_resources"]:
            anomalies.append("Unusual resource access")
            score += 0.2

        return {"is_anomaly": score > 0.5, "score": min(1.0, score), "reasons": anomalies}

    def _extract_login_times(self, behaviors: List[Dict]) -> List[int]:
        """提取登录时间"""
        return list(set(b.get("login_hour", 12) for b in behaviors))

    def _extract_locations(self, behaviors: List[Dict]) -> List[str]:
        """提取位置"""
        return list(set(b.get("location", "") for b in behaviors if b.get("location")))

    def _extract_resources(self, behaviors: List[Dict]) -> List[str]:
        """提取资源"""
        return list(set(b.get("resource", "") for b in behaviors if b.get("resource")))

    def _extract_network_patterns(self, behaviors: List[Dict]) -> List[str]:
        """提取网络模式"""
        return list(set(b.get("ip", "") for b in behaviors if b.get("ip")))


class ThreatHunting:
    """威胁猎杀引擎"""

    def __init__(self) -> None:
        self.threat_intel = ThreatIntelligence()
        self.behavior_analyzer = BehavioralAnalyzer()

    def hunt(self, indicators: List[Dict], context: Dict) -> Dict:
        """威胁猎杀"""
        findings = []

        # 1. IOC匹配
        ioc_findings = self._hunt_ioc(indicators)
        findings.extend(ioc_findings)

        # 2. 行为异常检测
        if "behaviors" in context:
            behavior_findings = self._hunt_behavior(context["behaviors"])
            findings.extend(behavior_findings)

        # 3. MITRE ATT&CK映射
        attack_patterns = self._map_attack_patterns(findings)

        # 4. 风险评分
        risk_score = self._calculate_risk_score(findings)

        return {
            "findings": findings,
            "attack_patterns": attack_patterns,
            "risk_score": risk_score,
            "recommendations": self._generate_recommendations(findings),
        }

    def _hunt_ioc(self, indicators: List[Dict]) -> List[Dict]:
        """IOC猎杀"""
        findings = []

        for ioc in indicators:
            # 查询威胁情报
            existing = self.threat_intel.lookup_indicator(
                ioc.get("value", ""), ioc.get("type", "ip")
            )

            if existing:
                findings.append(
                    {
                        "type": "known_threat",
                        "indicator": ioc.get("value"),
                        "source": existing.source,
                        "confidence": existing.confidence,
                        "severity": ThreatLevel.HIGH,
                    }
                )
            else:
                # 信誉评分
                reputation = self._check_reputation(ioc)
                if reputation < 0.3:
                    findings.append(
                        {
                            "type": "suspicious_indicator",
                            "indicator": ioc.get("value"),
                            "confidence": 1 - reputation,
                            "severity": ThreatLevel.MEDIUM,
                        }
                    )

        return findings

    def _hunt_behavior(self, behaviors: List[Dict]) -> List[Dict]:
        """行为猎杀"""
        findings = []

        for behavior in behaviors:
            # 检测异常
            user_id = behavior.get("user_id", "unknown")
            anomaly = self.behavior_analyzer.detect_anomaly(user_id, behavior)

            if anomaly["is_anomaly"]:
                findings.append(
                    {
                        "type": "behavioral_anomaly",
                        "user": user_id,
                        "score": anomaly["score"],
                        "reasons": anomaly["reasons"],
                        "severity": (
                            ThreatLevel.HIGH if anomaly["score"] > 0.7 else ThreatLevel.MEDIUM
                        ),
                    }
                )

        return findings

    def _map_attack_patterns(self, findings: List[Dict]) -> List[AttackPattern]:
        """映射攻击模式"""
        patterns = []

        # 基于发现推断攻击模式
        finding_types = [f.get("type", "") for f in findings]

        if "brute_force" in finding_types:
            patterns.append(
                AttackPattern(
                    mitre_id="T1110",
                    name="Brute Force",
                    stage=AttackStage.CREDENTIAL_ACCESS,
                    techniques=["T1110.001", "T1110.003"],
                    confidence=0.8,
                    evidence=["Multiple failed login attempts"],
                )
            )

        if "suspicious_process" in finding_types:
            patterns.append(
                AttackPattern(
                    mitre_id="T1059",
                    name="Command and Scripting",
                    stage=AttackStage.EXPLOITATION,
                    techniques=["T1059.004", "T1059.005"],
                    confidence=0.7,
                    evidence=["Suspicious process execution"],
                )
            )

        if "data_exfiltration" in finding_types:
            patterns.append(
                AttackPattern(
                    mitre_id="T1041",
                    name="Exfiltration Over C2",
                    stage=AttackStage.EXFILTRATION,
                    techniques=["T1041.001"],
                    confidence=0.9,
                    evidence=["Large data transfer detected"],
                )
            )

        return patterns

    def _calculate_risk_score(self, findings: List[Dict]) -> float:
        """计算风险评分"""
        severity_weights = {
            ThreatLevel.CRITICAL: 1.0,
            ThreatLevel.HIGH: 0.7,
            ThreatLevel.MEDIUM: 0.4,
            ThreatLevel.LOW: 0.2,
            ThreatLevel.INFO: 0.1,
        }

        if not findings:
            return 0.0

        weights = [severity_weights.get(f.get("severity", ThreatLevel.INFO), 0.1) for f in findings]
        confidences = [f.get("confidence", 0.5) for f in findings]

        # 加权平均
        return sum(w * c for w, c in zip(weights, confidences)) / len(weights)

    def _check_reputation(self, ioc: Dict) -> float:
        """检查信誉（简化实现）"""
        # 简化：基于模式
        value = ioc.get("value", "")

        # 检查私有IP
        if value.startswith(("10.", "192.168.", "172.16.", "127.")):
            return 0.1

        # 检查常见模式
        suspicious_patterns = ["free", "temp", "dynamic", "static"]
        if any(p in value.lower() for p in suspicious_patterns):
            return 0.4

        return 0.5

    def _generate_recommendations(self, findings: List[Dict]) -> List[str]:
        """生成建议"""
        recommendations = []

        if any(f.get("type") == "known_threat" for f in findings):
            recommendations.append("Isolate affected systems immediately")
            recommendations.append("Block known malicious indicators")

        if any(f.get("type") == "behavioral_anomaly" for f in findings):
            recommendations.append("Review user activity logs")
            recommendations.append("Enable enhanced monitoring for affected users")

        if not recommendations:
            recommendations.append("Continue monitoring")
            recommendations.append("Update threat intelligence feeds")

        return recommendations


class AIThreatAnalyzer:
    """AI威胁分析器"""

    def __init__(self) -> None:
        self.hunting_engine = ThreatHunting()

    def analyze_threat(self, raw_data: Dict) -> Dict:
        """AI分析威胁"""
        # 1. 数据预处理
        processed = self._preprocess(raw_data)

        # 2. 特征提取
        features = self._extract_features(processed)

        # 3. 威胁猎杀
        hunt_result = self.hunting_engine.hunt(
            processed.get("indicators", []), processed.get("context", {})
        )

        # 4. AI分析
        ai_analysis = self._ai_analyze(features, hunt_result)

        return {
            "raw_summary": self._summarize(raw_data),
            "hunt_results": hunt_result,
            "ai_analysis": ai_analysis,
            "risk_score": hunt_result["risk_score"],
            "recommended_actions": ai_analysis.get("actions", []),
        }

    def _preprocess(self, raw_data: Dict) -> Dict:
        """预处理"""
        return {
            "indicators": raw_data.get("indicators", []),
            "behaviors": raw_data.get("behaviors", []),
            "context": raw_data.get("context", {}),
        }

    def _extract_features(self, data: Dict) -> Dict:
        """特征提取"""
        indicators = data.get("indicators", [])

        return {
            "indicator_count": len(indicators),
            "indicator_types": list(set(i.get("type") for i in indicators)),
            "geographic_distribution": self._analyze_geography(indicators),
            "temporal_patterns": self._analyze_temporal(indicators),
        }

    def _analyze_geography(self, indicators: List[Dict]) -> List[str]:
        """地理分析"""
        locations = set()
        for ioc in indicators:
            if ioc.get("location"):
                locations.add(ioc["location"])
        return list(locations)

    def _analyze_temporal(self, indicators: List[Dict]) -> Dict:
        """时间分析"""
        return {
            "first_seen": min((i.get("timestamp", 0) for i in indicators), default=0),
            "last_seen": max((i.get("timestamp", 0) for i in indicators), default=0),
        }

    def _ai_analyze(self, features: Dict, hunt_result: Dict) -> Dict:
        """AI分析"""
        # 简化实现
        analysis = {"threat_actors": [], "attack_campaign": False, "actions": []}

        # 基于模式判断
        if hunt_result["risk_score"] > 0.7:
            analysis["actions"].append("Immediate response required")
            analysis["actions"].append("Block all indicators")

        if len(features.get("indicator_types", [])) > 3:
            analysis["attack_campaign"] = True
            analysis["actions"].append("Investigate as potential campaign")

        return analysis

    def _summarize(self, raw_data: Dict) -> str:
        """摘要"""
        return f"Analyzed {len(raw_data.get('indicators', []))} indicators"


# 便捷函数
def hunt_threats(indicators: List[Dict], context: Dict) -> Dict:
    """便捷函数: 威胁猎杀"""
    hunter = ThreatHunting()
    return hunter.hunt(indicators, context)


def analyze_threat_ai(raw_data: Dict) -> Dict:
    """便捷函数: AI威胁分析"""
    analyzer = AIThreatAnalyzer()
    return analyzer.analyze_threat(raw_data)


__all__ = [
    "ThreatLevel",
    "AttackStage",
    "ThreatIndicator",
    "AttackPattern",
    "ThreatActor",
    "ThreatIntelligence",
    "BehavioralAnalyzer",
    "ThreatHunting",
    "AIThreatAnalyzer",
    "hunt_threats",
    "analyze_threat_ai",
]
