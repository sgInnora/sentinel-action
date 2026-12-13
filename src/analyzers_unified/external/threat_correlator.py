"""
跨源威胁情报关联引擎
Innora-Sentinel 威胁关联 - Wave 3

功能特性:
- 跨源关联: 将VT+MITRE+NVD+GitHub的结果关联到统一威胁画像
- 攻击链重建: 将离散IOC映射到MITRE ATT&CK kill chain
- 威胁聚类: 按TTP相似性聚合威胁
- 置信度评分: 多源印证提高置信度
- 时间窗口关联: 发现时间接近的威胁可能相关

关联维度:
- CVE ID匹配: 相同CVE跨源统一
- MITRE Technique ID: 技术重复匹配
- IOC交集: hash/domain/IP匹配
- 时间窗口: 发现时间接近性
- TTP相似性: 行为模式聚类
"""

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class KillChasePhase(Enum):
    """MITRE ATT&CK Kill Chain 阶段"""

    RECONNAISSANCE = "reconnaissance"  # 侦查
    WEAPONIZATION = "weaponization"  # 武装化
    DELIVERY = "delivery"  # 交付
    EXPLOITATION = "exploitation"  # 利用
    INSTALLATION = "installation"  # 安装
    C2_COMMUNICATION = "c2-communication"  # C2通信
    ACTIONS_ON_OBJECTIVES = "actions-on-objectives"  # 目标行动


class CorrelationType(Enum):
    """关联类型"""

    CVE_MATCH = "cve_match"  # CVE ID匹配
    TECHNIQUE_MATCH = "technique_match"  # MITRE技术匹配
    IOC_MATCH = "ioc_match"  # IOC交集匹配
    TIME_WINDOW = "time_window"  # 时间窗口关联
    HASH_MATCH = "hash_match"  # 文件哈希匹配
    PACKAGE_MATCH = "package_match"  # 包名匹配
    DOMAIN_MATCH = "domain_match"  # 域名匹配
    IP_MATCH = "ip_match"  # IP匹配


@dataclass
class CorrelationLink:
    """两个发现之间的关联链接"""

    source_finding_id: str  # 来源发现ID
    target_finding_id: str  # 目标发现ID
    source_name: str  # 来源（如VT、NVD、GitHub）
    target_source_name: str  # 目标来源
    correlation_type: CorrelationType  # 关联类型
    confidence: float  # 置信度 (0-1)
    evidence: List[str] = field(default_factory=list)  # 证据列表
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "source_finding_id": self.source_finding_id,
            "target_finding_id": self.target_finding_id,
            "source_name": self.source_name,
            "target_source_name": self.target_source_name,
            "correlation_type": self.correlation_type.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class KillChainPhase:
    """Kill Chain阶段及其对应的技术和IOC"""

    phase: KillChasePhase
    description: str
    techniques: List[Dict[str, Any]] = field(default_factory=list)  # MITRE techniques
    iocs: List[Dict[str, Any]] = field(default_factory=list)  # IOCs (hash/domain/IP)
    findings: List[Dict[str, Any]] = field(default_factory=list)  # 原始发现
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "phase": self.phase.value,
            "description": self.description,
            "techniques_count": len(self.techniques),
            "iocs_count": len(self.iocs),
            "findings_count": len(self.findings),
            "confidence": self.confidence,
            "techniques_sample": self.techniques[:3],
            "iocs_sample": self.iocs[:3],
        }


@dataclass
class KillChain:
    """完整的攻击链"""

    phases: List[KillChainPhase]
    overall_confidence: float
    threat_actor_profile: Optional[Dict[str, Any]] = None
    estimated_campaign_duration: Optional[Tuple[str, str]] = None  # (start, end)
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "phases": [p.to_dict() for p in self.phases],
            "overall_confidence": self.overall_confidence,
            "phases_covered": len([p for p in self.phases if p.techniques or p.iocs]),
            "threat_actor_profile": self.threat_actor_profile,
            "estimated_campaign_duration": self.estimated_campaign_duration,
            "recommendations": self.recommendations,
        }


@dataclass
class ThreatCluster:
    """威胁聚类（按TTP相似性）"""

    cluster_id: str  # 唯一聚类ID
    size: int  # 聚类大小
    centroid_techniques: Set[str] = field(default_factory=set)  # 质心技术
    members: List[Dict[str, Any]] = field(default_factory=list)  # 聚类成员
    similarity_score: float = 0.0  # 相似度评分
    threat_level: str = "unknown"  # 威胁等级
    description: str = ""  # 聚类描述
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "cluster_id": self.cluster_id,
            "size": self.size,
            "centroid_techniques": list(self.centroid_techniques),
            "similarity_score": self.similarity_score,
            "threat_level": self.threat_level,
            "description": self.description,
            "members_count": len(self.members),
            "members_sample": self.members[:5],
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class ThreatActor:
    """威胁角色（攻击者档案）"""

    actor_id: str  # 攻击者ID
    aliases: List[str] = field(default_factory=list)  # 别名
    ttps: Set[str] = field(default_factory=set)  # TTPs (MITRE techniques)
    tools_used: List[str] = field(default_factory=list)  # 使用的工具
    campaigns: List[Dict[str, Any]] = field(default_factory=list)  # 活动列表
    activity_timeframe: Optional[Tuple[str, str]] = None  # (start, end)
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "actor_id": self.actor_id,
            "aliases": self.aliases,
            "ttps": list(self.ttps),
            "tools_used": self.tools_used,
            "campaigns_count": len(self.campaigns),
            "activity_timeframe": self.activity_timeframe,
            "confidence": self.confidence,
        }


@dataclass
class ThreatProfile:
    """统一威胁画像"""

    profile_id: str  # 唯一ID
    query_hash: Optional[str] = None  # 文件哈希
    cve_ids: List[str] = field(default_factory=list)  # 关联的CVE
    virustotal_findings: Optional[Dict[str, Any]] = None
    nvd_findings: List[Dict[str, Any]] = field(default_factory=list)
    github_findings: List[Dict[str, Any]] = field(default_factory=list)
    mitre_techniques: List[Dict[str, Any]] = field(default_factory=list)

    # 关联信息
    correlation_links: List[CorrelationLink] = field(default_factory=list)
    kill_chain: Optional[KillChain] = None
    threat_clusters: List[ThreatCluster] = field(default_factory=list)
    threat_actors: List[ThreatActor] = field(default_factory=list)

    # 综合评估
    overall_risk_score: float = 0.0
    risk_level: str = "unknown"
    correlation_confidence: float = 0.0
    sources_correlated: int = 0
    total_correlations: int = 0

    # 元数据
    timestamp: datetime = field(default_factory=datetime.now)
    deduplication_notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "profile_id": self.profile_id,
            "query_hash": self.query_hash,
            "cve_ids": self.cve_ids,
            "virustotal_findings": self.virustotal_findings,
            "nvd_findings": self.nvd_findings[:5] if self.nvd_findings else [],
            "github_findings": self.github_findings[:5] if self.github_findings else [],
            "mitre_techniques": self.mitre_techniques[:5] if self.mitre_techniques else [],
            "kill_chain": self.kill_chain.to_dict() if self.kill_chain else None,
            "threat_clusters": [c.to_dict() for c in self.threat_clusters],
            "threat_actors": [a.to_dict() for a in self.threat_actors],
            "overall_risk_score": self.overall_risk_score,
            "risk_level": self.risk_level,
            "correlation_confidence": self.correlation_confidence,
            "sources_correlated": self.sources_correlated,
            "total_correlations": self.total_correlations,
            "timestamp": self.timestamp.isoformat(),
            "deduplication_notes": self.deduplication_notes,
        }


class ThreatCorrelator:
    """
    跨源威胁情报关联引擎

    核心功能:
    - 跨源关联: CVE ID、MITRE技术、IOC交集
    - 攻击链重建: Kill chain 7阶段映射
    - 威胁聚类: 按TTP相似性聚合
    - 置信度评分: 多源印证

    使用示例:
        correlator = ThreatCorrelator()
        profile = correlator.correlate(aggregated_report)
        print(f"威胁等级: {profile.risk_level}")
        print(f"关联数: {profile.total_correlations}")
    """

    # Kill chain 阶段映射表
    KILL_CHAIN_MAPPINGS = {
        KillChasePhase.RECONNAISSANCE: [
            "T1592",  # Gather Victim Identity Information
            "T1598",  # Phishing for Information
            "T1589",  # Gather Victim Identity Information
        ],
        KillChasePhase.WEAPONIZATION: [
            "T1583",  # Acquire Infrastructure
            "T1586",  # Compromise Accounts
            "T1587",  # Develop Capabilities
        ],
        KillChasePhase.DELIVERY: [
            "T1566",  # Phishing
            "T1195",  # Supply Chain Compromise
            "T1199",  # Trusted Relationship
        ],
        KillChasePhase.EXPLOITATION: [
            "T1203",  # Exploitation for Client Execution
            "T1190",  # Exploit Public-Facing Application
            "T1068",  # Exploitation for Privilege Escalation
        ],
        KillChasePhase.INSTALLATION: [
            "T1547",  # Boot or Logon Autostart Execution
            "T1036",  # Masquerading
            "T1027",  # Obfuscated Files or Information
        ],
        KillChasePhase.C2_COMMUNICATION: [
            "T1071",  # Application Layer Protocol
            "T1092",  # Communication Through Removable Media
            "T1008",  # Fallback Channels
        ],
        KillChasePhase.ACTIONS_ON_OBJECTIVES: [
            "T1005",  # Data from Local System
            "T1020",  # Exfiltration of Data over C2 Channel
            "T1048",  # Exfiltration Over Alternative Protocol
        ],
    }

    def __init__(self, time_window_days: int = 30) -> None:
        """
        初始化威胁关联器

        Args:
            time_window_days: 时间窗口（天数），用于关联时间接近的威胁
        """
        self.time_window_days = time_window_days
        self.time_window = timedelta(days=time_window_days)
        self.stats = {
            "total_correlations": 0,
            "cve_matches": 0,
            "technique_matches": 0,
            "ioc_matches": 0,
            "time_window_matches": 0,
        }

    def correlate(self, aggregated_report: Dict[str, Any]) -> ThreatProfile:
        """
        将聚合报告的多源结果进行关联

        Args:
            aggregated_report: 来自OSINTAggregator的聚合报告

        Returns:
            ThreatProfile: 统一威胁画像
        """
        # 生成Profile ID
        profile_id = self._generate_profile_id(aggregated_report)

        # 初始化ThreatProfile
        profile = ThreatProfile(
            profile_id=profile_id, query_hash=aggregated_report.get("query_hash")
        )

        # 解析各源结果
        self._parse_sources(aggregated_report, profile)

        # 执行关联
        self._execute_correlations(profile)

        # 构建kill chain
        profile.kill_chain = self.build_kill_chain(profile)

        # 威胁聚类
        profile.threat_clusters = self.cluster_threats(profile)

        # 计算综合评分
        self._calculate_profile_scores(profile)

        return profile

    def _generate_profile_id(self, report: Dict[str, Any]) -> str:
        """生成唯一的Profile ID"""
        key = f"{report.get('query_type', 'unknown')}:{report.get('query_value', 'unknown')}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def _parse_sources(self, report: Dict[str, Any], profile: ThreatProfile) -> None:
        """解析聚合报告中的多源结果"""
        sources = report.get("sources", [])

        for source in sources:
            source_name = source.get("source_name", "unknown")
            findings = source.get("findings", [])

            if source_name == "VirusTotal":
                if findings:
                    profile.virustotal_findings = findings[0]
                    profile.sources_correlated += 1

            elif source_name == "NVD":
                for finding in findings:
                    profile.nvd_findings.append(finding)
                    cve_id = finding.get("cve_id")
                    if cve_id and cve_id not in profile.cve_ids:
                        profile.cve_ids.append(cve_id)
                if findings:
                    profile.sources_correlated += 1

            elif source_name == "GitHub":
                for finding in findings:
                    profile.github_findings.append(finding)
                    cve_id = finding.get("cve_id")
                    if cve_id and cve_id not in profile.cve_ids:
                        profile.cve_ids.append(cve_id)
                if findings:
                    profile.sources_correlated += 1

            elif source_name == "MITRE":
                for finding in findings:
                    profile.mitre_techniques.append(finding)
                if findings:
                    profile.sources_correlated += 1

    def _execute_correlations(self, profile: ThreatProfile) -> None:
        """执行多维度关联"""
        # 1. CVE ID匹配
        self._correlate_by_cve(profile)

        # 2. MITRE技术匹配
        self._correlate_by_techniques(profile)

        # 3. 文件哈希匹配
        self._correlate_by_hash(profile)

    def _correlate_by_cve(self, profile: ThreatProfile) -> None:
        """通过CVE ID进行关联"""
        if not profile.cve_ids:
            return

        # VT与NVD的CVE匹配
        vt_cves = self._extract_cves_from_vt(profile.virustotal_findings)
        for cve_id in vt_cves:
            if cve_id in profile.cve_ids:
                link = CorrelationLink(
                    source_finding_id=cve_id,
                    target_finding_id=cve_id,
                    source_name="VirusTotal",
                    target_source_name="NVD",
                    correlation_type=CorrelationType.CVE_MATCH,
                    confidence=0.95,
                    evidence=[f"CVE ID匹配: {cve_id}"],
                )
                profile.correlation_links.append(link)
                profile.total_correlations += 1
                self.stats["cve_matches"] += 1

    def _correlate_by_techniques(self, profile: ThreatProfile) -> None:
        """通过MITRE技术进行关联"""
        if not profile.mitre_techniques:
            return

        vt_techniques = self._extract_techniques_from_vt(profile.virustotal_findings)
        vt_cve_techniques = self._extract_techniques_from_cves(profile.nvd_findings)

        all_vt_techniques = vt_techniques | vt_cve_techniques

        for mitre_tech in profile.mitre_techniques:
            technique_id = mitre_tech.get("technique_id")
            if not technique_id:
                continue

            if technique_id in all_vt_techniques:
                link = CorrelationLink(
                    source_finding_id=technique_id,
                    target_finding_id=technique_id,
                    source_name="MITRE",
                    target_source_name="VT/CVE",
                    correlation_type=CorrelationType.TECHNIQUE_MATCH,
                    confidence=0.90,
                    evidence=[f"MITRE技术匹配: {technique_id}"],
                )
                profile.correlation_links.append(link)
                profile.total_correlations += 1
                self.stats["technique_matches"] += 1

    def _correlate_by_hash(self, profile: ThreatProfile) -> None:
        """通过文件哈希进行关联"""
        if not profile.query_hash:
            return

        # VT结果中的hash
        if profile.virustotal_findings:
            vt_hash = profile.virustotal_findings.get("file_hash")
            if vt_hash == profile.query_hash:
                link = CorrelationLink(
                    source_finding_id=profile.query_hash,
                    target_finding_id=profile.query_hash,
                    source_name="Query",
                    target_source_name="VirusTotal",
                    correlation_type=CorrelationType.HASH_MATCH,
                    confidence=1.0,
                    evidence=[f"文件哈希匹配: {profile.query_hash}"],
                )
                profile.correlation_links.append(link)
                profile.total_correlations += 1

    def build_kill_chain(self, profile: ThreatProfile) -> KillChain:
        """
        基于关联的发现重建攻击链

        Args:
            profile: ThreatProfile

        Returns:
            KillChain: 完整的攻击链
        """
        kill_chain_phases = []
        all_techniques = self._collect_all_techniques(profile)

        for phase_enum in KillChasePhase:
            phase_techniques_ids = self.KILL_CHAIN_MAPPINGS.get(phase_enum, [])

            # 匹配该阶段的技术
            matching_techniques = [
                t for t in all_techniques if self._extract_technique_id(t) in phase_techniques_ids
            ]

            # 提取该阶段的IOC
            phase_iocs = self._extract_iocs_for_phase(profile, phase_enum)

            # 提取该阶段的原始发现
            phase_findings = self._extract_findings_for_phase(profile, phase_enum)

            # 计算该阶段的置信度
            confidence = self._calculate_phase_confidence(
                matching_techniques, phase_iocs, phase_findings
            )

            phase = KillChainPhase(
                phase=phase_enum,
                description=self._get_phase_description(phase_enum),
                techniques=matching_techniques[:10],
                iocs=phase_iocs[:10],
                findings=phase_findings[:5],
                confidence=confidence,
            )
            kill_chain_phases.append(phase)

        # 计算整体置信度
        overall_confidence = self._calculate_overall_kill_chain_confidence(kill_chain_phases)

        # 生成建议
        recommendations = self._generate_kill_chain_recommendations(kill_chain_phases)

        return KillChain(
            phases=kill_chain_phases,
            overall_confidence=overall_confidence,
            recommendations=recommendations,
        )

    def cluster_threats(self, profile: ThreatProfile) -> List[ThreatCluster]:
        """
        根据TTP相似性进行威胁聚类

        使用Jaccard相似度进行聚类

        Args:
            profile: ThreatProfile

        Returns:
            List[ThreatCluster]: 聚类结果
        """
        if not profile.mitre_techniques:
            return []

        # 提取各个发现的TTP集合
        threat_ttps = []
        for finding in profile.mitre_techniques:
            technique_id = self._extract_technique_id(finding)
            if technique_id:
                threat_ttps.append(
                    {"id": technique_id, "techniques": {technique_id}, "finding": finding}
                )

        if len(threat_ttps) <= 1:
            return []

        # 简单的聚类：通过Jaccard相似度
        clusters = []
        visited = set()

        for i, threat_i in enumerate(threat_ttps):
            if i in visited:
                continue

            cluster_members = [threat_i["finding"]]
            cluster_techniques = threat_i["techniques"].copy()
            visited.add(i)

            # 找出所有相似的威胁
            for j in range(i + 1, len(threat_ttps)):
                if j in visited:
                    continue

                threat_j = threat_ttps[j]
                similarity = self._jaccard_similarity(
                    threat_i["techniques"], threat_j["techniques"]
                )

                # 相似度阈值0.3
                if similarity >= 0.3:
                    cluster_members.append(threat_j["finding"])
                    cluster_techniques.update(threat_j["techniques"])
                    visited.add(j)

            # 创建聚类
            cluster_id = hashlib.sha256(",".join(sorted(cluster_techniques)).encode()).hexdigest()[
                :12
            ]

            threat_level = self._estimate_cluster_threat_level(cluster_members)

            cluster = ThreatCluster(
                cluster_id=cluster_id,
                size=len(cluster_members),
                centroid_techniques=cluster_techniques,
                members=cluster_members,
                similarity_score=len(cluster_techniques) / max(len(threat_ttps), 1),
                threat_level=threat_level,
                description=f"TTP聚类: {', '.join(list(cluster_techniques)[:3])}",
            )
            clusters.append(cluster)

        return clusters

    # 辅助方法
    def _extract_cves_from_vt(self, vt_finding: Optional[Dict[str, Any]]) -> Set[str]:
        """从VT结果提取CVE"""
        if not vt_finding:
            return set()
        # VT可能在标签或其他字段中包含CVE
        cves = set()
        tags = vt_finding.get("tags", [])
        for tag in tags:
            if tag.startswith("CVE-"):
                cves.add(tag)
        return cves

    def _extract_techniques_from_vt(self, vt_finding: Optional[Dict[str, Any]]) -> Set[str]:
        """从VT结果提取MITRE技术"""
        if not vt_finding:
            return set()
        techniques = set()
        tags = vt_finding.get("tags", [])
        for tag in tags:
            if tag.startswith("T"):  # MITRE技术ID格式
                techniques.add(tag)
        return techniques

    def _extract_techniques_from_cves(self, cve_findings: List[Dict[str, Any]]) -> Set[str]:
        """从CVE结果提取MITRE技术"""
        techniques = set()
        for finding in cve_findings:
            # CVE描述中可能包含技术引用
            description = finding.get("description", "").upper()
            # 简单的正则匹配
            import re

            matches = re.findall(r"T\d{4}", description)
            techniques.update(matches)
        return techniques

    def _extract_technique_id(self, finding: Dict[str, Any]) -> Optional[str]:
        """从发现中提取技术ID"""
        return finding.get("technique_id")

    def _extract_iocs_for_phase(
        self, profile: ThreatProfile, phase: KillChasePhase
    ) -> List[Dict[str, Any]]:
        """提取特定Kill Chain阶段的IOC"""
        # 简化实现：根据阶段特征提取IOC
        iocs = []

        if phase == KillChasePhase.DELIVERY:
            # Delivery阶段关联域名和IP
            for finding in profile.github_findings + profile.nvd_findings:
                refs = finding.get("references", [])
                for ref in refs[:2]:
                    iocs.append({"type": "url", "value": ref})

        elif phase == KillChasePhase.C2_COMMUNICATION:
            # C2阶段关联通信相关IOC
            for finding in profile.mitre_techniques:
                if "C2" in str(finding.get("name", "")):
                    iocs.append({"type": "technique", "value": finding})

        return iocs

    def _extract_findings_for_phase(
        self, profile: ThreatProfile, phase: KillChasePhase
    ) -> List[Dict[str, Any]]:
        """提取特定Kill Chain阶段的原始发现"""
        findings = []

        phase_keywords = {
            KillChasePhase.RECONNAISSANCE: ["information", "gather", "scout"],
            KillChasePhase.WEAPONIZATION: ["exploit", "vulnerability", "develop"],
            KillChasePhase.DELIVERY: ["deliver", "distribution", "install"],
            KillChasePhase.EXPLOITATION: ["exploit", "execution", "privilege"],
            KillChasePhase.INSTALLATION: ["persistence", "lateral", "install"],
            KillChasePhase.C2_COMMUNICATION: ["c2", "command", "control", "exfil"],
            KillChasePhase.ACTIONS_ON_OBJECTIVES: ["data", "exfil", "impact"],
        }

        keywords = phase_keywords.get(phase, [])

        for finding in profile.mitre_techniques + profile.nvd_findings:
            finding_str = str(finding).lower()
            if any(kw in finding_str for kw in keywords):
                findings.append(finding)

        return findings

    def _calculate_phase_confidence(
        self,
        techniques: List[Dict[str, Any]],
        iocs: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
    ) -> float:
        """计算Kill Chain阶段的置信度"""
        confidence = 0.0
        total_evidence = 0

        if techniques:
            confidence += min(len(techniques) * 0.1, 0.4)
            total_evidence += 1

        if iocs:
            confidence += min(len(iocs) * 0.1, 0.3)
            total_evidence += 1

        if findings:
            confidence += min(len(findings) * 0.1, 0.3)
            total_evidence += 1

        return min(confidence, 1.0)

    def _calculate_overall_kill_chain_confidence(self, phases: List[KillChainPhase]) -> float:
        """计算整体Kill Chain置信度"""
        if not phases:
            return 0.0

        covered_phases = sum(1 for p in phases if p.confidence > 0)
        return covered_phases / len(phases) if phases else 0.0

    def _get_phase_description(self, phase: KillChasePhase) -> str:
        """获取Kill Chain阶段描述"""
        descriptions = {
            KillChasePhase.RECONNAISSANCE: "目标信息收集和侦查",
            KillChasePhase.WEAPONIZATION: "漏洞开发和payload准备",
            KillChasePhase.DELIVERY: "恶意代码传递和分发",
            KillChasePhase.EXPLOITATION: "漏洞利用和代码执行",
            KillChasePhase.INSTALLATION: "恶意软件安装和持久化",
            KillChasePhase.C2_COMMUNICATION: "C2通信和远程控制",
            KillChasePhase.ACTIONS_ON_OBJECTIVES: "数据泄露和系统破坏",
        }
        return descriptions.get(phase, "")

    def _generate_kill_chain_recommendations(self, phases: List[KillChainPhase]) -> List[str]:
        """生成Kill Chain防护建议"""
        recommendations = []

        for phase in phases:
            if phase.confidence > 0.5:
                if phase.phase == KillChasePhase.DELIVERY:
                    recommendations.append("加强邮件安全和URL过滤，防止恶意代码传递")
                elif phase.phase == KillChasePhase.EXPLOITATION:
                    recommendations.append("及时修复系统漏洞，部署入侵防御系统")
                elif phase.phase == KillChasePhase.INSTALLATION:
                    recommendations.append("加强端点检测和响应(EDR)，阻止持久化机制")
                elif phase.phase == KillChasePhase.C2_COMMUNICATION:
                    recommendations.append("监控网络流量，检测异常出站连接")

        return recommendations

    def _collect_all_techniques(self, profile: ThreatProfile) -> List[Dict[str, Any]]:
        """收集所有MITRE技术"""
        return profile.mitre_techniques

    def _jaccard_similarity(self, set_a: Set[str], set_b: Set[str]) -> float:
        """计算两个集合的Jaccard相似度"""
        if not set_a and not set_b:
            return 1.0

        intersection = len(set_a & set_b)
        union = len(set_a | set_b)

        return intersection / union if union > 0 else 0.0

    def _estimate_cluster_threat_level(self, members: List[Dict[str, Any]]) -> str:
        """评估聚类的威胁等级"""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for member in members:
            severity = (member.get("severity") or "").lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        if severity_counts["critical"] > 0:
            return "critical"
        if severity_counts["high"] > 0:
            return "high"
        if severity_counts["medium"] > 0:
            return "medium"
        return "low"

    def _calculate_profile_scores(self, profile: ThreatProfile) -> None:
        """计算Profile的综合评分"""
        # 基于CVE数量
        cve_score = min(len(profile.cve_ids) * 5, 30)

        # 基于技术数量
        technique_score = min(len(profile.mitre_techniques) * 3, 30)

        # 基于关联数量
        correlation_score = min(profile.total_correlations * 2, 20)

        # 基于VT检测
        vt_score = 0
        if profile.virustotal_findings:
            malicious_count = profile.virustotal_findings.get("malicious_count", 0)
            total_engines = profile.virustotal_findings.get("total_engines", 1)
            vt_score = (malicious_count / total_engines) * 20 if total_engines > 0 else 0

        profile.overall_risk_score = min(
            cve_score + technique_score + correlation_score + vt_score, 100.0
        )

        if profile.overall_risk_score >= 80:
            profile.risk_level = "critical"
        elif profile.overall_risk_score >= 60:
            profile.risk_level = "high"
        elif profile.overall_risk_score >= 40:
            profile.risk_level = "medium"
        elif profile.overall_risk_score >= 20:
            profile.risk_level = "low"
        else:
            profile.risk_level = "clean"

        # 关联置信度
        if profile.sources_correlated > 0:
            profile.correlation_confidence = profile.total_correlations / (
                profile.sources_correlated * 2
            )
            profile.correlation_confidence = min(profile.correlation_confidence, 1.0)


def create_threat_correlator(**kwargs: Any) -> ThreatCorrelator:
    """创建威胁关联器实例"""
    return ThreatCorrelator(**kwargs)


# 测试入口
if __name__ == "__main__":
    import json

    logging.basicConfig(level=logging.INFO)

    # 示例使用
    correlator = ThreatCorrelator()

    # 模拟聚合报告
    sample_report = {
        "query_type": "hash",
        "query_value": "abc123def456",
        "query_hash": "abc123def456",
        "sources": [
            {
                "source_name": "VirusTotal",
                "findings": [
                    {
                        "file_hash": "abc123def456",
                        "malicious_count": 5,
                        "total_engines": 70,
                        "tags": ["CVE-2024-1234", "T1566"],
                    }
                ],
            },
            {
                "source_name": "NVD",
                "findings": [
                    {
                        "cve_id": "CVE-2024-1234",
                        "cvss_v3_score": 7.5,
                        "severity": "high",
                        "description": "Remote code execution via T1190",
                    }
                ],
            },
            {
                "source_name": "MITRE",
                "findings": [
                    {"technique_id": "T1566", "name": "Phishing", "tactics": ["initial-access"]}
                ],
            },
        ],
    }

    profile = correlator.correlate(sample_report)
    print(json.dumps(profile.to_dict(), indent=2, default=str))
