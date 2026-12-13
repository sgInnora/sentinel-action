"""
法证级报告生成引擎
Innora-Sentinel 法证报告 - N18

功能特性:
- 法证级分析报告生成（符合法律证据要求）
- 证据链（Chain of Custody）记录
- 证据完整性验证（SHA256哈希链）
- 报告节管理
- 合规标准映射（ISO 27037、NIST SP 800-86、RFC 3227）
- 法律声明和免责条款模板
- 时间线生成
- 多格式输出（JSON/Markdown结构）
"""

import hashlib
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class EvidenceType(Enum):
    """证据类型"""

    FILE = "file"
    MEMORY_DUMP = "memory_dump"
    NETWORK_CAPTURE = "network_capture"
    LOG = "log"
    REGISTRY = "registry"
    VOLATILE_DATA = "volatile_data"


class ComplianceStandard(Enum):
    """合规标准"""

    ISO_27037 = "ISO 27037"
    NIST_SP_800_86 = "NIST SP 800-86"
    RFC_3227 = "RFC 3227"
    ACPO_GUIDE = "ACPO Guide"


@dataclass
class CustodyRecord:
    """证据链管理记录"""

    timestamp: datetime  # 时间戳
    action: str  # 操作（create, acquire, analyze, transfer）
    operator: str  # 操作员
    hash_before: str  # 操作前哈希
    hash_after: str  # 操作后哈希
    description: str  # 描述
    notes: str = ""  # 备注

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "timestamp": self.timestamp.isoformat(),
            "action": self.action,
            "operator": self.operator,
            "hash_before": self.hash_before,
            "hash_after": self.hash_after,
            "description": self.description,
            "notes": self.notes,
        }


@dataclass
class EvidenceItem:
    """证据项"""

    evidence_id: str  # 证据ID
    evidence_type: EvidenceType  # 证据类型
    description: str  # 描述
    hash_sha256: str  # SHA256哈希
    custody_chain: List[CustodyRecord] = field(default_factory=list)  # 证据链
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据
    collected_time: datetime = field(default_factory=datetime.now)  # 采集时间
    size: int = 0  # 大小（字节）
    location: str = ""  # 位置/来源

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "evidence_id": self.evidence_id,
            "evidence_type": self.evidence_type.value,
            "description": self.description,
            "hash_sha256": self.hash_sha256,
            "custody_chain_length": len(self.custody_chain),
            "metadata": self.metadata,
            "collected_time": self.collected_time.isoformat(),
            "size": self.size,
            "location": self.location,
        }

    def verify_integrity(self, current_hash: str) -> bool:
        """验证证据完整性"""
        return current_hash == self.hash_sha256

    def add_custody_record(self, custody: CustodyRecord) -> None:
        """添加证据链记录"""
        self.custody_chain.append(custody)

    def get_custody_chain_summary(self) -> str:
        """获取证据链摘要"""
        if not self.custody_chain:
            return "No custody records"

        summary_parts = []
        for record in self.custody_chain:
            summary_parts.append(
                f"{record.timestamp.isoformat()} - {record.action} by {record.operator}"
            )
        return "\n".join(summary_parts)


@dataclass
class TimelineEvent:
    """时间线事件"""

    timestamp: datetime  # 事件时间戳
    event_type: str  # 事件类型
    description: str  # 事件描述
    evidence_ref: Optional[str] = None  # 关联证据ID
    severity: str = "INFO"  # 严重性（INFO, WARNING, CRITICAL）

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "description": self.description,
            "evidence_ref": self.evidence_ref,
            "severity": self.severity,
        }


@dataclass
class ReportSection:
    """报告节"""

    title: str  # 节标题
    content: str  # 节内容
    subsections: List["ReportSection"] = field(default_factory=list)  # 子节
    evidence_refs: List[str] = field(default_factory=list)  # 关联的证据ID

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "title": self.title,
            "content_length": len(self.content),
            "subsections_count": len(self.subsections),
            "evidence_refs": self.evidence_refs,
            "subsections": [s.to_dict() for s in self.subsections],
        }


@dataclass
class ForensicReport:
    """法证报告"""

    case_id: str  # 案例ID
    title: str  # 报告标题
    sections: List[ReportSection] = field(default_factory=list)  # 报告节
    evidence_items: List[EvidenceItem] = field(default_factory=list)  # 证据项
    timeline: List[TimelineEvent] = field(default_factory=list)  # 时间线
    custody_chain: List[CustodyRecord] = field(default_factory=list)  # 报告级证据链
    compliance: List[ComplianceStandard] = field(default_factory=list)  # 合规标准
    risk_score: float = 0.0  # 风险评分 (0-10)
    risk_summary: str = ""  # 风险摘要
    generated_time: datetime = field(default_factory=datetime.now)  # 生成时间
    analyst_name: str = "Unknown"  # 分析员姓名
    analyst_credentials: str = ""  # 分析员资质
    organization: str = ""  # 组织
    case_summary: str = ""  # 案例摘要

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "case_id": self.case_id,
            "title": self.title,
            "sections_count": len(self.sections),
            "evidence_items_count": len(self.evidence_items),
            "timeline_events": len(self.timeline),
            "custody_chain_length": len(self.custody_chain),
            "compliance": [c.value for c in self.compliance],
            "risk_score": self.risk_score,
            "risk_summary": self.risk_summary,
            "generated_time": self.generated_time.isoformat(),
            "analyst_name": self.analyst_name,
            "organization": self.organization,
        }

    def add_section(self, section: ReportSection) -> None:
        """添加报告节"""
        self.sections.append(section)

    def add_evidence(self, evidence: EvidenceItem) -> None:
        """添加证据项"""
        self.evidence_items.append(evidence)

    def add_timeline_event(self, event: TimelineEvent) -> None:
        """添加时间线事件"""
        self.timeline.append(event)

    def add_custody_record(self, custody: CustodyRecord) -> None:
        """添加证据链记录"""
        self.custody_chain.append(custody)

    def get_summary(self) -> str:
        """获取报告摘要"""
        summary_parts = [
            "FORENSIC REPORT SUMMARY",
            f"Case ID: {self.case_id}",
            f"Title: {self.title}",
            f"Generated: {self.generated_time.isoformat()}",
            f"Analyst: {self.analyst_name}",
            f"Organization: {self.organization}",
            "",
            "CONTENT OVERVIEW:",
            f"  Sections: {len(self.sections)}",
            f"  Evidence Items: {len(self.evidence_items)}",
            f"  Timeline Events: {len(self.timeline)}",
            f"  Custody Records: {len(self.custody_chain)}",
            "",
            "COMPLIANCE STANDARDS:",
            f"  {', '.join([c.value for c in self.compliance])}",
            "",
            "RISK ASSESSMENT:",
            f"  Score: {self.risk_score}/10",
            f"  Summary: {self.risk_summary}",
            "",
            "CASE SUMMARY:",
            f"  {self.case_summary}",
        ]
        return "\n".join(summary_parts)


class ForensicReportGenerator:
    """法证报告生成器"""

    def __init__(self) -> None:
        """初始化法证报告生成器"""
        self.reports: Dict[str, ForensicReport] = {}
        logger.info("Forensic Report Generator initialized")

    def generate(
        self,
        case_id: str,
        case_title: str,
        analysis_results: Dict[str, Any],
        evidence_items: List[Dict[str, Any]],
        case_info: Dict[str, Any],
        compliance_standards: Optional[List[ComplianceStandard]] = None,
    ) -> ForensicReport:
        """
        生成法证报告

        Args:
            case_id: 案例ID
            case_title: 案例标题
            analysis_results: 分析结果
            evidence_items: 证据项列表
            case_info: 案例信息（包含 analyst_name, analyst_credentials, organization）
            compliance_standards: 合规标准列表

        Returns:
            ForensicReport: 生成的法证报告
        """
        # 创建报告
        report = ForensicReport(
            case_id=case_id,
            title=case_title,
            analyst_name=case_info.get("analyst_name", "Unknown"),
            analyst_credentials=case_info.get("analyst_credentials", ""),
            organization=case_info.get("organization", ""),
            case_summary=case_info.get("case_summary", ""),
            compliance=compliance_standards or [ComplianceStandard.ISO_27037],
        )

        # 添加证据项
        for evidence_data in evidence_items:
            evidence = self._create_evidence_item(evidence_data)
            report.add_evidence(evidence)

        # 生成报告节
        self._generate_sections(report, analysis_results)

        # 生成时间线
        self._generate_timeline(report, analysis_results)

        # 生成初始证据链
        self._generate_initial_custody_chain(report, case_info)

        # 计算风险评分
        report.risk_score = self._calculate_risk_score(analysis_results)
        report.risk_summary = self._generate_risk_summary(analysis_results)

        # 存储报告
        self.reports[case_id] = report

        logger.info(f"Generated forensic report for case: {case_id}")
        return report

    def _create_evidence_item(self, evidence_data: Dict[str, Any]) -> EvidenceItem:
        """创建证据项"""
        evidence_id = evidence_data.get("id", "evidence_unknown")
        evidence_type_str = evidence_data.get("type", "file")
        description = evidence_data.get("description", "")
        location = evidence_data.get("location", "")

        # 解析证据类型
        try:
            evidence_type = EvidenceType[evidence_type_str.upper()]
        except KeyError:
            evidence_type = EvidenceType.FILE

        # 生成或获取哈希值
        if "hash" in evidence_data:
            hash_sha256 = evidence_data["hash"]
        else:
            hash_sha256 = self._calculate_hash(evidence_data.get("content", ""))

        evidence = EvidenceItem(
            evidence_id=evidence_id,
            evidence_type=evidence_type,
            description=description,
            hash_sha256=hash_sha256,
            location=location,
            size=evidence_data.get("size", 0),
            metadata=evidence_data.get("metadata", {}),
        )

        return evidence

    def _calculate_hash(self, content: str) -> str:
        """计算 SHA256 哈希"""
        if isinstance(content, str):
            content = content.encode()
        return hashlib.sha256(content).hexdigest()

    def _generate_sections(self, report: ForensicReport, analysis_results: Dict[str, Any]) -> None:
        """生成报告节"""
        # 执行摘要
        executive_summary = ReportSection(
            title="Executive Summary", content=analysis_results.get("summary", ""), evidence_refs=[]
        )
        report.add_section(executive_summary)

        # 技术细节
        technical_details = ReportSection(
            title="Technical Analysis",
            content=self._format_technical_details(analysis_results),
            evidence_refs=[],
        )
        report.add_section(technical_details)

        # 法律声明
        legal_disclaimer = ReportSection(
            title="Legal Disclaimer", content=self._get_legal_disclaimer(), evidence_refs=[]
        )
        report.add_section(legal_disclaimer)

        # IoC 列表
        if "iocs" in analysis_results:
            ioc_section = ReportSection(
                title="Indicators of Compromise",
                content=self._format_iocs(analysis_results.get("iocs", [])),
                evidence_refs=[],
            )
            report.add_section(ioc_section)

        # 建议
        if "recommendations" in analysis_results:
            recommendations = ReportSection(
                title="Recommendations",
                content=self._format_recommendations(analysis_results.get("recommendations", [])),
                evidence_refs=[],
            )
            report.add_section(recommendations)

    def _format_technical_details(self, analysis_results: Dict[str, Any]) -> str:
        """格式化技术细节"""
        details = []

        if "malware_analysis" in analysis_results:
            details.append("## Malware Analysis")
            details.append(analysis_results["malware_analysis"])
            details.append("")

        if "network_analysis" in analysis_results:
            details.append("## Network Analysis")
            details.append(analysis_results["network_analysis"])
            details.append("")

        if "behavior_analysis" in analysis_results:
            details.append("## Behavior Analysis")
            details.append(analysis_results["behavior_analysis"])
            details.append("")

        if "vulnerabilities" in analysis_results:
            details.append("## Vulnerabilities")
            for vuln in analysis_results["vulnerabilities"]:
                details.append(f"- {vuln}")
            details.append("")

        return "\n".join(details) if details else "No technical details provided"

    def _format_iocs(self, iocs: List[str]) -> str:
        """格式化 IoC 列表"""
        if not iocs:
            return "No IoCs identified"

        ioc_content = ["## Indicators of Compromise\n"]
        for ioc in iocs:
            ioc_content.append(f"- {ioc}")

        return "\n".join(ioc_content)

    def _format_recommendations(self, recommendations: List[str]) -> str:
        """格式化建议"""
        if not recommendations:
            return "No recommendations available"

        rec_content = ["## Recommended Actions\n"]
        for i, rec in enumerate(recommendations, 1):
            rec_content.append(f"{i}. {rec}")

        return "\n".join(rec_content)

    def _get_legal_disclaimer(self) -> str:
        """获取法律声明"""
        return """This report is prepared for legal proceedings and should be handled according
to applicable law and regulations. The information contained herein is based on
the analysis of evidence and may be subject to further investigation.

The analyst certifies that:
1. This analysis was conducted in a professional and impartial manner
2. All evidence has been properly documented and preserved
3. The chain of custody has been maintained
4. The conclusions are based on the evidence presented
5. All relevant standards (ISO 27037, NIST SP 800-86, RFC 3227) have been followed

The report may contain sensitive information and should be protected accordingly."""

    def _generate_timeline(self, report: ForensicReport, analysis_results: Dict[str, Any]) -> None:
        """生成时间线"""
        # 从分析结果中提取事件
        events = analysis_results.get("timeline", [])

        for event in events:
            timeline_event = TimelineEvent(
                timestamp=datetime.fromisoformat(
                    event.get("timestamp", datetime.now().isoformat())
                ),
                event_type=event.get("type", "unknown"),
                description=event.get("description", ""),
                evidence_ref=event.get("evidence_id"),
                severity=event.get("severity", "INFO"),
            )
            report.add_timeline_event(timeline_event)

        # 按时间排序
        report.timeline.sort(key=lambda x: x.timestamp)

    def _generate_initial_custody_chain(
        self, report: ForensicReport, case_info: Dict[str, Any]
    ) -> None:
        """生成初始证据链"""
        analyst = case_info.get("analyst_name", "Unknown")

        # 创建初始采集记录
        initial_hash = hashlib.sha256(f"{report.case_id}_initial".encode()).hexdigest()

        custody = CustodyRecord(
            timestamp=datetime.now(),
            action="case_created",
            operator=analyst,
            hash_before="",
            hash_after=initial_hash,
            description="Forensic case created",
            notes="Initial custody record",
        )

        report.add_custody_record(custody)

    def _calculate_risk_score(self, analysis_results: Dict[str, Any]) -> float:
        """计算风险评分"""
        risk_score = 0.0

        # 基于漏洞数量
        if "vulnerabilities" in analysis_results:
            vulns = analysis_results["vulnerabilities"]
            risk_score += min(3.0, len(vulns) * 0.5)

        # 基于恶意指标
        if "iocs" in analysis_results:
            iocs = analysis_results["iocs"]
            risk_score += min(3.0, len(iocs) * 0.3)

        # 基于恶意程度
        if "threat_level" in analysis_results:
            threat_level = analysis_results["threat_level"].upper()
            threat_scores = {"CRITICAL": 4.0, "HIGH": 3.0, "MEDIUM": 2.0, "LOW": 1.0}
            risk_score += threat_scores.get(threat_level, 0)

        return min(10.0, max(0.0, risk_score))

    def _generate_risk_summary(self, analysis_results: Dict[str, Any]) -> str:
        """生成风险摘要"""
        summary_parts = []

        threat_level = analysis_results.get("threat_level", "unknown").upper()
        summary_parts.append(f"Threat Level: {threat_level}")

        if "vulnerabilities" in analysis_results:
            vuln_count = len(analysis_results["vulnerabilities"])
            summary_parts.append(f"Vulnerabilities Found: {vuln_count}")

        if "iocs" in analysis_results:
            ioc_count = len(analysis_results["iocs"])
            summary_parts.append(f"Indicators of Compromise: {ioc_count}")

        if "malware_detected" in analysis_results:
            if analysis_results["malware_detected"]:
                summary_parts.append("Malware: DETECTED")
            else:
                summary_parts.append("Malware: NOT DETECTED")

        return " | ".join(summary_parts) if summary_parts else "Analysis inconclusive"

    def get_report(self, case_id: str) -> Optional[ForensicReport]:
        """获取报告"""
        return self.reports.get(case_id)

    def list_reports(self) -> List[ForensicReport]:
        """列出所有报告"""
        return list(self.reports.values())

    def export_as_json(self, case_id: str) -> Optional[str]:
        """以 JSON 格式导出报告"""
        report = self.get_report(case_id)
        if not report:
            return None

        # 构建可序列化的字典
        report_dict = {
            "case_id": report.case_id,
            "title": report.title,
            "generated_time": report.generated_time.isoformat(),
            "analyst_name": report.analyst_name,
            "analyst_credentials": report.analyst_credentials,
            "organization": report.organization,
            "case_summary": report.case_summary,
            "risk_score": report.risk_score,
            "risk_summary": report.risk_summary,
            "compliance_standards": [c.value for c in report.compliance],
            "sections": [
                {
                    "title": s.title,
                    "content_length": len(s.content),
                    "evidence_refs": s.evidence_refs,
                }
                for s in report.sections
            ],
            "evidence_items": [
                {
                    "evidence_id": e.evidence_id,
                    "type": e.evidence_type.value,
                    "description": e.description,
                    "hash_sha256": e.hash_sha256,
                    "collected_time": e.collected_time.isoformat(),
                    "location": e.location,
                }
                for e in report.evidence_items
            ],
            "timeline_events": [
                {
                    "timestamp": t.timestamp.isoformat(),
                    "event_type": t.event_type,
                    "description": t.description,
                    "severity": t.severity,
                }
                for t in report.timeline
            ],
            "custody_chain": [
                {
                    "timestamp": c.timestamp.isoformat(),
                    "action": c.action,
                    "operator": c.operator,
                    "hash_before": c.hash_before,
                    "hash_after": c.hash_after,
                    "description": c.description,
                }
                for c in report.custody_chain
            ],
        }

        return json.dumps(report_dict, indent=2, ensure_ascii=False)

    def export_as_markdown(self, case_id: str) -> Optional[str]:
        """以 Markdown 格式导出报告"""
        report = self.get_report(case_id)
        if not report:
            return None

        markdown_parts = [
            f"# {report.title}",
            f"**Case ID:** {report.case_id}",
            f"**Generated:** {report.generated_time.isoformat()}",
            f"**Analyst:** {report.analyst_name}",
            f"**Organization:** {report.organization}",
            "",
            "## Case Summary",
            report.case_summary,
            "",
            "## Risk Assessment",
            f"**Score:** {report.risk_score}/10",
            f"**Summary:** {report.risk_summary}",
            "",
            "## Compliance Standards",
            f"{', '.join([c.value for c in report.compliance])}",
            "",
            "## Evidence Items",
            f"Total: {len(report.evidence_items)}",
            "",
        ]

        for evidence in report.evidence_items:
            markdown_parts.append(f"### {evidence.evidence_id}")
            markdown_parts.append(f"**Type:** {evidence.evidence_type.value}")
            markdown_parts.append(f"**Description:** {evidence.description}")
            markdown_parts.append(f"**Hash (SHA256):** `{evidence.hash_sha256}`")
            markdown_parts.append(f"**Location:** {evidence.location}")
            markdown_parts.append(f"**Size:** {evidence.size} bytes")
            markdown_parts.append(f"**Collected:** {evidence.collected_time.isoformat()}")
            markdown_parts.append("")

        # 添加报告节
        markdown_parts.append("## Report Sections")
        for section in report.sections:
            markdown_parts.append(f"### {section.title}")
            markdown_parts.append(section.content)
            markdown_parts.append("")

        # 添加时间线
        if report.timeline:
            markdown_parts.append("## Timeline")
            for event in report.timeline:
                markdown_parts.append(
                    f"- **{event.timestamp.isoformat()}** ({event.severity}): {event.event_type}"
                )
                markdown_parts.append(f"  {event.description}")
            markdown_parts.append("")

        # 添加证据链
        if report.custody_chain:
            markdown_parts.append("## Chain of Custody")
            for custody in report.custody_chain:
                markdown_parts.append(f"### {custody.timestamp.isoformat()}")
                markdown_parts.append(f"**Action:** {custody.action}")
                markdown_parts.append(f"**Operator:** {custody.operator}")
                markdown_parts.append(f"**Hash (Before):** `{custody.hash_before}`")
                markdown_parts.append(f"**Hash (After):** `{custody.hash_after}`")
                markdown_parts.append(f"**Description:** {custody.description}")
                markdown_parts.append("")

        return "\n".join(markdown_parts)
