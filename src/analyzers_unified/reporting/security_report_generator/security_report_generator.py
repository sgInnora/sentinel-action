"""Canonical security report generator implementation.

安全报告生成器
==============

企业级安全报告自动生成。

功能:
- 多格式报告
- 可视化图表
- 趋势分析
- 导出功能
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class ReportFormat(Enum):
    """报告格式"""

    MARKDOWN = "markdown"
    HTML = "html"
    PDF = "pdf"
    JSON = "json"


class ReportSeverity(Enum):
    """严重性级别"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    """安全发现"""

    id: str
    title: str
    description: str
    severity: ReportSeverity
    category: str
    cwe_id: str
    cvss: Optional[float] = None
    location: str = ""
    evidence: List[str] = field(default_factory=list)
    remediation: str = ""
    references: List[str] = field(default_factory=list)


@dataclass
class ReportMetadata:
    """报告元数据"""

    title: str
    target: str
    author: str = "Innora-Sentinel"
    date: str = ""
    version: str = "1.0"
    classification: str = "Confidential"


class SecurityReportGenerator:
    """安全报告生成器"""

    def __init__(self) -> None:
        self.template_dir = "templates/reports"

    def generate(
        self,
        findings: List[Finding],
        metadata: ReportMetadata,
        format: ReportFormat = ReportFormat.MARKDOWN,
    ) -> str:
        """生成报告"""
        if format == ReportFormat.MARKDOWN:
            return self._generate_markdown(findings, metadata)
        if format == ReportFormat.HTML:
            return self._generate_html(findings, metadata)
        if format == ReportFormat.JSON:
            return self._generate_json(findings, metadata)
        return str(findings)

    def _generate_markdown(self, findings: List[Finding], metadata: ReportMetadata) -> str:
        """生成Markdown报告"""
        lines = []

        # 标题
        lines.append(f"# {metadata.title}")
        lines.append("")
        lines.append(f"**目标**: {metadata.target}")
        lines.append(f"**日期**: {metadata.date or datetime.now().strftime('%Y-%m-%d')}")
        lines.append(f"**版本**: {metadata.version}")
        lines.append("")

        # 执行摘要
        lines.append("## 执行摘要")
        lines.append("")
        lines.append(f"本次安全分析共发现 **{len(findings)}** 个安全问题：")
        lines.append("")

        # 按严重性分组统计
        severity_counts = self._count_by_severity(findings)
        for sev in [
            ReportSeverity.CRITICAL,
            ReportSeverity.HIGH,
            ReportSeverity.MEDIUM,
            ReportSeverity.LOW,
            ReportSeverity.INFO,
        ]:
            count = severity_counts.get(sev, 0)
            emoji = self._severity_emoji(sev)
            lines.append(f"- {emoji} **{sev.value.upper()}**: {count}")
        lines.append("")

        # 详细发现
        lines.append("## 详细发现")
        lines.append("")

        # 按严重性排序
        severity_order = [
            ReportSeverity.CRITICAL,
            ReportSeverity.HIGH,
            ReportSeverity.MEDIUM,
            ReportSeverity.LOW,
            ReportSeverity.INFO,
        ]
        sorted_findings = sorted(findings, key=lambda x: severity_order.index(x.severity))

        for i, finding in enumerate(sorted_findings, 1):
            lines.append(f"### {i}. {finding.title}")
            lines.append("")
            lines.append(f"**严重性**: {self._severity_badge(finding.severity)}")
            lines.append(f"**分类**: {finding.category}")
            if finding.cwe_id:
                lines.append(
                    f"**CWE**: [{finding.cwe_id}](https://cwe.mitre.org/data/definitions/{finding.cwe_id.replace('CWE-', '')}.html)"
                )
            if finding.cvss:
                lines.append(f"**CVSS**: {finding.cvss}")
            lines.append("")
            lines.append("**描述**")
            lines.append(f"> {finding.description}")
            lines.append("")
            if finding.location:
                lines.append("**位置**")
                lines.append(f"```\n{finding.location}\n```")
                lines.append("")
            if finding.evidence:
                lines.append("**证据**")
                for evidence in finding.evidence[:3]:
                    lines.append(f"- {evidence}")
                lines.append("")
            if finding.remediation:
                lines.append("**修复建议**")
                lines.append(finding.remediation)
                lines.append("")
            lines.append("---")
            lines.append("")

        # 建议
        lines.append("## 建议")
        lines.append("")
        lines.append("1. 优先修复严重性为CRITICAL和HIGH的问题")
        lines.append("2. 建立安全开发流程，防止类似问题再次出现")
        lines.append("3. 定期进行安全评估")
        lines.append("")

        return "\n".join(lines)

    def _generate_html(self, findings: List[Finding], metadata: ReportMetadata) -> str:
        """生成HTML报告"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>{metadata.title}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; }}
        .finding {{ border-left: 4px solid #ccc; padding: 10px; margin: 10px 0; }}
        .critical {{ border-color: #e74c3c; background: #fdedec; }}
        .high {{ border-color: #e67e22; background: #fcf3cf; }}
        .medium {{ border-color: #f1c40f; background: #faf; }}
        .low {{ border-color: #3498db; background: #ebf5fb; }}
        .badge {{ padding: 3px 8px; border-radius: 3px; color: white; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>{metadata.title}</h1>
        <p>Target: {metadata.target}</p>
        <p>Date: {metadata.date or datetime.now().strftime("%Y-%m-%d")}</p>
    </div>
    <h2>Summary: {len(findings)} Findings</h2>
"""
        severity_counts = self._count_by_severity(findings)
        for sev, count in severity_counts.items():
            if count > 0:
                html += (
                    f'<p><span class="badge {sev.value}">{sev.value.upper()}: {count}</span></p>\n'
                )

        html += "<h2>Findings</h2>\n"
        for finding in findings:
            html += f"""    <div class="finding {finding.severity.value}">
        <h3>{finding.title}</h3>
        <p><strong>Severity:</strong> {finding.severity.value.upper()}</p>
        <p>{finding.description}</p>
    </div>
"""

        html += "</body></html>"
        return html

    def _generate_json(self, findings: List[Finding], metadata: ReportMetadata) -> str:
        """生成JSON报告"""
        report = {
            "metadata": {
                "title": metadata.title,
                "target": metadata.target,
                "author": metadata.author,
                "date": metadata.date or datetime.now().isoformat(),
                "version": metadata.version,
            },
            "summary": {
                "total_findings": len(findings),
                "by_severity": {
                    sev.value: count for sev, count in self._count_by_severity(findings).items()
                },
            },
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value,
                    "category": f.category,
                    "cwe_id": f.cwe_id,
                    "cvss": f.cvss,
                    "location": f.location,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "references": f.references,
                }
                for f in findings
            ],
        }
        return json.dumps(report, indent=2)

    def _count_by_severity(self, findings: List[Finding]) -> Dict[ReportSeverity, int]:
        """按严重性统计"""
        counts = {}
        for finding in findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def _severity_emoji(self, severity: ReportSeverity) -> str:
        """严重性表情"""
        emojis = {
            ReportSeverity.CRITICAL: "🔴",
            ReportSeverity.HIGH: "🟠",
            ReportSeverity.MEDIUM: "🟡",
            ReportSeverity.LOW: "🔵",
            ReportSeverity.INFO: "⚪",
        }
        return emojis.get(severity, "⚪")

    def _severity_badge(self, severity: ReportSeverity) -> str:
        """严重性徽章"""
        colors = {
            ReportSeverity.CRITICAL: "red",
            ReportSeverity.HIGH: "orange",
            ReportSeverity.MEDIUM: "yellow",
            ReportSeverity.LOW: "blue",
            ReportSeverity.INFO: "gray",
        }
        return (
            f'<span style="color: {colors.get(severity, "gray")}">{severity.value.upper()}</span>'
        )


# 便捷函数
def generate_security_report(findings: List[Dict], target: str, format: str = "markdown") -> str:
    """便捷函数: 生成安全报告"""
    # 转换格式
    converted_findings = []
    for f in findings:
        severity = ReportSeverity(f.get("severity", "info").lower())
        finding = Finding(
            id=f.get("id", ""),
            title=f.get("title", ""),
            description=f.get("description", ""),
            severity=severity,
            category=f.get("category", "unknown"),
            cwe_id=f.get("cwe_id", ""),
            cvss=f.get("cvss"),
            location=f.get("location", ""),
            evidence=f.get("evidence", []),
            remediation=f.get("remediation", ""),
            references=f.get("references", []),
        )
        converted_findings.append(finding)

    metadata = ReportMetadata(title=f"Security Assessment Report - {target}", target=target)

    format_enum = ReportFormat(format.lower())
    generator = SecurityReportGenerator()
    return generator.generate(converted_findings, metadata, format_enum)


__all__ = [
    "ReportFormat",
    "ReportSeverity",
    "Finding",
    "ReportMetadata",
    "SecurityReportGenerator",
    "generate_security_report",
]
