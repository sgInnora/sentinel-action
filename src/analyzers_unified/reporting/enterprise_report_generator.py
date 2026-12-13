"""
企业级安全报告生成器
====================

专业安全报告自动生成能力。

功能:
- 多格式导出
- 可视化图表
- 趋势分析
- 合规报告
- 自动化PDF生成
"""

import base64
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class ReportType(Enum):
    """报告类型"""

    VULNERABILITY = "vulnerability"
    PENETRATION_TEST = "penetration_test"
    CODE_REVIEW = "code_review"
    COMPLIANCE = "compliance"
    INCIDENT = "incident"
    EXECUTIVE = "executive"


class ComplianceStandard(Enum):
    """合规标准"""

    OWASP = "owasp"
    PCI_DSS = "pci_dss"
    GDPR = "gdpr"
    HIPAA = "hipaa"
    ISO_27001 = "iso_27001"
    NIST = "nist"


@dataclass
class Chart:
    """图表数据"""

    type: str  # bar, pie, line, table
    title: str
    data: Dict


@dataclass
class ReportSection:
    """报告章节"""

    title: str
    content: str
    charts: List[Chart] = field(default_factory=list)
    table: List[Dict] = field(default_factory=list)


class ExecutiveSummaryGenerator:
    """执行摘要生成器"""

    def generate(self, findings: List[Dict], target: str) -> Dict:
        """生成执行摘要"""
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        medium = sum(1 for f in findings if f.get("severity") == "medium")

        return {
            "title": f"Security Assessment - {target}",
            "summary": self._create_summary(findings),
            "risk_score": self._calculate_risk_score(findings),
            "recommendations": self._get_top_recommendations(findings),
            "charts": [
                {
                    "type": "pie",
                    "title": "Findings by Severity",
                    "data": {"Critical": critical, "High": high, "Medium": medium},
                }
            ],
        }

    def _create_summary(self, findings: List[Dict]) -> str:
        """创建摘要"""
        total = len(findings)
        critical = sum(1 for f in findings if f.get("severity") == "critical")

        if critical > 0:
            return "Critical security issues found. Immediate action required."
        if total > 10:
            return "Multiple security issues identified. Priority remediation recommended."
        return f"Security assessment completed. {total} issues found."

    def _calculate_risk_score(self, findings: List[Dict]) -> float:
        """计算风险评分"""
        weights = {"critical": 10, "high": 7, "medium": 4, "low": 1}
        score = sum(weights.get(f.get("severity", "low"), 1) for f in findings)
        return min(100, score / 10)

    def _get_top_recommendations(self, findings: List[Dict]) -> List[str]:
        """获取顶级建议"""
        recommendations = []
        critical = [f for f in findings if f.get("severity") == "critical"]

        for f in critical[:3]:
            recommendations.append(f.get("remediation", "Fix critical issue"))

        return recommendations


class OWASPReportGenerator:
    """OWASP报告生成器"""

    OWASP_TOP_10 = [
        "A01:2021-Broken Access Control",
        "A02:2021-Cryptographic Failures",
        "A03:2021-Injection",
        "A04:2021-Insecure Design",
        "A05:2021-Security Misconfiguration",
        "A06:2021-Vulnerable and Outdated Components",
        "A07:2021-Identification and Authentication Failures",
        "A08:2021-Software and Data Integrity Failures",
        "A09:2021-Security Logging and Monitoring Failures",
        "A10:2021-Server-Side Request Forgery",
    ]

    def generate(self, findings: List[Dict], target: str) -> Dict:
        """生成OWASP报告"""
        mapping = {}

        for category in self.OWASP_TOP_10:
            mapping[category] = []

        # 分类发现
        for finding in findings:
            category = self._map_to_owasp(finding)
            if category:
                mapping[category].append(finding)

        return {
            "categories": [
                {"name": cat, "count": len(items), "findings": items}
                for cat, items in mapping.items()
                if items
            ],
            # "compliant" is a legal/audit claim, not a scan result: zero mapped findings means the
            # mapper found nothing to place, which is not the same as the target meeting OWASP.
            "assessment": "mapped" if any(mapping.values()) else "no_findings_mapped",
            "caveat": ("mapping only: absence of mapped findings is not evidence of compliance"),
        }

    def _map_to_owasp(self, finding: Dict) -> Optional[str]:
        """映射到OWASP"""
        cwe = finding.get("cwe_id", "")

        if cwe in ["CWE-79", "CWE-89", "CWE-94"]:
            return "A03:2021-Injection"
        if cwe in ["CWE-22", "CWE-284"]:
            return "A01:2021-Broken Access Control"
        if cwe in ["CWE-327", "CWE-331"]:
            return "A02:2021-Cryptographic Failures"

        return None


class HTMLReportRenderer:
    """HTML报告渲染器"""

    def render(self, sections: List[ReportSection]) -> str:
        """渲染HTML"""
        html = """<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Security Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 0; padding: 20px; }
        .header { background: #1a237e; color: white; padding: 30px; }
        .section { margin: 30px 0; }
        .finding { border-left: 4px solid #ccc; padding: 15px; margin: 10px 0; }
        .critical { border-color: #d32f2f; background: #ffebee; }
        .high { border-color: #f57c00; background: #fff3e0; }
        .medium { border-color: #fbc02d; background: #fffde7; }
        .chart { margin: 20px 0; }
        table { width: 100%; border-collapse: collapse; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background: #1a237e; color: white; }
    </style>
</head>
<body>
"""
        for section in sections:
            html += f'<div class="section"><h2>{section.title}</h2>\n'
            html += f"<p>{section.content}</p>\n"

            for chart in section.charts:
                html += self._render_chart(chart)

            if section.table:
                html += self._render_table(section.table)

            html += "</div>\n"

        html += "</body></html>"
        return html

    def _render_chart(self, chart: Chart) -> str:
        """渲染图表"""
        if chart.type == "pie":
            data = ", ".join(f"'{k}': {v}" for k, v in chart.data.items())
            return f"""
    <div class="chart">
        <h3>{chart.title}</h3>
        <canvas id="{chart.title}" data="{data}"></canvas>
    </div>
"""
        return ""

    def _render_table(self, table: List[Dict]) -> str:
        """渲染表格"""
        if not table:
            return ""

        headers = list(table[0].keys()) if table else []
        html = "<table><thead><tr>"
        html += "".join(f"<th>{h}</th>" for h in headers)
        html += "</tr></thead><tbody>"

        for row in table:
            html += "<tr>"
            html += "".join(f"<td>{row.get(h, '')}</td>" for h in headers)
            html += "</tr>"

        html += "</tbody></table>"
        return html


class MarkdownReportRenderer:
    """Markdown报告渲染器"""

    def render(self, sections: List[ReportSection]) -> str:
        """渲染Markdown"""
        lines = []

        for section in sections:
            lines.append(f"## {section.title}")
            lines.append("")
            lines.append(section.content)
            lines.append("")

            for chart in section.charts:
                lines.extend(self._render_chart(chart))

            if section.table:
                lines.extend(self._render_table(section.table))

            lines.append("")

        return "\n".join(lines)

    def _render_chart(self, chart: Chart) -> List[str]:
        """渲染图表"""
        lines = [f"**{chart.title}**"]
        if chart.type == "pie":
            for k, v in chart.data.items():
                lines.append(f"- {k}: {v}")
        lines.append("")
        return lines

    def _render_table(self, table: List[Dict]) -> List[str]:
        """渲染表格"""
        if not table:
            return []

        headers = list(table[0].keys())
        lines = ["| " + " | ".join(headers) + " |"]
        lines.append("| " + " | ".join(["---"] * len(headers)) + " |")

        for row in table:
            lines.append("| " + " | ".join(str(row.get(h, "")) for h in headers) + " |")

        return lines


class EnterpriseReportGenerator:
    """企业级报告生成器"""

    def __init__(self) -> None:
        self.executive = ExecutiveSummaryGenerator()
        self.owasp = OWASPReportGenerator()
        self.html_renderer = HTMLReportRenderer()
        self.markdown_renderer = MarkdownReportRenderer()

    def generate(
        self,
        findings: List[Dict],
        target: str,
        report_type: ReportType = ReportType.VULNERABILITY,
        format: str = "html",
    ) -> str:
        """生成完整报告"""
        sections = []

        # 执行摘要
        exec_summary = self.executive.generate(findings, target)
        sections.append(
            ReportSection(
                title="Executive Summary",
                content=exec_summary["summary"],
                charts=[
                    Chart(
                        "pie",
                        "Findings by Severity",
                        exec_summary.get("charts", [{}])[0].get("data", {}),
                    )
                ],
            )
        )

        # 详细发现
        findings_content = self._format_findings(findings)
        sections.append(ReportSection(title="Detailed Findings", content=findings_content))

        # OWASP映射(如果是漏洞报告)
        if report_type == ReportType.VULNERABILITY:
            owasp = self.owasp.generate(findings)
            sections.append(
                ReportSection(title="OWASP Top 10 Mapping", content=self._format_owasp(owasp))
            )

        # 渲染
        if format == "html":
            return self.html_renderer.render(sections)
        if format == "markdown":
            return self.markdown_renderer.render(sections)
        if format == "json":
            return json.dumps(
                {
                    "target": target,
                    "generated_at": datetime.now().isoformat(),
                    "sections": [{"title": s.title, "content": s.content} for s in sections],
                },
                indent=2,
            )

        return str(sections)

    def _format_findings(self, findings: List[Dict]) -> str:
        """格式化发现"""
        lines = []
        for i, f in enumerate(findings, 1):
            lines.append(f"### {i}. {f.get('title', 'Unknown')}")
            lines.append(f"**Severity**: {f.get('severity', 'unknown')}")
            lines.append(f"**Description**: {f.get('description', '')}")
            if f.get("location"):
                lines.append(f"**Location**: {f.get('location')}")
            if f.get("remediation"):
                lines.append(f"**Remediation**: {f.get('remediation')}")
            lines.append("")
        return "\n".join(lines)

    def _format_owasp(self, owasp: Dict) -> str:
        """格式化OWASP"""
        lines = []
        for cat in owasp.get("categories", []):
            lines.append(f"### {cat['name']}")
            lines.append(f"Found {cat['count']} issues")
            lines.append("")
        return "\n".join(lines)


# 便捷函数
def generate_enterprise_report(findings: List[Dict], target: str, format: str = "html") -> str:
    """便捷函数: 生成企业级报告"""
    generator = EnterpriseReportGenerator()
    return generator.generate(findings, target, ReportType.VULNERABILITY, format)


__all__ = [
    "ReportType",
    "ComplianceStandard",
    "Chart",
    "ReportSection",
    "ExecutiveSummaryGenerator",
    "OWASPReportGenerator",
    "HTMLReportRenderer",
    "MarkdownReportRenderer",
    "EnterpriseReportGenerator",
    "generate_enterprise_report",
]
