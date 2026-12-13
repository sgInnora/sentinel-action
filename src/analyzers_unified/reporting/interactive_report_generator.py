"""
交互式安全报告生成系统
=====================

专业级交互式安全报告能力。

功能:
- 实时报告预览
- 多语言支持
- 报告模板系统
- 自动化PDF生成
- 报告版本管理
"""

import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class ReportTemplate(Enum):
    """报告模板"""

    EXECUTIVE_SUMMARY = "executive_summary"
    TECHNICAL_DETAILED = "technical_detailed"
    COMPLIANCE = "compliance"
    PENETRATION_TEST = "penetration_test"
    VULNERABILITY_ASSESSMENT = "vulnerability_assessment"
    CODE_REVIEW = "code_review"


class Language(Enum):
    """语言"""

    EN = "en"
    ZH_CN = "zh-CN"
    ZH_TW = "zh-TW"
    JA = "ja"
    ES = "es"


class ReportSection(Enum):
    """报告章节"""

    TITLE = "title"
    EXECUTIVE_SUMMARY = "executive_summary"
    METHODOLOGY = "methodology"
    SCOPE = "scope"
    FINDINGS = "findings"
    RISK_MATRIX = "risk_matrix"
    ATTACK_CHAIN = "attack_chain"
    RECOMMENDATIONS = "recommendations"
    APPENDIX = "appendix"


@dataclass
class ReportConfig:
    """报告配置"""

    template: ReportTemplate = ReportTemplate.TECHNICAL_DETAILED
    language: Language = Language.ZH_CN
    include_charts: bool = True
    include_raw_data: bool = False
    color_scheme: str = "professional"
    page_size: str = "A4"


@dataclass
class InteractiveReport:
    """交互式报告"""

    config: ReportConfig
    sections: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    version: str = "1.0"
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())


class TemplateEngine:
    """模板引擎"""

    TEMPLATES = {
        ReportTemplate.EXECUTIVE_SUMMARY: {
            "sections": [
                ReportSection.TITLE,
                ReportSection.EXECUTIVE_SUMMARY,
                ReportSection.RISK_MATRIX,
                ReportSection.RECOMMENDATIONS,
            ],
            "max_findings": 10,
            "simplified": True,
        },
        ReportTemplate.TECHNICAL_DETAILED: {
            "sections": [
                ReportSection.TITLE,
                ReportSection.EXECUTIVE_SUMMARY,
                ReportSection.METHODOLOGY,
                ReportSection.SCOPE,
                ReportSection.FINDINGS,
                ReportSection.RISK_MATRIX,
                ReportSection.ATTACK_CHAIN,
                ReportSection.RECOMMENDATIONS,
                ReportSection.APPENDIX,
            ],
            "max_findings": 100,
            "simplified": False,
        },
        ReportTemplate.COMPLIANCE: {
            "sections": [
                ReportSection.TITLE,
                ReportSection.EXECUTIVE_SUMMARY,
                ReportSection.FINDINGS,
                ReportSection.RECOMMENDATIONS,
                ReportSection.APPENDIX,
            ],
            "max_findings": 50,
            "simplified": False,
        },
        ReportTemplate.PENETRATION_TEST: {
            "sections": [
                ReportSection.TITLE,
                ReportSection.EXECUTIVE_SUMMARY,
                ReportSection.METHODOLOGY,
                ReportSection.SCOPE,
                ReportSection.FINDINGS,
                ReportSection.ATTACK_CHAIN,
                ReportSection.RECOMMENDATIONS,
            ],
            "max_findings": 100,
            "simplified": False,
        },
    }

    def get_template(self, template: ReportTemplate) -> Dict:
        """获取模板"""
        return self.TEMPLATES.get(template, self.TEMPLATES[ReportTemplate.TECHNICAL_DETAILED])


class InternationalizationEngine:
    """国际化引擎"""

    TRANSLATIONS = {
        Language.ZH_CN: {
            "title": "安全评估报告",
            "executive_summary": "执行摘要",
            "methodology": "方法论",
            "scope": "测试范围",
            "findings": "发现",
            "risk_matrix": "风险矩阵",
            "attack_chain": "攻击链",
            "recommendations": "建议",
            "appendix": "附录",
            "critical": "严重",
            "high": "高危",
            "medium": "中危",
            "low": "低危",
            "info": "信息",
            "risk_score": "风险评分",
            "total_findings": "发现总数",
            "remediation": "修复建议",
        },
        Language.EN: {
            "title": "Security Assessment Report",
            "executive_summary": "Executive Summary",
            "methodology": "Methodology",
            "scope": "Scope",
            "findings": "Findings",
            "risk_matrix": "Risk Matrix",
            "attack_chain": "Attack Chain",
            "recommendations": "Recommendations",
            "appendix": "Appendix",
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Info",
            "risk_score": "Risk Score",
            "total_findings": "Total Findings",
            "remediation": "Remediation",
        },
    }

    def translate(self, key: str, language: Language = Language.ZH_CN) -> str:
        """翻译"""
        return self.TRANSLATIONS.get(language, {}).get(key, key)

    def translate_report(self, report_data: Dict, language: Language) -> Dict:
        """翻译报告"""
        translated = dict(report_data)

        # 翻译键
        translated_report = {}
        for key, value in report_data.items():
            translated_key = self.translate(key, language)
            translated_report[translated_key] = value

        return translated_report


class ChartRenderer:
    """图表渲染器"""

    def render_risk_distribution(self, data: Dict) -> str:
        """渲染风险分布图"""
        # 生成Chart.js配置
        chart_config = {
            "type": "doughnut",
            "data": {
                "labels": ["Critical", "High", "Medium", "Low"],
                "datasets": [
                    {
                        "data": [
                            data.get("critical", 0),
                            data.get("high", 0),
                            data.get("medium", 0),
                            data.get("low", 0),
                        ],
                        "backgroundColor": ["#d32f2f", "#f57c00", "#fbc02d", "#388e3c"],
                    }
                ],
            },
            "options": {"responsive": True, "plugins": {"legend": {"position": "bottom"}}},
        }
        return json.dumps(chart_config)

    def render_timeline(self, findings: List[Dict]) -> str:
        """渲染时间线"""
        chart_config = {
            "type": "bar",
            "data": {
                "labels": [f.get("title", "Unknown")[:20] for f in findings[:10]],
                "datasets": [
                    {
                        "label": "CVSS Score",
                        "data": [f.get("cvss_score", 0) for f in findings[:10]],
                        "backgroundColor": "#1a237e",
                    }
                ],
            },
            "options": {"indexAxis": "y", "responsive": True},
        }
        return json.dumps(chart_config)


class PDFGenerator:
    """PDF生成器"""

    def __init__(self) -> None:
        self.chart_renderer = ChartRenderer()

    def generate_pdf(self, report: InteractiveReport, output_path: str) -> bool:
        """生成PDF"""
        # 简化实现：生成HTML然后可以转换为PDF
        try:
            html = self._generate_html(report)

            # 保存为HTML（实际应该调用wkhtmltopdf等工具）
            html_path = output_path.replace(".pdf", ".html")
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html)

            logger.info(f"Report generated: {html_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to generate PDF: {e}")
            return False

    def _generate_html(self, report: InteractiveReport) -> str:
        """生成HTML"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>{report.sections.get("title", "Security Report")}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background: #1a237e; color: white; padding: 20px; }}
        .finding {{ border-left: 4px solid #ccc; padding: 15px; margin: 10px 0; }}
        .critical {{ border-color: #d32f2f; background: #ffebee; }}
        .high {{ border-color: #f57c00; background: #fff3e0; }}
        .medium {{ border-color: #fbc02d; background: #fffde7; }}
        .low {{ border-color: #388e3c; background: #e8f5e9; }}
        .chart {{ margin: 20px 0; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>{report.sections.get("title", "Security Assessment Report")}</h1>
        <p>Generated: {report.created_at}</p>
    </div>
    {self._generate_content(report)}
</body>
</html>"""
        return html

    def _generate_content(self, report: InteractiveReport) -> str:
        """生成内容"""
        content = ""

        if "executive_summary" in report.sections:
            content += f"<h2>Executive Summary</h2><p>{report.sections['executive_summary']}</p>"

        if "findings" in report.sections:
            content += "<h2>Findings</h2>"
            for finding in report.sections["findings"]:
                severity = finding.get("severity", "low")
                content += f"""
                <div class="finding {severity}">
                    <h3>{finding.get("title", "Unknown")}</h3>
                    <p>{finding.get("description", "")}</p>
                    <p><strong>CVSS:</strong> {finding.get("cvss_score", 0)}</p>
                </div>
                """

        return content


class ReportVersionManager:
    """报告版本管理器"""

    def __init__(self) -> None:
        self.versions: Dict[str, List[InteractiveReport]] = {}

    def save_version(self, report_id: str, report: InteractiveReport) -> None:
        """保存版本"""
        if report_id not in self.versions:
            self.versions[report_id] = []

        self.versions[report_id].append(report)

    def get_version(self, report_id: str, version: str) -> Optional[InteractiveReport]:
        """获取版本"""
        versions = self.versions.get(report_id, [])
        for v in versions:
            if v.version == version:
                return v
        return None

    def list_versions(self, report_id: str) -> List[str]:
        """列出版本"""
        versions = self.versions.get(report_id, [])
        return [v.version for v in versions]


class InteractiveReportGenerator:
    """交互式报告生成器"""

    def __init__(self) -> None:
        self.template_engine = TemplateEngine()
        self.i18n_engine = InternationalizationEngine()
        self.pdf_generator = PDFGenerator()
        self.version_manager = ReportVersionManager()

    def create_report(self, findings: List[Dict], config: ReportConfig) -> InteractiveReport:
        """创建报告"""
        # 获取模板
        template = self.template_engine.get_template(config.template)

        # 翻译关键内容
        translations = self.TRANSLATIONS.get(config.language, self.TRANSLATIONS[Language.EN])

        # 构建章节
        sections = self._build_sections(findings, template, translations, config)

        # 创建报告
        report = InteractiveReport(
            config=config,
            sections=sections,
            metadata={
                "findings_count": len(findings),
                "template": config.template.value,
                "language": config.language.value,
            },
        )

        return report

    def _build_sections(
        self, findings: List[Dict], template: Dict, translations: Dict, config: ReportConfig
    ) -> Dict[str, Any]:
        """构建章节"""
        sections = {}

        # 标题
        sections["title"] = translations.get("title", "Security Assessment Report")

        # 执行摘要
        sections["executive_summary"] = self._generate_executive_summary(findings, translations)

        # 方法论
        if ReportSection.METHODOLOGY.value in [s.value for s in template.get("sections", [])]:
            sections["methodology"] = self._generate_methodology()

        # 范围
        if ReportSection.SCOPE.value in [s.value for s in template.get("sections", [])]:
            sections["scope"] = self._generate_scope()

        # 发现
        max_findings = template.get("max_findings", 100)
        sections["findings"] = findings[:max_findings]

        # 风险矩阵
        sections["risk_matrix"] = self._generate_risk_matrix(findings)

        # 攻击链
        if config.include_charts:
            sections["attack_chain"] = self._generate_attack_chain(findings)

        # 建议
        sections["recommendations"] = self._generate_recommendations(findings, translations)

        return sections

    def _generate_executive_summary(self, findings: List[Dict], translations: Dict) -> str:
        """生成执行摘要"""
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        medium = sum(1 for f in findings if f.get("severity") == "medium")
        low = sum(1 for f in findings if f.get("severity") == "low")

        summary = f"Total findings: {len(findings)}. "
        summary += f"Critical: {critical}, High: {high}, Medium: {medium}, Low: {low}. "

        if critical > 0:
            summary += "Immediate action required."
        elif high > 0:
            summary += "Urgent remediation recommended."

        return summary

    def _generate_methodology(self) -> str:
        """生成方法论"""
        return """
Security assessment methodology includes:
1. Information gathering
2. Vulnerability scanning
3. Manual testing
4. Code review
5. Exploitation
6. Reporting
        """.strip()

    def _generate_scope(self) -> Dict:
        """生成范围"""
        return {"targets": [], "exclusions": [], "test_types": ["Network", "Application", "API"]}

    def _generate_risk_matrix(self, findings: List[Dict]) -> Dict:
        """生成风险矩阵"""
        return {
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high": sum(1 for f in findings if f.get("severity") == "high"),
            "medium": sum(1 for f in findings if f.get("severity") == "medium"),
            "low": sum(1 for f in findings if f.get("severity") == "low"),
        }

    def _generate_attack_chain(self, findings: List[Dict]) -> List[Dict]:
        """生成攻击链"""
        chain = []

        # 按CVSS排序
        sorted_findings = sorted(findings, key=lambda f: f.get("cvss_score", 0), reverse=True)

        for i, finding in enumerate(sorted_findings[:5], 1):
            chain.append(
                {
                    "step": i,
                    "title": finding.get("title", "Unknown"),
                    "severity": finding.get("severity", "low"),
                }
            )

        return chain

    def _generate_recommendations(self, findings: List[Dict], translations: Dict) -> List[str]:
        """生成建议"""
        recommendations = []

        critical = [f for f in findings if f.get("severity") == "critical"]
        high = [f for f in findings if f.get("severity") == "high"]

        if critical:
            recommendations.append(f"Fix {len(critical)} critical issues immediately.")

        if high:
            recommendations.append(f"Prioritize remediation of {len(high)} high-severity findings.")

        if not recommendations:
            recommendations.append("Continue monitoring and follow security best practices.")

        return recommendations

    def export_pdf(self, report: InteractiveReport, output_path: str) -> bool:
        """导出PDF"""
        return self.pdf_generator.generate_pdf(report, output_path)

    def export_json(self, report: InteractiveReport) -> str:
        """导出JSON"""
        return json.dumps(
            {
                "config": {
                    "template": report.config.template.value,
                    "language": report.config.language.value,
                },
                "sections": report.sections,
                "metadata": report.metadata,
                "version": report.version,
                "created_at": report.created_at,
            },
            indent=2,
            ensure_ascii=False,
        )


# 便捷函数
def generate_interactive_report(
    findings: List[Dict], template: str = "technical_detailed", language: str = "zh-CN"
) -> InteractiveReport:
    """便捷函数: 生成交互式报告"""
    config = ReportConfig(template=ReportTemplate(template), language=Language(language))

    generator = InteractiveReportGenerator()
    return generator.create_report(findings, config)


def export_report_to_pdf(report: InteractiveReport, output_path: str) -> bool:
    """便捷函数: 导出PDF"""
    generator = InteractiveReportGenerator()
    return generator.export_pdf(report, output_path)


__all__ = [
    "ReportTemplate",
    "Language",
    "ReportSection",
    "ReportConfig",
    "InteractiveReport",
    "TemplateEngine",
    "InternationalizationEngine",
    "ChartRenderer",
    "PDFGenerator",
    "ReportVersionManager",
    "InteractiveReportGenerator",
    "generate_interactive_report",
    "export_report_to_pdf",
]
