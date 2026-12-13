#!/usr/bin/env python3

"""
高级报告引擎
=============

Phase 12.3: 报告系统升级
扩展现有报告功能，支持PDF、SARIF、交互式HTML等专业格式
"""

import base64
import json
import logging
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


try:
    from reportlab.lib.colors import Color, blue, green, orange, red, yellow
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    from reportlab.lib.pagesizes import A4, letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

from .enhanced_security_engine import ComplianceResult, SecurityAnalysisReport


logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityTrend:
    """漏洞趋势数据"""

    date: datetime
    total_findings: int
    critical_count: int
    high_count: int
    warning_count: int
    info_count: int
    compliance_score: float
    l1_score: float
    l2_score: float


@dataclass
class HistoricalReport:
    """历史报告对比"""

    current_report: SecurityAnalysisReport
    previous_report: Optional[SecurityAnalysisReport]
    trend_data: List[VulnerabilityTrend]
    improvement_areas: List[str]
    regression_areas: List[str]
    overall_trend: str  # "improving", "stable", "declining"


class AdvancedReportEngine:
    """高级报告引擎"""

    def __init__(self, storage_path: str = None) -> None:
        """初始化高级报告引擎"""
        self.storage_path = Path(storage_path) if storage_path else Path("reports")
        self.storage_path.mkdir(exist_ok=True)

        # 历史报告存储
        self.history_path = self.storage_path / "history"
        self.history_path.mkdir(exist_ok=True)

        # 模板路径
        self.templates_path = self.storage_path / "templates"
        self.templates_path.mkdir(exist_ok=True)

        self.trend_data: List[VulnerabilityTrend] = []

        logger.info(f"高级报告引擎初始化完成，存储路径: {self.storage_path}")

    def export_pdf_report(self, report: SecurityAnalysisReport, output_path: str = None) -> str:
        """导出PDF专业报告"""
        if not REPORTLAB_AVAILABLE:
            raise ImportError("ReportLab未安装，无法生成PDF报告。请运行: pip install reportlab")

        if not output_path:
            output_path = f"security_report_{report.scan_id}.pdf"

        # 确保输出路径是绝对路径
        output_path = (
            str(self.storage_path / output_path)
            if not Path(output_path).is_absolute()
            else output_path
        )

        # 创建PDF文档
        doc = SimpleDocTemplate(output_path, pagesize=A4)
        styles = getSampleStyleSheet()
        story = []

        # 自定义样式
        title_style = ParagraphStyle(
            "CustomTitle",
            parent=styles["Heading1"],
            fontSize=24,
            spaceAfter=30,
            alignment=TA_CENTER,
            textColor=Color(0, 0.2, 0.4),
        )

        heading_style = ParagraphStyle(
            "CustomHeading",
            parent=styles["Heading2"],
            fontSize=16,
            spaceAfter=12,
            textColor=Color(0, 0.3, 0.6),
        )

        # 标题页
        story.append(Paragraph("安全分析报告", title_style))
        story.append(Spacer(1, 0.5 * inch))

        # 基本信息表格
        basic_info = [
            ["扫描ID", report.scan_id],
            ["目标应用", report.target],
            ["扫描时间", report.timestamp.strftime("%Y-%m-%d %H:%M:%S")],
            ["扫描耗时", f"{report.scan_duration:.2f} 秒"],
            ["引擎版本", report.metadata.get("engine_version", "2.0")],
            ["MASVS版本", report.metadata.get("masvs_version", "2.0")],
        ]

        basic_table = Table(basic_info, colWidths=[2 * inch, 3 * inch])
        basic_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), Color(0.8, 0.8, 0.8)),
                    ("TEXTCOLOR", (0, 0), (-1, -1), Color(0, 0, 0)),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                    ("GRID", (0, 0), (-1, -1), 1, Color(0.5, 0.5, 0.5)),
                ]
            )
        )

        story.append(basic_table)
        story.append(Spacer(1, 0.3 * inch))

        # 执行摘要
        story.append(Paragraph("执行摘要", heading_style))

        # 安全分数图表
        if report.security_score >= 80:
            score_color = Color(0, 0.8, 0)  # 绿色
            score_level = "优秀"
        elif report.security_score >= 60:
            score_color = Color(1, 0.6, 0)  # 橙色
            score_level = "良好"
        else:
            score_color = Color(1, 0, 0)  # 红色
            score_level = "需要改进"

        summary_data = [
            ["指标", "值", "评级"],
            ["安全分数", f"{report.security_score:.1f}/100", score_level],
            [
                "发现问题",
                str(len(report.security_findings)),
                self._get_severity_level(len(report.security_findings)),
            ],
            [
                "L1合规",
                f"{report.compliance_scores.get('L1', 0):.1f}%",
                self._get_compliance_level(report.compliance_scores.get("L1", 0)),
            ],
            [
                "L2合规",
                f"{report.compliance_scores.get('L2', 0):.1f}%",
                self._get_compliance_level(report.compliance_scores.get("L2", 0)),
            ],
            ["已检查规则", str(report.rules_applied), "完整"],
        ]

        summary_table = Table(summary_data, colWidths=[1.5 * inch, 1.5 * inch, 1.5 * inch])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), Color(0.2, 0.4, 0.6)),
                    ("TEXTCOLOR", (0, 0), (-1, 0), Color(1, 1, 1)),
                    ("BACKGROUND", (0, 1), (-1, -1), Color(0.95, 0.95, 0.95)),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 10),
                    ("GRID", (0, 0), (-1, -1), 1, Color(0.3, 0.3, 0.3)),
                ]
            )
        )

        story.append(summary_table)
        story.append(Spacer(1, 0.3 * inch))

        # 严重程度分布
        story.append(Paragraph("问题严重程度分布", heading_style))

        severity_data = [["严重程度", "数量", "百分比"]]
        total_findings = len(report.security_findings)

        if total_findings > 0:
            for severity, count in report.severity_distribution.items():
                percentage = (count / total_findings) * 100
                severity_data.append([severity.upper(), str(count), f"{percentage:.1f}%"])
        else:
            severity_data.append(["-", "0", "0%"])

        severity_table = Table(severity_data, colWidths=[2 * inch, 1 * inch, 1 * inch])
        severity_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), Color(0.2, 0.4, 0.6)),
                    ("TEXTCOLOR", (0, 0), (-1, 0), Color(1, 1, 1)),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 10),
                    ("GRID", (0, 0), (-1, -1), 1, Color(0.3, 0.3, 0.3)),
                ]
            )
        )

        story.append(severity_table)
        story.append(PageBreak())

        # MASVS合规详情
        story.append(Paragraph("OWASP MASVS合规详情", heading_style))

        compliance_data = [["类别", "总要求", "通过", "失败", "合规率"]]
        masvs_summary = report.masvs_compliance

        if "category_breakdown" in masvs_summary:
            for category, stats in masvs_summary["category_breakdown"].items():
                total = stats["total"]
                passed = stats["passed"]
                failed = total - passed
                compliance_rate = stats["compliance_rate"]

                compliance_data.append(
                    [
                        category.upper(),
                        str(total),
                        str(passed),
                        str(failed),
                        f"{compliance_rate:.1f}%",
                    ]
                )

        compliance_table = Table(
            compliance_data, colWidths=[1.5 * inch, 1 * inch, 1 * inch, 1 * inch, 1 * inch]
        )
        compliance_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), Color(0.2, 0.4, 0.6)),
                    ("TEXTCOLOR", (0, 0), (-1, 0), Color(1, 1, 1)),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 1, Color(0.3, 0.3, 0.3)),
                ]
            )
        )

        story.append(compliance_table)
        story.append(Spacer(1, 0.3 * inch))

        # 详细发现（前20个）
        story.append(Paragraph("主要安全发现", heading_style))

        findings_data = [["规则ID", "严重程度", "消息", "文件"]]
        for i, finding in enumerate(report.security_findings[:20]):
            rule_id = finding.get("rule_id", "unknown")[:20]
            severity = finding.get("severity", "unknown").upper()
            message = finding.get("message", "No message")[:50] + (
                "..." if len(finding.get("message", "")) > 50 else ""
            )
            file_path = finding.get("file_path", "N/A")[:30] + (
                "..." if len(finding.get("file_path", "")) > 30 else ""
            )

            findings_data.append([rule_id, severity, message, file_path])

        if len(findings_data) > 1:
            findings_table = Table(
                findings_data, colWidths=[1.2 * inch, 0.8 * inch, 2.5 * inch, 1.5 * inch]
            )
            findings_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), Color(0.2, 0.4, 0.6)),
                        ("TEXTCOLOR", (0, 0), (-1, 0), Color(1, 1, 1)),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 1, Color(0.3, 0.3, 0.3)),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(findings_table)
        else:
            story.append(Paragraph("未发现安全问题", styles["Normal"]))

        story.append(PageBreak())

        # 修复建议
        story.append(Paragraph("修复建议", heading_style))

        remediation = report.remediation_plan
        if remediation.get("priority_items"):
            story.append(Paragraph("高优先级修复项：", styles["Heading3"]))
            for item in remediation["priority_items"]:
                story.append(Paragraph(f"• {item}", styles["Normal"]))
            story.append(Spacer(1, 0.2 * inch))

        if remediation.get("quick_fixes"):
            story.append(Paragraph("快速修复项：", styles["Heading3"]))
            for item in remediation["quick_fixes"]:
                story.append(Paragraph(f"• {item}", styles["Normal"]))
            story.append(Spacer(1, 0.2 * inch))

        if remediation.get("long_term_improvements"):
            story.append(Paragraph("长期改进建议：", styles["Heading3"]))
            for item in remediation["long_term_improvements"]:
                story.append(Paragraph(f"• {item}", styles["Normal"]))

        # 生成PDF
        doc.build(story)

        logger.info(f"PDF报告已生成: {output_path}")
        return output_path

    def _get_severity_level(self, count: int) -> str:
        """获取发现问题数量的评级"""
        if count == 0:
            return "优秀"
        if count <= 5:
            return "良好"
        if count <= 15:
            return "一般"
        return "需改进"

    def _get_compliance_level(self, score: float) -> str:
        """获取合规分数的评级"""
        if score >= 90:
            return "优秀"
        if score >= 80:
            return "良好"
        if score >= 60:
            return "一般"
        return "需改进"

    def export_sarif_report(self, report: SecurityAnalysisReport, output_path: str = None) -> str:
        """导出SARIF格式报告"""
        if not output_path:
            output_path = f"security_report_{report.scan_id}.sarif"

        # 确保输出路径是绝对路径
        output_path = (
            str(self.storage_path / output_path)
            if not Path(output_path).is_absolute()
            else output_path
        )

        # SARIF 2.1.0格式
        sarif_report = {
            "version": "2.1.0",
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Innora-Sentinel",
                            "version": report.metadata.get("engine_version", "2.0"),
                            "informationUri": "https://github.com/innora-security/innora-sentinel",
                            "semanticVersion": "2.0.0",
                            "rules": self._generate_sarif_rules(report),
                        }
                    },
                    "results": self._generate_sarif_results(report),
                    "invocations": [
                        {
                            "startTimeUtc": report.timestamp.isoformat() + "Z",
                            "endTimeUtc": (
                                report.timestamp + timedelta(seconds=report.scan_duration)
                            ).isoformat()
                            + "Z",
                            "executionSuccessful": True,
                        }
                    ],
                }
            ],
        }

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(sarif_report, f, indent=2, ensure_ascii=False)

        logger.info(f"SARIF报告已生成: {output_path}")
        return output_path

    def _generate_sarif_rules(self, report: SecurityAnalysisReport) -> List[Dict[str, Any]]:
        """生成SARIF规则定义"""
        rules = {}

        for finding in report.security_findings:
            rule_id = finding.get("rule_id")
            if rule_id and rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": finding.get("message", "Security finding")[:100]},
                    "fullDescription": {
                        "text": finding.get("message", "Security vulnerability detected")
                    },
                    "defaultConfiguration": {
                        "level": self._severity_to_sarif_level(finding.get("severity", "warning"))
                    },
                    "helpUri": f"https://docs.innora-security.com/rules/{rule_id}",
                    "properties": {
                        "category": finding.get("category", "security"),
                        "cwe": finding.get("cwe", ""),
                        "tags": ["security", "masvs"],
                    },
                }

        return list(rules.values())

    def _generate_sarif_results(self, report: SecurityAnalysisReport) -> List[Dict[str, Any]]:
        """生成SARIF结果"""
        results = []

        for finding in report.security_findings:
            result = {
                "ruleId": finding.get("rule_id", "unknown"),
                "level": self._severity_to_sarif_level(finding.get("severity", "warning")),
                "message": {"text": finding.get("message", "Security issue detected")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.get("file_path", report.target)},
                            "region": {
                                "startLine": finding.get("line", 1),
                                "startColumn": finding.get("column", 1),
                            },
                        }
                    }
                ],
                "properties": {
                    "finding_id": finding.get("finding_id", ""),
                    "scan_target": finding.get("scan_target", ""),
                    "timestamp": finding.get("timestamp", ""),
                    "severity": finding.get("severity", "warning"),
                },
            }

            # 添加修复建议
            if finding.get("remediation"):
                result["fixes"] = [{"description": {"text": finding["remediation"]}}]

            results.append(result)

        return results

    def _severity_to_sarif_level(self, severity: str) -> str:
        """将严重程度转换为SARIF级别"""
        mapping = {
            "critical": "error",
            "high": "error",
            "warning": "warning",
            "info": "note",
            "good": "note",
        }
        return mapping.get(severity.lower(), "warning")

    def export_interactive_html_report(
        self,
        report: SecurityAnalysisReport,
        historical_data: Optional[List[VulnerabilityTrend]] = None,
        output_path: str = None,
    ) -> str:
        """导出交互式HTML报告"""
        if not output_path:
            output_path = f"interactive_report_{report.scan_id}.html"

        # 确保输出路径是绝对路径
        output_path = (
            str(self.storage_path / output_path)
            if not Path(output_path).is_absolute()
            else output_path
        )

        # 生成交互式HTML报告
        html_content = self._generate_interactive_html(report, historical_data)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info(f"交互式HTML报告已生成: {output_path}")
        return output_path

    def _generate_interactive_html(
        self,
        report: SecurityAnalysisReport,
        historical_data: Optional[List[VulnerabilityTrend]] = None,
    ) -> str:
        """生成交互式HTML内容"""
        # 准备数据
        severity_data = json.dumps(report.severity_distribution)
        compliance_data = json.dumps(report.compliance_scores)

        # 历史趋势数据
        trend_data = "[]"
        if historical_data:
            trend_list = []
            for trend in historical_data:
                try:
                    # Handle both VulnerabilityTrend objects and dictionaries
                    if isinstance(trend, dict):
                        trend_item = trend
                    else:
                        trend_item = {
                            "date": (
                                trend.date.strftime("%Y-%m-%d")
                                if hasattr(trend.date, "strftime")
                                else str(trend.date)
                            ),
                            "total_findings": trend.total_findings,
                            "compliance_score": trend.compliance_score,
                            "l1_score": trend.l1_score,
                            "l2_score": trend.l2_score,
                        }
                    trend_list.append(trend_item)
                except (AttributeError, TypeError) as e:
                    logger.warning(f"Failed to process trend data: {e}")
                    continue
            trend_data = json.dumps(trend_list)

        html_template = f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>安全分析报告 - {report.scan_id}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chartjs-adapter-date-fns"></script>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background-color: #f5f5f5;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }}

        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 2rem;
            border-radius: 10px;
            margin-bottom: 2rem;
            box-shadow: 0 10px 30px rgba(0,0,0,0.2);
        }}

        .header h1 {{
            font-size: 2.5rem;
            margin-bottom: 0.5rem;
        }}

        .header .meta {{
            opacity: 0.9;
            font-size: 1.1rem;
        }}

        .dashboard {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 2rem;
        }}

        .metric-card {{
            background: white;
            padding: 1.5rem;
            border-radius: 10px;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
            text-align: center;
            transition: transform 0.3s ease;
        }}

        .metric-card:hover {{
            transform: translateY(-5px);
        }}

        .metric-value {{
            font-size: 2.5rem;
            font-weight: bold;
            margin: 0.5rem 0;
        }}

        .metric-label {{
            color: #666;
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}

        .score-excellent {{ color: #4CAF50; }}
        .score-good {{ color: #FFC107; }}
        .score-poor {{ color: #F44336; }}

        .chart-section {{
            background: white;
            padding: 2rem;
            border-radius: 10px;
            margin-bottom: 2rem;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }}

        .chart-container {{
            position: relative;
            height: 400px;
            margin: 1rem 0;
        }}

        .tabs {{
            display: flex;
            background: white;
            border-radius: 10px;
            margin-bottom: 2rem;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
            overflow: hidden;
        }}

        .tab {{
            flex: 1;
            padding: 1rem;
            text-align: center;
            cursor: pointer;
            transition: background-color 0.3s ease;
            border: none;
            background: white;
            font-size: 1rem;
        }}

        .tab.active {{
            background: #667eea;
            color: white;
        }}

        .tab-content {{
            display: none;
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }}

        .tab-content.active {{
            display: block;
        }}

        .findings-table {{
            width: 100%;
            border-collapse: collapse;
            margin: 1rem 0;
        }}

        .findings-table th,
        .findings-table td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}

        .findings-table th {{
            background-color: #f8f9fa;
            font-weight: 600;
            color: #495057;
        }}

        .severity-critical {{ color: #dc3545; font-weight: bold; }}
        .severity-high {{ color: #fd7e14; font-weight: bold; }}
        .severity-warning {{ color: #ffc107; font-weight: bold; }}
        .severity-info {{ color: #17a2b8; }}
        .severity-good {{ color: #28a745; }}

        .compliance-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 1rem 0;
        }}

        .compliance-item {{
            background: #f8f9fa;
            padding: 1rem;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }}

        .progress-bar {{
            width: 100%;
            height: 20px;
            background-color: #e9ecef;
            border-radius: 10px;
            overflow: hidden;
            margin: 10px 0;
        }}

        .progress-fill {{
            height: 100%;
            background: linear-gradient(90deg, #28a745 0%, #20c997 100%);
            transition: width 0.3s ease;
        }}

        .remediation-list {{
            list-style: none;
            padding: 0;
        }}

        .remediation-list li {{
            background: #f8f9fa;
            margin: 0.5rem 0;
            padding: 1rem;
            border-radius: 8px;
            border-left: 4px solid #17a2b8;
        }}

        .export-buttons {{
            margin: 2rem 0;
            text-align: center;
        }}

        .btn {{
            display: inline-block;
            padding: 12px 24px;
            margin: 0 10px;
            background: #667eea;
            color: white;
            text-decoration: none;
            border-radius: 8px;
            transition: background-color 0.3s ease;
            border: none;
            cursor: pointer;
            font-size: 1rem;
        }}

        .btn:hover {{
            background: #5a6fd8;
        }}

        .btn-secondary {{
            background: #6c757d;
        }}

        .btn-secondary:hover {{
            background: #5a6268;
        }}

        @media (max-width: 768px) {{
            .dashboard {{
                grid-template-columns: 1fr;
            }}

            .tabs {{
                flex-direction: column;
            }}

            .header h1 {{
                font-size: 2rem;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- 头部信息 -->
        <div class="header">
            <h1>🛡️ 安全分析报告</h1>
            <div class="meta">
                <strong>扫描ID:</strong> {report.scan_id} |
                <strong>目标:</strong> {report.target} |
                <strong>时间:</strong> {report.timestamp.strftime("%Y-%m-%d %H:%M:%S")} |
                <strong>耗时:</strong> {report.scan_duration:.2f}秒
            </div>
        </div>

        <!-- 仪表板指标 -->
        <div class="dashboard">
            <div class="metric-card">
                <div class="metric-label">安全分数</div>
                <div class="metric-value {self._get_score_class(report.security_score)}">{report.security_score:.1f}</div>
                <div>满分100分</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">发现问题</div>
                <div class="metric-value">{len(report.security_findings)}</div>
                <div>安全问题</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">L1合规</div>
                <div class="metric-value {self._get_score_class(report.compliance_scores.get("L1", 0))}">{report.compliance_scores.get("L1", 0):.1f}%</div>
                <div>基础安全</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">L2合规</div>
                <div class="metric-value {self._get_score_class(report.compliance_scores.get("L2", 0))}">{report.compliance_scores.get("L2", 0):.1f}%</div>
                <div>深度防御</div>
            </div>
        </div>

        <!-- 图表区域 -->
        <div class="chart-section">
            <h2>📊 数据可视化</h2>
            <div class="chart-container">
                <canvas id="severityChart"></canvas>
            </div>
        </div>

        <div class="chart-section">
            <h2>📈 合规趋势</h2>
            <div class="chart-container">
                <canvas id="complianceChart"></canvas>
            </div>
        </div>

        <!-- 标签页内容 -->
        <div class="tabs">
            <button class="tab active" onclick="showTab('findings')">🔍 安全发现</button>
            <button class="tab" onclick="showTab('compliance')">✅ MASVS合规</button>
            <button class="tab" onclick="showTab('remediation')">🔧 修复建议</button>
            <button class="tab" onclick="showTab('trends')">📈 历史趋势</button>
        </div>

        <!-- 安全发现 -->
        <div id="findings" class="tab-content active">
            <h2>🔍 安全发现详情</h2>
            <table class="findings-table">
                <thead>
                    <tr>
                        <th>规则ID</th>
                        <th>严重程度</th>
                        <th>问题描述</th>
                        <th>文件位置</th>
                    </tr>
                </thead>
                <tbody>
                    {self._generate_findings_rows(report.security_findings)}
                </tbody>
            </table>
        </div>

        <!-- MASVS合规 -->
        <div id="compliance" class="tab-content">
            <h2>✅ OWASP MASVS合规检查</h2>
            <div class="compliance-grid">
                {self._generate_compliance_cards(report.masvs_compliance)}
            </div>
        </div>

        <!-- 修复建议 -->
        <div id="remediation" class="tab-content">
            <h2>🔧 修复建议</h2>
            {self._generate_remediation_content(report.remediation_plan)}
        </div>

        <!-- 历史趋势 -->
        <div id="trends" class="tab-content">
            <h2>📈 历史趋势分析</h2>
            <div class="chart-container">
                <canvas id="trendChart"></canvas>
            </div>
        </div>

        <!-- 导出按钮 -->
        <div class="export-buttons">
            <button class="btn" onclick="exportReport('pdf')">📄 导出PDF</button>
            <button class="btn" onclick="exportReport('sarif')">📋 导出SARIF</button>
            <button class="btn btn-secondary" onclick="exportReport('json')">💾 导出JSON</button>
        </div>
    </div>

    <script>
        // 严重程度分布图表
        const severityCtx = document.getElementById('severityChart').getContext('2d');
        const severityData = {severity_data};

        new Chart(severityCtx, {{
            type: 'doughnut',
            data: {{
                labels: Object.keys(severityData).map(s => s.toUpperCase()),
                datasets: [{{
                    data: Object.values(severityData),
                    backgroundColor: [
                        '#dc3545', '#fd7e14', '#ffc107', '#17a2b8', '#28a745'
                    ],
                    borderWidth: 2,
                    borderColor: '#fff'
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{
                    legend: {{
                        position: 'bottom'
                    }},
                    title: {{
                        display: true,
                        text: '问题严重程度分布'
                    }}
                }}
            }}
        }});

        // 合规分数图表
        const complianceCtx = document.getElementById('complianceChart').getContext('2d');
        const complianceData = {compliance_data};

        new Chart(complianceCtx, {{
            type: 'bar',
            data: {{
                labels: Object.keys(complianceData),
                datasets: [{{
                    label: '合规分数 (%)',
                    data: Object.values(complianceData),
                    backgroundColor: 'rgba(102, 126, 234, 0.8)',
                    borderColor: 'rgba(102, 126, 234, 1)',
                    borderWidth: 2
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                scales: {{
                    y: {{
                        beginAtZero: true,
                        max: 100
                    }}
                }},
                plugins: {{
                    title: {{
                        display: true,
                        text: 'MASVS合规分数'
                    }}
                }}
            }}
        }});

        // 历史趋势图表
        const trendCtx = document.getElementById('trendChart').getContext('2d');
        const trendData = {trend_data};

        new Chart(trendCtx, {{
            type: 'line',
            data: {{
                labels: trendData.map(d => d.date),
                datasets: [
                    {{
                        label: '总问题数',
                        data: trendData.map(d => d.total_findings),
                        borderColor: '#dc3545',
                        backgroundColor: 'rgba(220, 53, 69, 0.1)',
                        tension: 0.4
                    }},
                    {{
                        label: 'L1合规分数',
                        data: trendData.map(d => d.l1_score),
                        borderColor: '#28a745',
                        backgroundColor: 'rgba(40, 167, 69, 0.1)',
                        tension: 0.4
                    }},
                    {{
                        label: 'L2合规分数',
                        data: trendData.map(d => d.l2_score),
                        borderColor: '#17a2b8',
                        backgroundColor: 'rgba(23, 162, 184, 0.1)',
                        tension: 0.4
                    }}
                ]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                scales: {{
                    y: {{
                        beginAtZero: true
                    }}
                }},
                plugins: {{
                    title: {{
                        display: true,
                        text: '安全指标历史趋势'
                    }}
                }}
            }}
        }});

        // 标签页切换
        function showTab(tabName) {{
            // 隐藏所有内容
            document.querySelectorAll('.tab-content').forEach(content => {{
                content.classList.remove('active');
            }});

            // 移除所有标签的活跃状态
            document.querySelectorAll('.tab').forEach(tab => {{
                tab.classList.remove('active');
            }});

            // 显示选中的内容
            document.getElementById(tabName).classList.add('active');

            // 激活选中的标签
            event.target.classList.add('active');
        }}

        // 导出功能
        function exportReport(format) {{
            alert('导出' + format.toUpperCase() + '功能需要后端支持');
        }}

        // 初始化
        document.addEventListener('DOMContentLoaded', function() {{
            console.log('交互式报告已加载');
        }});
    </script>
</body>
</html>
        """

        return html_template

    def _get_score_class(self, score: float) -> str:
        """获取分数对应的CSS类"""
        if score >= 80:
            return "score-excellent"
        if score >= 60:
            return "score-good"
        return "score-poor"

    def _generate_findings_rows(self, findings: List[Dict[str, Any]]) -> str:
        """生成安全发现表格行"""
        if not findings:
            return "<tr><td colspan='4'>未发现安全问题</td></tr>"

        rows = []
        for finding in findings[:50]:  # 限制显示前50个
            rule_id = finding.get("rule_id", "unknown")
            severity = finding.get("severity", "unknown")
            message = finding.get("message", "No message")
            file_path = finding.get("file_path", "N/A")

            rows.append(
                f"""
                <tr>
                    <td><code>{rule_id}</code></td>
                    <td><span class="severity-{severity}">{severity.upper()}</span></td>
                    <td>{message[:100]}{"..." if len(message) > 100 else ""}</td>
                    <td><code>{file_path[:50]}{"..." if len(file_path) > 50 else ""}</code></td>
                </tr>
            """
            )

        return "".join(rows)

    def _generate_compliance_cards(self, masvs_compliance: Dict[str, Any]) -> str:
        """生成合规检查卡片"""
        if "category_breakdown" not in masvs_compliance:
            return "<div>暂无合规数据</div>"

        cards = []
        for category, stats in masvs_compliance["category_breakdown"].items():
            total = stats["total"]
            passed = stats["passed"]
            compliance_rate = stats["compliance_rate"]

            cards.append(
                f"""
                <div class="compliance-item">
                    <h4>{category.upper()}</h4>
                    <div>通过: {passed}/{total}</div>
                    <div class="progress-bar">
                        <div class="progress-fill" style="width: {compliance_rate}%"></div>
                    </div>
                    <div>{compliance_rate:.1f}% 合规</div>
                </div>
            """
            )

        return "".join(cards)

    def _generate_remediation_content(self, remediation_plan: Dict[str, Any]) -> str:
        """生成修复建议内容"""
        content = []

        if remediation_plan.get("priority_items"):
            content.append("<h3>🚨 高优先级修复项</h3>")
            content.append("<ul class='remediation-list'>")
            for item in remediation_plan["priority_items"]:
                content.append(f"<li>{item}</li>")
            content.append("</ul>")

        if remediation_plan.get("quick_fixes"):
            content.append("<h3>⚡ 快速修复项</h3>")
            content.append("<ul class='remediation-list'>")
            for item in remediation_plan["quick_fixes"]:
                content.append(f"<li>{item}</li>")
            content.append("</ul>")

        if remediation_plan.get("long_term_improvements"):
            content.append("<h3>📈 长期改进建议</h3>")
            content.append("<ul class='remediation-list'>")
            for item in remediation_plan["long_term_improvements"]:
                content.append(f"<li>{item}</li>")
            content.append("</ul>")

        return "".join(content) if content else "<div>无需修复建议</div>"

    def save_historical_report(self, report: SecurityAnalysisReport) -> str:
        """保存历史报告数据"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"report_{timestamp}_{report.scan_id}.json"
        filepath = self.history_path / filename

        # 保存报告数据
        report_data = {
            "scan_id": report.scan_id,
            "timestamp": report.timestamp.isoformat(),
            "target": report.target,
            "security_score": report.security_score,
            "total_findings": len(report.security_findings),
            "severity_distribution": report.severity_distribution,
            "compliance_scores": report.compliance_scores,
            "scan_duration": report.scan_duration,
            "masvs_compliance": report.masvs_compliance,
        }

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)

        # 更新趋势数据
        trend = VulnerabilityTrend(
            date=report.timestamp,
            total_findings=len(report.security_findings),
            critical_count=report.severity_distribution.get("critical", 0),
            high_count=report.severity_distribution.get("high", 0),
            warning_count=report.severity_distribution.get("warning", 0),
            info_count=report.severity_distribution.get("info", 0),
            compliance_score=report.security_score,
            l1_score=report.compliance_scores.get("L1", 0),
            l2_score=report.compliance_scores.get("L2", 0),
        )

        self.trend_data.append(trend)

        # 保持最近30天的数据
        cutoff_date = datetime.now() - timedelta(days=30)
        self.trend_data = [t for t in self.trend_data if t.date >= cutoff_date]

        logger.info(f"历史报告已保存: {filepath}")
        return str(filepath)

    def export_xml_report(self, report: SecurityAnalysisReport, output_path: str = None) -> str:
        """导出XML格式报告（用于CI/CD集成）"""
        if not output_path:
            output_path = f"security_report_{report.scan_id}.xml"

        # 确保输出路径是绝对路径
        output_path = (
            str(self.storage_path / output_path)
            if not Path(output_path).is_absolute()
            else output_path
        )

        # 创建XML根元素
        root = ET.Element("SecurityReport")
        root.set("version", "2.0")
        root.set("xmlns", "http://innora-security.com/schema/report")

        # 基本信息
        metadata = ET.SubElement(root, "Metadata")
        ET.SubElement(metadata, "ScanId").text = report.scan_id
        ET.SubElement(metadata, "Target").text = report.target
        ET.SubElement(metadata, "Timestamp").text = report.timestamp.isoformat()
        ET.SubElement(metadata, "ScanDuration").text = str(report.scan_duration)
        ET.SubElement(metadata, "EngineVersion").text = report.metadata.get("engine_version", "2.0")

        # 摘要
        summary = ET.SubElement(root, "Summary")
        ET.SubElement(summary, "SecurityScore").text = str(report.security_score)
        ET.SubElement(summary, "TotalFindings").text = str(len(report.security_findings))
        ET.SubElement(summary, "RulesApplied").text = str(report.rules_applied)

        # 合规分数
        compliance = ET.SubElement(summary, "ComplianceScores")
        for level, score in report.compliance_scores.items():
            level_elem = ET.SubElement(compliance, "Level")
            level_elem.set("name", level)
            level_elem.text = str(score)

        # 严重程度分布
        severity_dist = ET.SubElement(summary, "SeverityDistribution")
        for severity, count in report.severity_distribution.items():
            sev_elem = ET.SubElement(severity_dist, "Severity")
            sev_elem.set("level", severity)
            sev_elem.text = str(count)

        # 安全发现
        findings = ET.SubElement(root, "SecurityFindings")
        for finding in report.security_findings:
            finding_elem = ET.SubElement(findings, "Finding")
            finding_elem.set("id", finding.get("finding_id", ""))

            ET.SubElement(finding_elem, "RuleId").text = finding.get("rule_id", "")
            ET.SubElement(finding_elem, "Severity").text = finding.get("severity", "")
            ET.SubElement(finding_elem, "Message").text = finding.get("message", "")
            ET.SubElement(finding_elem, "FilePath").text = finding.get("file_path", "")
            ET.SubElement(finding_elem, "Line").text = str(finding.get("line", 0))

            if finding.get("cwe"):
                ET.SubElement(finding_elem, "CWE").text = finding["cwe"]

        # MASVS合规
        masvs = ET.SubElement(root, "MASVSCompliance")
        masvs_summary = report.masvs_compliance

        ET.SubElement(masvs, "OverallStatus").text = masvs_summary.get("overall_status", "")
        ET.SubElement(masvs, "TotalRequirements").text = str(
            masvs_summary.get("total_requirements", 0)
        )

        # 级别状态
        level_status = ET.SubElement(masvs, "LevelStatus")
        for level, status in masvs_summary.get("level_status", {}).items():
            level_elem = ET.SubElement(level_status, "Level")
            level_elem.set("name", level)
            level_elem.text = status

        # 类别分解
        if "category_breakdown" in masvs_summary:
            categories = ET.SubElement(masvs, "CategoryBreakdown")
            for category, stats in masvs_summary["category_breakdown"].items():
                cat_elem = ET.SubElement(categories, "Category")
                cat_elem.set("name", category)

                ET.SubElement(cat_elem, "Total").text = str(stats["total"])
                ET.SubElement(cat_elem, "Passed").text = str(stats["passed"])
                ET.SubElement(cat_elem, "ComplianceRate").text = str(stats["compliance_rate"])

        # 修复建议
        remediation = ET.SubElement(root, "RemediationPlan")
        rem_plan = report.remediation_plan

        if rem_plan.get("priority_items"):
            priority = ET.SubElement(remediation, "PriorityItems")
            for item in rem_plan["priority_items"]:
                ET.SubElement(priority, "Item").text = item

        if rem_plan.get("quick_fixes"):
            quick = ET.SubElement(remediation, "QuickFixes")
            for item in rem_plan["quick_fixes"]:
                ET.SubElement(quick, "Item").text = item

        # 格式化并保存XML
        ET.indent(root, space="  ")
        tree = ET.ElementTree(root)
        tree.write(output_path, encoding="utf-8", xml_declaration=True)

        logger.info(f"XML报告已生成: {output_path}")
        return output_path

    def compare_reports(
        self, current_report: SecurityAnalysisReport, previous_report: SecurityAnalysisReport
    ) -> HistoricalReport:
        """对比两个报告，生成历史对比分析"""
        # 计算改进和回归区域
        improvement_areas = []
        regression_areas = []

        # 对比总体分数
        score_diff = current_report.security_score - previous_report.security_score
        if score_diff > 5:
            improvement_areas.append(f"安全分数提升 {score_diff:.1f} 分")
        elif score_diff < -5:
            regression_areas.append(f"安全分数下降 {abs(score_diff):.1f} 分")

        # 对比问题数量
        current_count = len(current_report.security_findings)
        previous_count = len(previous_report.security_findings)
        finding_diff = current_count - previous_count

        if finding_diff < 0:
            improvement_areas.append(f"安全问题减少 {abs(finding_diff)} 个")
        elif finding_diff > 0:
            regression_areas.append(f"新增安全问题 {finding_diff} 个")

        # 对比合规分数
        for level in ["L1", "L2"]:
            current_score = current_report.compliance_scores.get(level, 0)
            previous_score = previous_report.compliance_scores.get(level, 0)
            diff = current_score - previous_score

            if diff > 5:
                improvement_areas.append(f"{level}合规分数提升 {diff:.1f}%")
            elif diff < -5:
                regression_areas.append(f"{level}合规分数下降 {abs(diff):.1f}%")

        # 判断总体趋势
        if len(improvement_areas) > len(regression_areas):
            overall_trend = "improving"
        elif len(regression_areas) > len(improvement_areas):
            overall_trend = "declining"
        else:
            overall_trend = "stable"

        return HistoricalReport(
            current_report=current_report,
            previous_report=previous_report,
            trend_data=self.trend_data,
            improvement_areas=improvement_areas,
            regression_areas=regression_areas,
            overall_trend=overall_trend,
        )

    def get_statistics(self) -> Dict[str, Any]:
        """获取报告引擎统计信息"""
        return {
            "total_reports": len(list(self.history_path.glob("*.json"))),
            "trend_data_points": len(self.trend_data),
            "storage_path": str(self.storage_path),
            "supported_formats": ["pdf", "sarif", "html", "json", "xml", "markdown"],
            "features": [
                "PDF专业报告生成",
                "SARIF标准格式支持",
                "交互式HTML报告",
                "历史趋势分析",
                "漏洞对比跟踪",
                "CI/CD集成格式",
                "多语言模板支持",
            ],
        }


# 创建默认高级报告引擎实例
advanced_report_engine = AdvancedReportEngine()
