#!/usr/bin/env python3
"""
iOS沙盒分析报告生成器

为iOS沙盒安全分析结果生成用户友好的报告，支持多种格式输出，
包括详细的HTML报告、简洁的PDF摘要和JSON格式的完整数据。

作者: Claude
日期: 2025-05-01
版本: 0.1.0
"""

import base64
import datetime
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import jinja2
import markdown


# 配置日志
logger = logging.getLogger(__name__)


class ReportGenerator:
    """iOS沙盒分析报告生成器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化报告生成器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 模板目录
        self.template_dir = self.config.get(
            "template_dir", os.path.join(os.path.dirname(__file__), "templates")
        )
        if not os.path.exists(self.template_dir):
            os.makedirs(self.template_dir, exist_ok=True)
            # 创建默认模板
            self._create_default_templates()

        # 输出目录
        self.output_dir = self.config.get("output_dir", tempfile.gettempdir())
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir, exist_ok=True)

        # 模板引擎
        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(self.template_dir),
            autoescape=jinja2.select_autoescape(["html", "xml"]),
        )

        # 自定义过滤器
        self.jinja_env.filters["json_pretty"] = lambda obj: json.dumps(
            obj, indent=2, ensure_ascii=False
        )
        self.jinja_env.filters["datetime_format"] = lambda dt, fmt="%Y-%m-%d %H:%M:%S": (
            dt.strftime(fmt) if isinstance(dt, datetime.datetime) else dt
        )

        # 报告设置
        self.company_name = self.config.get("company_name", "Innora Security")
        self.report_logo = self.config.get("report_logo", None)
        self.include_charts = self.config.get("include_charts", True)
        self.include_raw_data = self.config.get("include_raw_data", False)
        self.language = self.config.get("language", "en")

    def generate_html_report(
        self, analysis_result: Dict[str, Any], output_path: Optional[str] = None
    ) -> str:
        """
        生成HTML格式的报告

        参数:
            analysis_result: 分析结果字典
            output_path: 输出文件路径，None表示自动生成

        返回:
            报告文件路径
        """
        if not output_path:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(self.output_dir, f"sandbox_analysis_report_{timestamp}.html")

        try:
            # 准备报告数据
            report_data = self._prepare_report_data(analysis_result)

            # 加载模板
            template = self.jinja_env.get_template("html_report.html")

            # 渲染报告
            html_content = template.render(**report_data)

            # 写入文件
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)

            logger.info(f"HTML报告已生成: {output_path}")
            return output_path

        except Exception as e:
            logger.error(f"生成HTML报告时出错: {e}")
            import traceback

            logger.error(traceback.format_exc())
            return ""

    def generate_pdf_report(
        self, analysis_result: Dict[str, Any], output_path: Optional[str] = None
    ) -> str:
        """
        生成PDF格式的报告

        参数:
            analysis_result: 分析结果字典
            output_path: 输出文件路径，None表示自动生成

        返回:
            报告文件路径
        """
        if not output_path:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(self.output_dir, f"sandbox_analysis_report_{timestamp}.pdf")

        try:
            # 先生成HTML
            html_path = self.generate_html_report(analysis_result)

            if not html_path:
                logger.error("生成PDF报告失败：无法生成HTML")
                return ""

            # 使用wkhtmltopdf转换为PDF
            try:
                import subprocess

                subprocess.check_call(
                    ["wkhtmltopdf", "--enable-local-file-access", "--quiet", html_path, output_path]
                )

                logger.info(f"PDF报告已生成: {output_path}")
                return output_path

            except (ImportError, subprocess.CalledProcessError) as e:
                logger.warning(f"使用wkhtmltopdf转换PDF失败: {e}，尝试使用weasyprint")

                # 尝试使用weasyprint
                try:
                    from weasyprint import HTML

                    HTML(html_path).write_pdf(output_path)

                    logger.info(f"PDF报告已生成（使用weasyprint）: {output_path}")
                    return output_path

                except ImportError:
                    logger.warning("weasyprint不可用，尝试使用pdfkit")

                    # 尝试使用pdfkit
                    try:
                        import pdfkit

                        with open(html_path, encoding="utf-8") as f:
                            html_content = f.read()

                        pdfkit.from_string(html_content, output_path)

                        logger.info(f"PDF报告已生成（使用pdfkit）: {output_path}")
                        return output_path

                    except ImportError:
                        logger.error("无法生成PDF：所有PDF转换工具都不可用")
                        return ""

        except Exception as e:
            logger.error(f"生成PDF报告时出错: {e}")
            import traceback

            logger.error(traceback.format_exc())
            return ""

    def generate_json_report(
        self, analysis_result: Dict[str, Any], output_path: Optional[str] = None
    ) -> str:
        """
        生成JSON格式的报告

        参数:
            analysis_result: 分析结果字典
            output_path: 输出文件路径，None表示自动生成

        返回:
            报告文件路径
        """
        if not output_path:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(self.output_dir, f"sandbox_analysis_report_{timestamp}.json")

        try:
            # 准备报告数据
            report_data = analysis_result.copy()

            # 添加元数据
            report_data["report_metadata"] = {
                "generator": "Innora-Sentinel",
                "version": "0.1.0",
                "generated_at": datetime.datetime.now().isoformat(),
                "company_name": self.company_name,
            }

            # 写入文件
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False)

            logger.info(f"JSON报告已生成: {output_path}")
            return output_path

        except Exception as e:
            logger.error(f"生成JSON报告时出错: {e}")
            import traceback

            logger.error(traceback.format_exc())
            return ""

    def generate_markdown_report(
        self, analysis_result: Dict[str, Any], output_path: Optional[str] = None
    ) -> str:
        """
        生成Markdown格式的报告

        参数:
            analysis_result: 分析结果字典
            output_path: 输出文件路径，None表示自动生成

        返回:
            报告文件路径
        """
        if not output_path:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(self.output_dir, f"sandbox_analysis_report_{timestamp}.md")

        try:
            # 准备报告数据
            report_data = self._prepare_report_data(analysis_result)

            # 加载模板
            template = self.jinja_env.get_template("markdown_report.md")

            # 渲染报告
            md_content = template.render(**report_data)

            # 写入文件
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(md_content)

            logger.info(f"Markdown报告已生成: {output_path}")
            return output_path

        except Exception as e:
            logger.error(f"生成Markdown报告时出错: {e}")
            import traceback

            logger.error(traceback.format_exc())
            return ""

    def generate_report(
        self,
        analysis_result: Dict[str, Any],
        format: str = "html",
        output_path: Optional[str] = None,
    ) -> str:
        """
        根据指定格式生成报告

        参数:
            analysis_result: 分析结果字典
            format: 报告格式，支持"html"、"pdf"、"json"、"markdown"
            output_path: 输出文件路径，None表示自动生成

        返回:
            报告文件路径
        """
        if format.lower() == "html":
            return self.generate_html_report(analysis_result, output_path)
        if format.lower() == "pdf":
            return self.generate_pdf_report(analysis_result, output_path)
        if format.lower() == "json":
            return self.generate_json_report(analysis_result, output_path)
        if format.lower() == "markdown" or format.lower() == "md":
            return self.generate_markdown_report(analysis_result, output_path)
        logger.error(f"不支持的报告格式: {format}")
        return ""

    def _prepare_report_data(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        准备报告数据

        参数:
            analysis_result: 分析结果字典

        返回:
            准备好的报告数据字典
        """
        # 基本数据
        report_data = {
            "title": "iOS沙盒安全分析报告",
            "company_name": self.company_name,
            "generated_at": datetime.datetime.now(),
            "result": analysis_result,
            "include_charts": self.include_charts,
            "include_raw_data": self.include_raw_data,
        }

        # 添加应用信息
        app_bundle_path = analysis_result.get("app_bundle_path", "")
        app_name = (
            os.path.basename(app_bundle_path).replace(".app", "") if app_bundle_path else "未知应用"
        )
        report_data["app_name"] = app_name

        # 添加风险摘要
        risk_assessment = analysis_result.get("risk_assessment", {})
        overall_risk = risk_assessment.get("overall_risk_level", "unknown")
        report_data["overall_risk"] = overall_risk
        report_data["risk_color"] = self._get_risk_color(overall_risk)
        report_data["risk_assessment"] = risk_assessment

        # 添加发现项统计
        findings = analysis_result.get("integrated_findings", [])
        finding_stats = {
            "total": len(findings),
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "by_type": {},
        }

        for finding in findings:
            severity = finding.get("severity", "info")
            finding_type = finding.get("type", "unknown")

            finding_stats["by_severity"][severity] = (
                finding_stats["by_severity"].get(severity, 0) + 1
            )

            if finding_type not in finding_stats["by_type"]:
                finding_stats["by_type"][finding_type] = 0
            finding_stats["by_type"][finding_type] += 1

        report_data["finding_stats"] = finding_stats

        # 添加文件保护统计
        file_protection = analysis_result.get("file_protection", {})
        report_data["file_protection"] = file_protection

        # 添加数据存储信息
        data_storage = analysis_result.get("data_storage", {})
        report_data["data_storage"] = data_storage

        # 添加Logo
        if self.report_logo:
            if os.path.exists(self.report_logo):
                with open(self.report_logo, "rb") as f:
                    logo_data = f.read()
                logo_base64 = base64.b64encode(logo_data).decode("utf-8")
                report_data["logo"] = f"data:image/png;base64,{logo_base64}"

        # 本地化文本
        report_data["texts"] = self._get_localized_texts()

        return report_data

    def _get_risk_color(self, risk_level: str) -> str:
        """
        获取风险级别对应的颜色

        参数:
            risk_level: 风险级别

        返回:
            十六进制颜色代码
        """
        risk_colors = {
            "critical": "#FF0000",  # 红色
            "high": "#FF6600",  # 橙色
            "medium": "#FFCC00",  # 黄色
            "low": "#33CC33",  # 绿色
            "info": "#3399FF",  # 蓝色
            "unknown": "#999999",  # 灰色
        }

        return risk_colors.get(risk_level.lower(), "#999999")

    def _get_localized_texts(self) -> Dict[str, str]:
        """
        获取本地化文本

        返回:
            本地化文本字典
        """
        # 英文文本
        en_texts = {
            "title": "iOS Sandbox Security Analysis Report",
            "summary": "Summary",
            "findings": "Findings",
            "risk_assessment": "Risk Assessment",
            "recommendations": "Recommendations",
            "app_info": "Application Information",
            "sandbox_info": "Sandbox Information",
            "file_protection": "File Protection",
            "data_storage": "Data Storage",
            "sensitive_files": "Sensitive Files",
            "security_findings": "Security Findings",
            "overall_risk": "Overall Risk Level",
            "data_exposure_risk": "Data Exposure Risk",
            "bypass_risk": "Sandbox Bypass Risk",
            "generated_on": "Generated on",
            "by": "by",
            "severity": "Severity",
            "type": "Type",
            "description": "Description",
            "impact": "Impact",
            "recommendation": "Recommendation",
            "evidence": "Evidence",
            "path": "Path",
            "no_findings": "No security findings were identified.",
            "full_data": "Full Analysis Data",
        }

        # 中文文本
        zh_texts = {
            "title": "iOS沙盒安全分析报告",
            "summary": "摘要",
            "findings": "发现项",
            "risk_assessment": "风险评估",
            "recommendations": "建议",
            "app_info": "应用信息",
            "sandbox_info": "沙盒信息",
            "file_protection": "文件保护",
            "data_storage": "数据存储",
            "sensitive_files": "敏感文件",
            "security_findings": "安全发现",
            "overall_risk": "总体风险级别",
            "data_exposure_risk": "数据暴露风险",
            "bypass_risk": "沙盒绕过风险",
            "generated_on": "生成于",
            "by": "由",
            "severity": "严重性",
            "type": "类型",
            "description": "描述",
            "impact": "影响",
            "recommendation": "建议",
            "evidence": "证据",
            "path": "路径",
            "no_findings": "未发现安全问题。",
            "full_data": "完整分析数据",
        }

        # 根据配置的语言返回对应文本
        if self.language.lower() == "zh" or self.language.lower() == "zh-cn":
            return zh_texts
        return en_texts

    def _create_default_templates(self) -> None:
        """创建默认模板"""
        # HTML报告模板
        html_template = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ texts.title }} - {{ app_name }}</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            margin: 0;
            padding: 0;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        header {
            background-color: #2c3e50;
            color: #fff;
            padding: 20px;
            margin-bottom: 20px;
        }
        .header-content {
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .logo {
            max-width: 200px;
            max-height: 80px;
        }
        h1, h2, h3, h4 {
            color: #2c3e50;
            margin-top: 20px;
            margin-bottom: 10px;
        }
        .summary-box {
            background-color: #f9f9f9;
            border-left: 5px solid {{ risk_color }};
            padding: 15px;
            margin-bottom: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .risk-indicator {
            width: 120px;
            height: 120px;
            border-radius: 50%;
            background-color: {{ risk_color }};
            color: #fff;
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            text-align: center;
            font-weight: bold;
            margin-left: 20px;
        }
        .risk-indicator .level {
            font-size: 24px;
            text-transform: uppercase;
        }
        .findings {
            margin-bottom: 30px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 20px;
        }
        th, td {
            border: 1px solid #ddd;
            padding: 10px;
            text-align: left;
        }
        th {
            background-color: #f2f2f2;
        }
        tr:nth-child(even) {
            background-color: #f9f9f9;
        }
        .severity-critical {
            background-color: #FFE6E6;
            border-left: 5px solid #FF0000;
        }
        .severity-high {
            background-color: #FFF0E6;
            border-left: 5px solid #FF6600;
        }
        .severity-medium {
            background-color: #FFFAE6;
            border-left: 5px solid #FFCC00;
        }
        .severity-low {
            background-color: #F0FFE6;
            border-left: 5px solid #33CC33;
        }
        .severity-info {
            background-color: #E6F0FF;
            border-left: 5px solid #3399FF;
        }
        .severity-label {
            display: inline-block;
            padding: 3px 8px;
            border-radius: 4px;
            color: #fff;
        }
        .severity-critical .severity-label {
            background-color: #FF0000;
        }
        .severity-high .severity-label {
            background-color: #FF6600;
        }
        .severity-medium .severity-label {
            background-color: #FFCC00;
            color: #333;
        }
        .severity-low .severity-label {
            background-color: #33CC33;
        }
        .severity-info .severity-label {
            background-color: #3399FF;
        }
        .evidence-box {
            background-color: #f5f5f5;
            padding: 10px;
            margin-top: 10px;
            font-family: monospace;
            word-break: break-all;
            white-space: pre-wrap;
        }
        .chart-container {
            width: 48%;
            height: 300px;
            margin-bottom: 20px;
            display: inline-block;
            vertical-align: top;
        }
        footer {
            margin-top: 30px;
            text-align: center;
            color: #777;
            font-size: 12px;
            padding: 20px;
            border-top: 1px solid #eee;
        }
        .tab {
            overflow: hidden;
            border: 1px solid #ccc;
            background-color: #f1f1f1;
        }
        .tab button {
            background-color: inherit;
            float: left;
            border: none;
            outline: none;
            cursor: pointer;
            padding: 14px 16px;
            transition: 0.3s;
        }
        .tab button:hover {
            background-color: #ddd;
        }
        .tab button.active {
            background-color: #ccc;
        }
        .tabcontent {
            display: none;
            padding: 6px 12px;
            border: 1px solid #ccc;
            border-top: none;
        }
        .raw-data {
            white-space: pre-wrap;
            font-family: monospace;
            background-color: #f5f5f5;
            padding: 15px;
            overflow-x: auto;
        }
    </style>
    {% if include_charts %}
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    {% endif %}
</head>
<body>
    <header>
        <div class="container">
            <div class="header-content">
                <div>
                    <h1>{{ texts.title }}</h1>
                    <p>{{ app_name }}</p>
                </div>
                {% if logo %}
                <img src="{{ logo }}" alt="{{ company_name }}" class="logo">
                {% endif %}
            </div>
        </div>
    </header>

    <div class="container">
        <div class="summary-box">
            <div>
                <h2>{{ texts.summary }}</h2>
                <p>{{ texts.generated_on }}: {{ generated_at | datetime_format }}</p>
                <p>{{ texts.by }}: {{ company_name }}</p>
                <p>{{ texts.app_info }}: {{ app_name }}</p>
                <p>{{ texts.overall_risk }}: {{ overall_risk | upper }}</p>
                <p>{{ texts.data_exposure_risk }}: {{ risk_assessment.data_exposure_risk | upper }}</p>
                <p>{{ texts.bypass_risk }}: {{ risk_assessment.bypass_risk | upper }}</p>
                <p>{{ texts.findings }}: {{ finding_stats.total }}</p>
            </div>
            <div class="risk-indicator">
                <div>{{ texts.risk_assessment }}</div>
                <div class="level">{{ overall_risk }}</div>
            </div>
        </div>

        <div class="tab">
            <button class="tablinks" onclick="openTab(event, 'Summary')" id="defaultOpen">{{ texts.summary }}</button>
            <button class="tablinks" onclick="openTab(event, 'Findings')">{{ texts.findings }}</button>
            <button class="tablinks" onclick="openTab(event, 'FileProtection')">{{ texts.file_protection }}</button>
            <button class="tablinks" onclick="openTab(event, 'DataStorage')">{{ texts.data_storage }}</button>
            {% if include_raw_data %}
            <button class="tablinks" onclick="openTab(event, 'RawData')">{{ texts.full_data }}</button>
            {% endif %}
        </div>

        <div id="Summary" class="tabcontent">
            <h2>{{ texts.risk_assessment }}</h2>

            {% if include_charts %}
            <div class="chart-container">
                <canvas id="severityChart"></canvas>
            </div>
            <div class="chart-container">
                <canvas id="typeChart"></canvas>
            </div>
            {% endif %}

            <h3>{{ texts.recommendations }}</h3>
            <ul>
                {% for recommendation in risk_assessment.recommendations %}
                <li>{{ recommendation }}</li>
                {% endfor %}
            </ul>
        </div>

        <div id="Findings" class="tabcontent">
            <h2>{{ texts.findings }}</h2>

            {% if result.integrated_findings %}
            <table>
                <thead>
                    <tr>
                        <th>{{ texts.severity }}</th>
                        <th>{{ texts.type }}</th>
                        <th>{{ texts.description }}</th>
                    </tr>
                </thead>
                <tbody>
                    {% for finding in result.integrated_findings %}
                    <tr class="severity-{{ finding.severity }}">
                        <td><span class="severity-label">{{ finding.severity | upper }}</span></td>
                        <td>{{ finding.type }}</td>
                        <td>
                            <strong>{{ finding.title }}</strong>
                            <p>{{ finding.description }}</p>
                            <p><strong>{{ texts.impact }}:</strong> {{ finding.impact }}</p>
                            <p><strong>{{ texts.recommendation }}:</strong> {{ finding.recommendation }}</p>
                            {% if finding.evidence %}
                            <div>
                                <strong>{{ texts.evidence }}:</strong>
                                <div class="evidence-box">{{ finding.evidence | json_pretty }}</div>
                            </div>
                            {% endif %}
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <p>{{ texts.no_findings }}</p>
            {% endif %}
        </div>

        <div id="FileProtection" class="tabcontent">
            <h2>{{ texts.file_protection }}</h2>

            {% if include_charts %}
            <div class="chart-container">
                <canvas id="fileProtectionChart"></canvas>
            </div>
            {% endif %}

            <table>
                <thead>
                    <tr>
                        <th>Protection Level</th>
                        <th>Count</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>NSFileProtectionComplete</td>
                        <td>{{ file_protection.complete }}</td>
                    </tr>
                    <tr>
                        <td>NSFileProtectionCompleteUnlessOpen</td>
                        <td>{{ file_protection.complete_unless_open }}</td>
                    </tr>
                    <tr>
                        <td>NSFileProtectionCompleteUntilFirstUserAuthentication</td>
                        <td>{{ file_protection.complete_until_first_login }}</td>
                    </tr>
                    <tr>
                        <td>NSFileProtectionNone</td>
                        <td>{{ file_protection.none }}</td>
                    </tr>
                    <tr>
                        <td>Unknown</td>
                        <td>{{ file_protection.unknown }}</td>
                    </tr>
                </tbody>
            </table>
        </div>

        <div id="DataStorage" class="tabcontent">
            <h2>{{ texts.data_storage }}</h2>

            <h3>{{ texts.sensitive_files }}</h3>
            {% if result.sensitive_files %}
            <table>
                <thead>
                    <tr>
                        <th>{{ texts.path }}</th>
                        <th>{{ texts.type }}</th>
                        <th>{{ texts.sensitivity }}</th>
                        <th>Protection</th>
                    </tr>
                </thead>
                <tbody>
                    {% for file in result.sensitive_files %}
                    <tr class="severity-{{ file.sensitivity }}">
                        <td>{{ file.path }}</td>
                        <td>{{ file.type }}</td>
                        <td><span class="severity-label">{{ file.sensitivity | upper }}</span></td>
                        <td>{{ file.protection }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <p>{{ texts.no_findings }}</p>
            {% endif %}

            <h3>Databases</h3>
            {% if data_storage.databases %}
            <table>
                <thead>
                    <tr>
                        <th>{{ texts.path }}</th>
                        <th>Protection</th>
                        <th>Contains Sensitive Data</th>
                        <th>Tables</th>
                    </tr>
                </thead>
                <tbody>
                    {% for db in data_storage.databases %}
                    <tr{% if db.contains_sensitive_data %} class="severity-{{ db.sensitivity_level }}"{% endif %}>
                        <td>{{ db.path }}</td>
                        <td>{{ db.protection }}</td>
                        <td>{{ db.contains_sensitive_data }}</td>
                        <td>{{ db.tables | join(", ") }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <p>No databases found</p>
            {% endif %}

            <h3>Plists</h3>
            {% if data_storage.plists %}
            <table>
                <thead>
                    <tr>
                        <th>{{ texts.path }}</th>
                        <th>Protection</th>
                        <th>Contains Sensitive Data</th>
                        <th>Keys</th>
                    </tr>
                </thead>
                <tbody>
                    {% for plist in data_storage.plists %}
                    <tr{% if plist.contains_sensitive_data %} class="severity-{{ plist.sensitivity_level }}"{% endif %}>
                        <td>{{ plist.path }}</td>
                        <td>{{ plist.protection }}</td>
                        <td>{{ plist.contains_sensitive_data }}</td>
                        <td>{{ plist.keys | join(", ") }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <p>No plist files found</p>
            {% endif %}
        </div>

        {% if include_raw_data %}
        <div id="RawData" class="tabcontent">
            <h2>{{ texts.full_data }}</h2>
            <div class="raw-data">{{ result | json_pretty }}</div>
        </div>
        {% endif %}
    </div>

    <footer>
        <div class="container">
            <p>{{ company_name }} &copy; {{ generated_at.year }}</p>
            <p>{{ texts.generated_on }}: {{ generated_at | datetime_format }}</p>
        </div>
    </footer>

    <script>
        function openTab(evt, tabName) {
            var i, tabcontent, tablinks;
            tabcontent = document.getElementsByClassName("tabcontent");
            for (i = 0; i < tabcontent.length; i++) {
                tabcontent[i].style.display = "none";
            }
            tablinks = document.getElementsByClassName("tablinks");
            for (i = 0; i < tablinks.length; i++) {
                tablinks[i].className = tablinks[i].className.replace(" active", "");
            }
            document.getElementById(tabName).style.display = "block";
            evt.currentTarget.className += " active";
        }

        // Get the element with id="defaultOpen" and click on it
        document.getElementById("defaultOpen").click();

        {% if include_charts %}
        // Severity Chart
        var severityCtx = document.getElementById('severityChart').getContext('2d');
        var severityChart = new Chart(severityCtx, {
            type: 'pie',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
                datasets: [{
                    data: [
                        {{ finding_stats.by_severity.critical }},
                        {{ finding_stats.by_severity.high }},
                        {{ finding_stats.by_severity.medium }},
                        {{ finding_stats.by_severity.low }},
                        {{ finding_stats.by_severity.info }}
                    ],
                    backgroundColor: [
                        '#FF0000',
                        '#FF6600',
                        '#FFCC00',
                        '#33CC33',
                        '#3399FF'
                    ]
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Findings by Severity'
                    },
                    legend: {
                        position: 'right'
                    }
                }
            }
        });

        // Type Chart
        var typeCtx = document.getElementById('typeChart').getContext('2d');
        var typeLabels = [];
        var typeData = [];
        var typeColors = [
            '#3366CC', '#DC3912', '#FF9900', '#109618', '#990099',
            '#3B3EAC', '#0099C6', '#DD4477', '#66AA00', '#B82E2E'
        ];

        {% for type, count in finding_stats.by_type.items() %}
        typeLabels.push("{{ type }}");
        typeData.push({{ count }});
        {% endfor %}

        var typeChart = new Chart(typeCtx, {
            type: 'bar',
            data: {
                labels: typeLabels,
                datasets: [{
                    label: 'Count',
                    data: typeData,
                    backgroundColor: typeColors
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'Findings by Type'
                    },
                    legend: {
                        display: false
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            precision: 0
                        }
                    }
                }
            }
        });

        // File Protection Chart
        var fileProtectionCtx = document.getElementById('fileProtectionChart').getContext('2d');
        var fileProtectionChart = new Chart(fileProtectionCtx, {
            type: 'pie',
            data: {
                labels: [
                    'NSFileProtectionComplete',
                    'NSFileProtectionCompleteUnlessOpen',
                    'NSFileProtectionCompleteUntilFirstUserAuthentication',
                    'NSFileProtectionNone',
                    'Unknown'
                ],
                datasets: [{
                    data: [
                        {{ file_protection.complete }},
                        {{ file_protection.complete_unless_open }},
                        {{ file_protection.complete_until_first_login }},
                        {{ file_protection.none }},
                        {{ file_protection.unknown }}
                    ],
                    backgroundColor: [
                        '#33CC33',
                        '#66CC66',
                        '#FFCC00',
                        '#FF6600',
                        '#999999'
                    ]
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    title: {
                        display: true,
                        text: 'File Protection Distribution'
                    },
                    legend: {
                        position: 'right'
                    }
                }
            }
        });
        {% endif %}
    </script>
</body>
</html>
"""

        # Markdown报告模板
        markdown_template = """# {{ texts.title }} - {{ app_name }}

## {{ texts.summary }}

**{{ texts.generated_on }}**: {{ generated_at | datetime_format }}
**{{ texts.by }}**: {{ company_name }}
**{{ texts.app_info }}**: {{ app_name }}
**{{ texts.overall_risk }}**: {{ overall_risk | upper }}
**{{ texts.data_exposure_risk }}**: {{ risk_assessment.data_exposure_risk | upper }}
**{{ texts.bypass_risk }}**: {{ risk_assessment.bypass_risk | upper }}
**{{ texts.findings }}**: {{ finding_stats.total }}

## {{ texts.risk_assessment }}

### {{ texts.recommendations }}

{% for recommendation in risk_assessment.recommendations %}
- {{ recommendation }}
{% endfor %}

## {{ texts.findings }}

{% if result.integrated_findings %}
| {{ texts.severity }} | {{ texts.type }} | {{ texts.description }} |
|---------|------|-------------|
{% for finding in result.integrated_findings %}
| **{{ finding.severity | upper }}** | {{ finding.type }} | **{{ finding.title }}**<br>{{ finding.description }}<br>**{{ texts.impact }}:** {{ finding.impact }}<br>**{{ texts.recommendation }}:** {{ finding.recommendation }} |
{% endfor %}
{% else %}
{{ texts.no_findings }}
{% endif %}

## {{ texts.file_protection }}

| Protection Level | Count |
|------------------|-------|
| NSFileProtectionComplete | {{ file_protection.complete }} |
| NSFileProtectionCompleteUnlessOpen | {{ file_protection.complete_unless_open }} |
| NSFileProtectionCompleteUntilFirstUserAuthentication | {{ file_protection.complete_until_first_login }} |
| NSFileProtectionNone | {{ file_protection.none }} |
| Unknown | {{ file_protection.unknown }} |

## {{ texts.data_storage }}

### {{ texts.sensitive_files }}

{% if result.sensitive_files %}
| {{ texts.path }} | {{ texts.type }} | {{ texts.severity }} | Protection |
|------|------|----------|------------|
{% for file in result.sensitive_files %}
| {{ file.path }} | {{ file.type }} | **{{ file.sensitivity | upper }}** | {{ file.protection }} |
{% endfor %}
{% else %}
{{ texts.no_findings }}
{% endif %}

### Databases

{% if data_storage.databases %}
| {{ texts.path }} | Protection | Contains Sensitive Data | Tables |
|------|------------|------------------------|--------|
{% for db in data_storage.databases %}
| {{ db.path }} | {{ db.protection }} | {{ db.contains_sensitive_data }} | {{ db.tables | join(", ") }} |
{% endfor %}
{% else %}
No databases found
{% endif %}

### Plists

{% if data_storage.plists %}
| {{ texts.path }} | Protection | Contains Sensitive Data | Keys |
|------|------------|------------------------|------|
{% for plist in data_storage.plists %}
| {{ plist.path }} | {{ plist.protection }} | {{ plist.contains_sensitive_data }} | {{ plist.keys | join(", ") }} |
{% endfor %}
{% else %}
No plist files found
{% endif %}

---

{{ company_name }} &copy; {{ generated_at.year }}
{{ texts.generated_on }}: {{ generated_at | datetime_format }}
"""

        # 创建模板文件
        try:
            os.makedirs(os.path.join(self.template_dir), exist_ok=True)

            with open(
                os.path.join(self.template_dir, "html_report.html"), "w", encoding="utf-8"
            ) as f:
                f.write(html_template)

            with open(
                os.path.join(self.template_dir, "markdown_report.md"), "w", encoding="utf-8"
            ) as f:
                f.write(markdown_template)

            logger.info("已创建默认模板文件")

        except Exception as e:
            logger.error(f"创建默认模板时出错: {e}")


# 使用示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="iOS沙盒分析报告生成器")
    parser.add_argument("analysis_result", help="分析结果JSON文件路径")
    parser.add_argument(
        "--format",
        choices=["html", "pdf", "json", "markdown", "md"],
        default="html",
        help="报告格式",
    )
    parser.add_argument("--output", help="输出文件路径")
    parser.add_argument("--language", choices=["en", "zh", "zh-cn"], default="en", help="报告语言")
    parser.add_argument("--logo", help="报告Logo文件路径")
    parser.add_argument("--company", default="Innora Security", help="公司名称")
    parser.add_argument("--no-charts", action="store_true", help="禁用图表")
    parser.add_argument("--include-raw", action="store_true", help="包含原始数据")

    args = parser.parse_args()

    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 读取分析结果
    try:
        with open(args.analysis_result, encoding="utf-8") as f:
            analysis_result = json.load(f)
    except Exception as e:
        logger.error(f"读取分析结果时出错: {e}")
        sys.exit(1)

    # 创建报告生成器
    generator = ReportGenerator(
        {
            "language": args.language,
            "report_logo": args.logo,
            "company_name": args.company,
            "include_charts": not args.no_charts,
            "include_raw_data": args.include_raw,
        }
    )

    # 生成报告
    report_path = generator.generate_report(analysis_result, args.format, args.output)

    if report_path:
        print(f"报告已生成: {report_path}")
    else:
        print("生成报告失败")
        sys.exit(1)
