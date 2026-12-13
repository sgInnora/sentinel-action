#!/usr/bin/env python3
"""
报告生成器

将聚合后的分析结果转换为结构化报告，支持不同的输出格式。

作者: Claude
日期: 2025-04-19
"""

import base64
import hashlib
import json
import logging
import os
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import jinja2
import markdown

from ..models import (
    AggregatedResult,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


logger = logging.getLogger(__name__)


class ReportGenerator:
    """报告生成器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化报告生成器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.template_dir = self.config.get(
            "template_dir", os.path.join(os.path.dirname(__file__), "../templates")
        )

        # 初始化Jinja2环境
        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(self.template_dir),
            autoescape=jinja2.select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

        # 注册自定义过滤器
        self.jinja_env.filters["markdown"] = self._markdown_to_html
        self.jinja_env.filters["severity_color"] = self._severity_to_color
        self.jinja_env.filters["confidence_color"] = self._confidence_to_color
        self.jinja_env.filters["md5"] = lambda s: hashlib.md5(s.encode()).hexdigest()  # nosec B324

    def generate_report(
        self,
        aggregated_result: AggregatedResult,
        contract_model: ContractModel,
        format: str = "html",
    ) -> str:
        """
        生成分析报告

        Args:
            aggregated_result: 聚合后的分析结果
            contract_model: 合约模型
            format: 报告格式 (html, markdown, json)

        Returns:
            报告内容
        """
        if format == "html":
            return self._generate_html_report(aggregated_result, contract_model)
        if format == "markdown":
            return self._generate_markdown_report(aggregated_result, contract_model)
        if format == "json":
            return self._generate_json_report(aggregated_result, contract_model)
        raise ValueError(f"不支持的报告格式: {format}")

    def generate_summary(self, aggregated_result: AggregatedResult) -> Dict[str, Any]:
        """
        生成摘要信息

        Args:
            aggregated_result: 聚合后的分析结果

        Returns:
            摘要字典
        """
        # 获取关键信息
        severity_counts = aggregated_result.summary.get("severity_counts", {})
        security_score = aggregated_result.summary.get("security_score", 0)
        rating = aggregated_result.summary.get("rating", "未知")

        # 提取最高严重性的几个问题
        top_findings = []
        for finding in aggregated_result.findings[:5]:  # 最多5个
            top_findings.append(
                {
                    "title": finding.title,
                    "severity": finding.severity.value,
                    "category": finding.category,
                }
            )

        # 创建摘要
        summary = {
            "security_score": security_score,
            "rating": rating,
            "severity_counts": severity_counts,
            "top_findings": top_findings,
            "analysis_id": aggregated_result.analysis_id,
            "contract_id": aggregated_result.contract_id,
            "tools_used": aggregated_result.tools_used,
            "analysis_date": aggregated_result.created_at,
        }

        return summary

    def generate_visualization(
        self, aggregated_result: AggregatedResult, viz_type: str = "severity"
    ) -> str:
        """
        生成可视化内容

        Args:
            aggregated_result: 聚合后的分析结果
            viz_type: 可视化类型 (severity, category, timeline)

        Returns:
            可视化HTML内容
        """
        if viz_type == "severity":
            return self._generate_severity_chart(aggregated_result)
        if viz_type == "category":
            return self._generate_category_chart(aggregated_result)
        if viz_type == "timeline":
            return self._generate_timeline_chart(aggregated_result)
        raise ValueError(f"不支持的可视化类型: {viz_type}")

    def generate_fix_suggestions(self, findings: List[SecurityFinding]) -> Dict[str, Any]:
        """
        生成修复建议

        Args:
            findings: 安全发现列表

        Returns:
            修复建议字典
        """
        suggestions = {}

        # 按类别分组
        findings_by_category = {}
        for finding in findings:
            category = finding.category
            if category not in findings_by_category:
                findings_by_category[category] = []
            findings_by_category[category].append(finding)

        # 为每个类别生成建议
        for category, category_findings in findings_by_category.items():
            category_suggestions = []

            for finding in category_findings:
                if finding.remediation:
                    suggestion = {
                        "finding_id": finding.id,
                        "title": finding.title,
                        "severity": finding.severity.value,
                        "remediation": finding.remediation,
                        "code_snippet": finding.code_snippet,
                    }
                    category_suggestions.append(suggestion)

            if category_suggestions:
                suggestions[category] = category_suggestions

        return suggestions

    def _generate_html_report(
        self, aggregated_result: AggregatedResult, contract_model: ContractModel
    ) -> str:
        """
        生成HTML报告

        Args:
            aggregated_result: 聚合后的分析结果
            contract_model: 合约模型

        Returns:
            HTML报告内容
        """
        try:
            # 加载HTML模板
            template = self.jinja_env.get_template("report_template.html")

            # 渲染HTML
            html_content = template.render(
                result=aggregated_result,
                contract=contract_model,
                report_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                severity_viz=self._generate_severity_chart(aggregated_result),
                category_viz=self._generate_category_chart(aggregated_result),
            )

            return html_content

        except Exception as e:
            logger.error(f"生成HTML报告出错: {e}")
            return f"<h1>报告生成失败</h1><p>错误: {e}</p>"

    def _generate_markdown_report(
        self, aggregated_result: AggregatedResult, contract_model: ContractModel
    ) -> str:
        """
        生成Markdown报告

        Args:
            aggregated_result: 聚合后的分析结果
            contract_model: 合约模型

        Returns:
            Markdown报告内容
        """
        try:
            # 加载Markdown模板
            template = self.jinja_env.get_template("report_template.md")

            # 渲染Markdown
            md_content = template.render(
                result=aggregated_result,
                contract=contract_model,
                report_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            )

            return md_content

        except Exception as e:
            logger.error(f"生成Markdown报告出错: {e}")
            return f"# 报告生成失败\n\n错误: {e}"

    def _generate_json_report(
        self, aggregated_result: AggregatedResult, contract_model: ContractModel
    ) -> str:
        """
        生成JSON报告

        Args:
            aggregated_result: 聚合后的分析结果
            contract_model: 合约模型

        Returns:
            JSON报告内容
        """
        try:
            # 创建报告数据
            report_data = {
                "report_id": str(uuid.uuid4()),
                "report_date": datetime.now().isoformat(),
                "contract": contract_model.to_dict(),
                "result": aggregated_result.to_dict(),
            }

            # 转换为JSON字符串
            json_content = json.dumps(report_data, indent=2, ensure_ascii=False)

            return json_content

        except Exception as e:
            logger.error(f"生成JSON报告出错: {e}")
            error_data = {"error": f"报告生成失败: {e}"}
            return json.dumps(error_data)

    def _generate_severity_chart(self, aggregated_result: AggregatedResult) -> str:
        """
        生成严重性分布图表

        Args:
            aggregated_result: 聚合后的分析结果

        Returns:
            HTML图表内容
        """
        # 获取严重性统计
        severity_counts = aggregated_result.summary.get("severity_counts", {})

        # 创建图表数据
        labels = ["严重", "高危", "中危", "低危", "信息"]
        data = [
            severity_counts.get("critical", 0),
            severity_counts.get("high", 0),
            severity_counts.get("medium", 0),
            severity_counts.get("low", 0),
            severity_counts.get("info", 0),
        ]
        colors = [
            "#AA0000",  # 严重
            "#DD4444",  # 高危
            "#FFAA00",  # 中危
            "#2E97AE",  # 低危
            "#3366CC",  # 信息
        ]

        # 生成Chart.js代码
        chart_id = f"severity-chart-{uuid.uuid4().hex[:8]}"

        chart_html = f"""
        <div class="chart-container">
            <canvas id="{chart_id}"></canvas>
        </div>
        <script>
            document.addEventListener('DOMContentLoaded', function() {{
                var ctx = document.getElementById('{chart_id}').getContext('2d');
                var chart = new Chart(ctx, {{
                    type: 'pie',
                    data: {{
                        labels: {labels},
                        datasets: [{{
                            data: {data},
                            backgroundColor: {colors},
                            borderWidth: 1
                        }}]
                    }},
                    options: {{
                        responsive: true,
                        title: {{
                            display: true,
                            text: '安全问题严重性分布',
                            fontSize: 18
                        }},
                        legend: {{
                            position: 'right'
                        }}
                    }}
                }});
            }});
        </script>
        """

        return chart_html

    def _generate_category_chart(self, aggregated_result: AggregatedResult) -> str:
        """
        生成类别分布图表

        Args:
            aggregated_result: 聚合后的分析结果

        Returns:
            HTML图表内容
        """
        # 获取类别统计
        category_distribution = aggregated_result.statistics.get("category_distribution", {})

        # 创建图表数据
        labels = []
        data = []

        for category, count in category_distribution.items():
            labels.append(category)
            data.append(count)

        # 生成随机颜色
        import random

        colors = []
        for _ in range(len(labels)):
            r = random.randint(50, 200)
            g = random.randint(50, 200)
            b = random.randint(50, 200)
            colors.append(f"rgba({r}, {g}, {b}, 0.8)")

        # 生成Chart.js代码
        chart_id = f"category-chart-{uuid.uuid4().hex[:8]}"

        chart_html = f"""
        <div class="chart-container">
            <canvas id="{chart_id}"></canvas>
        </div>
        <script>
            document.addEventListener('DOMContentLoaded', function() {{
                var ctx = document.getElementById('{chart_id}').getContext('2d');
                var chart = new Chart(ctx, {{
                    type: 'bar',
                    data: {{
                        labels: {json.dumps(labels)},
                        datasets: [{{
                            label: '问题数量',
                            data: {data},
                            backgroundColor: {colors},
                            borderWidth: 1
                        }}]
                    }},
                    options: {{
                        responsive: true,
                        title: {{
                            display: true,
                            text: '安全问题类别分布',
                            fontSize: 18
                        }},
                        scales: {{
                            y: {{
                                beginAtZero: true,
                                ticks: {{
                                    precision: 0
                                }}
                            }}
                        }}
                    }}
                }});
            }});
        </script>
        """

        return chart_html

    def _generate_timeline_chart(self, aggregated_result: AggregatedResult) -> str:
        """
        生成发现时间线图表

        Args:
            aggregated_result: 聚合后的分析结果

        Returns:
            HTML图表内容
        """
        # 暂不实现，因为当前的模型中没有细粒度的时间信息
        # 如果将来有时间戳数据，可以实现此功能

        return "<div class='chart-container'><p>时间线图表暂不可用</p></div>"

    def _markdown_to_html(self, text: str) -> str:
        """
        Markdown转HTML

        Args:
            text: Markdown文本

        Returns:
            HTML文本
        """
        if not text:
            return ""

        # 转换Markdown为HTML
        html = markdown.markdown(
            text,
            extensions=[
                "markdown.extensions.tables",
                "markdown.extensions.fenced_code",
                "markdown.extensions.codehilite",
            ],
        )

        return html

    def _severity_to_color(self, severity: str) -> str:
        """
        严重性转换为颜色

        Args:
            severity: 严重性

        Returns:
            颜色代码
        """
        severity_colors = {
            "critical": "#AA0000",
            "high": "#DD4444",
            "medium": "#FFAA00",
            "low": "#2E97AE",
            "info": "#3366CC",
        }

        return severity_colors.get(severity.lower(), "#888888")

    def _confidence_to_color(self, confidence: str) -> str:
        """
        置信度转换为颜色

        Args:
            confidence: 置信度

        Returns:
            颜色代码
        """
        confidence_colors = {"high": "#44AA44", "medium": "#AAAA44", "low": "#AA7744"}

        return confidence_colors.get(confidence.lower(), "#888888")
