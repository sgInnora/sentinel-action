#!/usr/bin/env python3
"""
PDF报告生成模块

本模块提供将分析结果转换为PDF格式报告的功能。
使用ReportLab库生成专业的PDF文档，支持多语言、图表和多级标题。

作者: Claude
日期: 2025-04-15
"""

import io
import json
import logging
import os
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger("PdfReportGenerator")

try:
    # 尝试导入PDF生成所需的库
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    from reportlab.graphics.charts.legends import Legend
    from reportlab.graphics.charts.piecharts import Pie
    from reportlab.graphics.shapes import Drawing
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm, inch
    from reportlab.platypus import (
        Image,
        ListFlowable,
        ListItem,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    # 导入国际化工具
    from src.i18n import get_translator

    REPORTLAB_AVAILABLE = True
except ImportError as e:
    logger.warning(f"无法导入ReportLab或其他必要库，PDF报告生成功能不可用: {e}")
    REPORTLAB_AVAILABLE = False


class PdfReportGenerator:
    """PDF报告生成器类"""

    def __init__(
        self,
        language: str = "zh-CN",
        custom_styles: Dict = None,
        page_size: str = "A4",
        font_name: str = None,
    ):
        """
        初始化PDF报告生成器

        Args:
            language: 报告语言代码，如zh-CN, en-US
            custom_styles: 自定义样式字典
            page_size: 页面大小，A4或letter
            font_name: 自定义字体名称
        """
        if not REPORTLAB_AVAILABLE:
            raise ImportError(
                "ReportLab库不可用，无法生成PDF报告。请安装必要的依赖: pip install reportlab"
            )

        # 设置语言
        self.language = language
        self.translator = get_translator()
        self._ = self.translator.translate

        # 设置页面大小
        self.page_size = A4 if page_size.upper() == "A4" else letter

        # 初始化样式
        self.styles = getSampleStyleSheet()
        self._setup_styles(font_name, custom_styles)

        # 初始化颜色配置
        self._setup_colors()

        # 初始化计数器
        self.figure_count = 0
        self.table_count = 0

    def _setup_styles(self, font_name: Optional[str], custom_styles: Optional[Dict]) -> None:
        """设置文档样式"""
        # 设置字体
        if font_name:
            base_font = font_name
        else:
            # 根据语言选择默认字体
            if self.language.startswith("zh"):
                base_font = "STSong-Light"  # 中文默认字体
            else:
                base_font = "Helvetica"  # 英文默认字体

        # 创建和修改样式
        self.styles.add(
            ParagraphStyle(
                name="Title",
                fontName=f"{base_font}-Bold" if "-" not in base_font else base_font,
                fontSize=18,
                leading=22,
                alignment=1,  # 居中
                spaceAfter=12,
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="Heading1",
                fontName=f"{base_font}-Bold" if "-" not in base_font else base_font,
                fontSize=16,
                leading=20,
                spaceBefore=12,
                spaceAfter=6,
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="Heading2",
                fontName=f"{base_font}-Bold" if "-" not in base_font else base_font,
                fontSize=14,
                leading=17,
                spaceBefore=10,
                spaceAfter=5,
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="Heading3",
                fontName=f"{base_font}-Bold" if "-" not in base_font else base_font,
                fontSize=12,
                leading=15,
                spaceBefore=8,
                spaceAfter=4,
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="Normal",
                fontName=base_font,
                fontSize=10,
                leading=12,
                spaceBefore=4,
                spaceAfter=4,
            )
        )

        self.styles.add(ParagraphStyle(name="Table", fontName=base_font, fontSize=9, leading=11))

        self.styles.add(
            ParagraphStyle(
                name="TableHeader",
                fontName=f"{base_font}-Bold" if "-" not in base_font else base_font,
                fontSize=9,
                leading=11,
                textColor=colors.white,
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="Caption",
                fontName=base_font,
                fontSize=9,
                leading=11,
                alignment=1,  # 居中
                spaceBefore=2,
                spaceAfter=8,
            )
        )

        self.styles.add(
            ParagraphStyle(
                name="Footer",
                fontName=base_font,
                fontSize=8,
                leading=10,
                alignment=1,  # 居中
            )
        )

        # 应用自定义样式
        if custom_styles:
            for style_name, style_props in custom_styles.items():
                if style_name in self.styles:
                    # 修改现有样式
                    for prop, value in style_props.items():
                        setattr(self.styles[style_name], prop, value)
                else:
                    # 创建新样式
                    base_style = style_props.pop("base", "Normal")
                    new_style = ParagraphStyle(
                        name=style_name, parent=self.styles[base_style], **style_props
                    )
                    self.styles.add(new_style)

    def _setup_colors(self) -> None:
        """设置报告使用的颜色"""
        # 基本颜色
        self.colors = {
            "primary": colors.HexColor("#0066cc"),  # 主色
            "secondary": colors.HexColor("#f5f5f5"),  # 次要色
            "success": colors.HexColor("#009900"),  # 成功色
            "warning": colors.HexColor("#ff9900"),  # 警告色
            "danger": colors.HexColor("#cc0000"),  # 危险色
            "info": colors.HexColor("#0099cc"),  # 信息色
            "text": colors.black,  # 文本色
            "muted": colors.gray,  # 淡色文本
            "light": colors.whitesmoke,  # 浅色背景
            "dark": colors.HexColor("#333333"),  # 深色背景
        }

        # 严重性颜色
        self.severity_colors = {
            "critical": colors.HexColor("#cc0000"),  # 严重
            "high": colors.HexColor("#ff3333"),  # 高危
            "medium": colors.HexColor("#ff9900"),  # 中危
            "low": colors.HexColor("#ffcc00"),  # 低危
            "info": colors.HexColor("#009900"),  # 信息
        }

    def _create_header_footer(self, canvas: Any, doc: Any) -> None:
        """创建页眉和页脚"""
        canvas.saveState()

        # 添加页眉
        canvas.setFont("Helvetica-Bold", 10)
        canvas.setFillColor(self.colors["primary"])
        canvas.drawString(inch, doc.height + doc.topMargin - 0.25 * inch, "Innora Sentinel")

        # 添加日期
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(self.colors["muted"])
        date_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        canvas.drawRightString(
            doc.width + doc.leftMargin - 0.5 * inch,
            doc.height + doc.topMargin - 0.25 * inch,
            date_str,
        )

        # 添加分隔线
        canvas.setStrokeColor(self.colors["light"])
        canvas.setLineWidth(0.5)
        canvas.line(
            doc.leftMargin,
            doc.height + doc.topMargin - 0.3 * inch,
            doc.width + doc.leftMargin,
            doc.height + doc.topMargin - 0.3 * inch,
        )

        # 添加页脚
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(self.colors["muted"])
        page_text = f"{self._('Page')} {doc.page} / {self._('Total')} {doc.page}"
        canvas.drawCentredString(doc.width / 2.0 + doc.leftMargin, 0.5 * inch, page_text)

        footer_text = f"{self._('Generated by')} Innora Sentinel"
        canvas.drawCentredString(doc.width / 2.0 + doc.leftMargin, 0.25 * inch, footer_text)

        canvas.restoreState()

    def _create_pie_chart(
        self, data: Dict[str, int], title: str, width: int = 500, height: int = 200
    ) -> Drawing:
        """
        创建饼图

        Args:
            data: 数据字典，键为标签，值为数量
            title: 图表标题
            width: 图表宽度
            height: 图表高度

        Returns:
            Drawing对象
        """
        self.figure_count += 1

        drawing = Drawing(width, height)

        # 创建饼图
        pie = Pie()
        pie.x = 150
        pie.y = height / 2 - 25
        pie.width = 150
        pie.height = 150

        # 设置数据
        pie.data = list(data.values())
        pie.labels = [f"{k} ({v})" for k, v in data.items()]

        # 设置颜色
        if len(data) <= 5 and all(k.lower() in self.severity_colors for k in data.keys()):
            # 使用严重性颜色
            pie.slices.strokeWidth = 0.5
            for i, key in enumerate(data.keys()):
                pie.slices[i].fillColor = self.severity_colors.get(key.lower(), colors.blue)
        else:
            # 使用默认颜色
            standard_colors = [
                colors.blue,
                colors.red,
                colors.green,
                colors.orange,
                colors.purple,
                colors.cyan,
                colors.pink,
                colors.yellow,
            ]

            for i in range(len(data)):
                pie.slices[i].fillColor = standard_colors[i % len(standard_colors)]

        # 添加图例
        legend = Legend()
        legend.x = 330
        legend.y = height / 2
        legend.alignment = "right"
        legend.columnMaximum = 8
        legend.colorNamePairs = [
            (pie.slices[i].fillColor, pie.labels[i]) for i in range(len(pie.data))
        ]

        # 添加到绘图
        drawing.add(pie)
        drawing.add(legend)

        return drawing

    def _create_bar_chart(
        self, data: Dict[str, int], title: str, width: int = 500, height: int = 250, limit: int = 10
    ) -> Drawing:
        """
        创建条形图

        Args:
            data: 数据字典，键为标签，值为数量
            title: 图表标题
            width: 图表宽度
            height: 图表高度
            limit: 最多显示的条目数

        Returns:
            Drawing对象
        """
        self.figure_count += 1

        # 如果数据项过多，取前limit个
        if len(data) > limit:
            # 按值排序并取前limit个
            sorted_data = sorted(data.items(), key=lambda x: x[1], reverse=True)[:limit]
            data = dict(sorted_data)

        drawing = Drawing(width, height)

        # 创建条形图
        chart = VerticalBarChart()
        chart.x = 50
        chart.y = 50
        chart.height = height - 75
        chart.width = width - 100

        # 设置数据
        chart.data = [list(data.values())]
        chart.categoryAxis.categoryNames = list(data.keys())

        # 设置样式
        chart.bars[0].fillColor = self.colors["primary"]
        chart.bars[0].strokeColor = self.colors["primary"]
        chart.bars[0].strokeWidth = 0

        # 坐标轴设置
        chart.valueAxis.valueMin = 0
        max_value = max(data.values()) if data else 0
        chart.valueAxis.valueMax = max_value * 1.1  # 留出10%的空间
        chart.valueAxis.valueStep = max(1, max_value // 5)

        # 坐标轴样式
        chart.categoryAxis.labels.boxAnchor = "ne"
        chart.categoryAxis.labels.dx = -8
        chart.categoryAxis.labels.dy = -2
        chart.categoryAxis.labels.angle = 30
        chart.categoryAxis.labels.fontName = "Helvetica"
        chart.categoryAxis.labels.fontSize = 8

        drawing.add(chart)

        return drawing

    def _create_table(
        self, data: List[List[Any]], headers: List[str], title: str, colWidths: List[float] = None
    ) -> Tuple[Table, Paragraph]:
        """
        创建表格

        Args:
            data: 表格数据，行列嵌套的列表
            headers: 表头列表
            title: 表格标题
            colWidths: 列宽列表

        Returns:
            表格和标题段落对的元组
        """
        self.table_count += 1

        # 处理表头
        header_row = [Paragraph(h, self.styles["TableHeader"]) for h in headers]

        # 处理表格数据
        table_data = [header_row]
        for row in data:
            formatted_row = []
            for cell in row:
                if isinstance(cell, str):
                    formatted_row.append(Paragraph(cell, self.styles["Table"]))
                else:
                    formatted_row.append(cell)
            table_data.append(formatted_row)

        # 创建表格
        if colWidths is None:
            table = Table(table_data)
        else:
            table = Table(table_data, colWidths=colWidths)

        # 设置表格样式
        table_style = TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), self.colors["primary"]),  # 表头背景色
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),  # 表头文字颜色
                ("ALIGN", (0, 0), (-1, 0), "CENTER"),  # 表头居中
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),  # 表头字体
                ("FONTSIZE", (0, 0), (-1, 0), 9),  # 表头字号
                ("BOTTOMPADDING", (0, 0), (-1, 0), 5),  # 表头底部间距
                ("TOPPADDING", (0, 0), (-1, 0), 5),  # 表头顶部间距
                ("BACKGROUND", (0, 1), (-1, -1), colors.white),  # 表格主体背景色
                ("TEXTCOLOR", (0, 1), (-1, -1), colors.black),  # 表格主体文字颜色
                ("ALIGN", (0, 1), (-1, -1), "LEFT"),  # 表格主体左对齐
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),  # 表格主体字体
                ("FONTSIZE", (0, 1), (-1, -1), 9),  # 表格主体字号
                ("BOTTOMPADDING", (0, 1), (-1, -1), 3),  # 表格主体底部间距
                ("TOPPADDING", (0, 1), (-1, -1), 3),  # 表格主体顶部间距
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),  # 表格边框
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),  # 垂直居中
                # 交替行背景色
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f2f2")]),
            ]
        )

        # 应用样式
        table.setStyle(table_style)

        # 创建表格标题
        caption = Paragraph(
            f"{self._('Table')} {self.table_count}: {title}", self.styles["Caption"]
        )

        return table, caption

    def generate_vulnerability_report(self, data: Dict[str, Any], output_path: str) -> str:
        """
        生成漏洞分析报告

        Args:
            data: 分析结果数据
            output_path: 输出文件路径

        Returns:
            生成的PDF文件路径
        """
        # 创建文档
        doc = SimpleDocTemplate(
            output_path,
            pagesize=self.page_size,
            leftMargin=inch,
            rightMargin=inch,
            topMargin=inch,
            bottomMargin=inch,
        )

        # 存储报告元素
        elements = []

        # 添加标题
        title = f"{self._('Security Analysis Report')}"
        project_name = data.get("project_name", "")
        if project_name:
            title = f"{project_name} - {title}"
        elements.append(Paragraph(title, self.styles["Title"]))
        elements.append(Spacer(1, 0.25 * inch))

        # 添加摘要信息
        summary_data = [
            [self._("Scan Date"), datetime.now().strftime("%Y-%m-%d %H:%M")],
            [self._("Project"), data.get("project_name", "N/A")],
            [self._("Analysis Duration"), f"{data.get('duration', 0):.2f} {self._('seconds')}"],
        ]

        # 添加漏洞摘要信息
        vulnerabilities = data.get("vulnerabilities", [])

        # 按严重性统计漏洞
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "medium").capitalize()
            if severity in severity_counts:
                severity_counts[severity] += 1

        # 添加漏洞统计到摘要
        summary_data.append([self._("Total Vulnerabilities"), str(len(vulnerabilities))])
        for severity, count in severity_counts.items():
            if count > 0:
                summary_data.append([f"{self._(severity)} {self._('Vulnerabilities')}", str(count)])

        # 添加摘要
        elements.append(Paragraph(self._("Analysis Summary"), self.styles["Heading1"]))
        summary_table, _ = self._create_table(
            summary_data, [self._("Attribute"), self._("Value")], "", [2 * inch, 4 * inch]
        )
        elements.append(summary_table)
        elements.append(Spacer(1, 0.25 * inch))

        # 添加漏洞严重性分布图
        if vulnerabilities:
            elements.append(
                Paragraph(self._("Vulnerability Severity Distribution"), self.styles["Heading2"])
            )
            elements.append(Spacer(1, 0.1 * inch))

            # 创建饼图数据
            pie_data = {k: v for k, v in severity_counts.items() if v > 0}
            if pie_data:
                chart = self._create_pie_chart(pie_data, "")
                elements.append(chart)

                # 添加图表标题
                caption = Paragraph(
                    f"{self._('Figure')} {self.figure_count}: {self._('Vulnerability Severity Distribution')}",
                    self.styles["Caption"],
                )
                elements.append(caption)
                elements.append(Spacer(1, 0.25 * inch))

        # 添加漏洞类型分布
        if vulnerabilities:
            elements.append(
                Paragraph(self._("Vulnerability Type Distribution"), self.styles["Heading2"])
            )
            elements.append(Spacer(1, 0.1 * inch))

            # 按类型统计漏洞
            type_counts = {}
            for vuln in vulnerabilities:
                vuln_type = vuln.get("type", "Unknown")
                if vuln_type not in type_counts:
                    type_counts[vuln_type] = 0
                type_counts[vuln_type] += 1

            # 创建条形图
            if type_counts:
                chart = self._create_bar_chart(type_counts, "")
                elements.append(chart)

                # 添加图表标题
                caption = Paragraph(
                    f"{self._('Figure')} {self.figure_count}: {self._('Vulnerability Type Distribution')}",
                    self.styles["Caption"],
                )
                elements.append(caption)
                elements.append(Spacer(1, 0.25 * inch))

        # 添加详细漏洞列表
        if vulnerabilities:
            elements.append(PageBreak())
            elements.append(
                Paragraph(self._("Detailed Vulnerability List"), self.styles["Heading1"])
            )
            elements.append(Spacer(1, 0.1 * inch))

            # 按严重性排序漏洞
            severity_order = {
                "critical": 0,
                "high": 1,
                "medium": 2,
                "low": 3,
                "info": 4,
                "unknown": 5,
            }
            sorted_vulnerabilities = sorted(
                vulnerabilities,
                key=lambda v: severity_order.get(v.get("severity", "unknown").lower(), 999),
            )

            # 添加每个漏洞的详细信息
            for i, vuln in enumerate(sorted_vulnerabilities, 1):
                vuln_type = vuln.get("type", "Unknown")
                severity = vuln.get("severity", "medium").lower()
                component = vuln.get("component", "")
                description = vuln.get("description", "")
                impact = vuln.get("impact", "")
                recommendation = vuln.get("recommendation", "")

                # 添加漏洞标题
                severity_text = self._(severity.capitalize())
                title = f"{i}. [{severity_text}] {vuln_type}"
                if component:
                    title += f" - {component}"

                elements.append(Paragraph(title, self.styles["Heading2"]))

                # 添加描述
                if description:
                    elements.append(Paragraph(self._("Description"), self.styles["Heading3"]))
                    elements.append(Paragraph(description, self.styles["Normal"]))
                    elements.append(Spacer(1, 0.1 * inch))

                # 添加影响
                if impact:
                    elements.append(Paragraph(self._("Impact"), self.styles["Heading3"]))
                    elements.append(Paragraph(impact, self.styles["Normal"]))
                    elements.append(Spacer(1, 0.1 * inch))

                # 添加建议
                if recommendation:
                    elements.append(Paragraph(self._("Recommendation"), self.styles["Heading3"]))
                    elements.append(Paragraph(recommendation, self.styles["Normal"]))
                    elements.append(Spacer(1, 0.1 * inch))

                # 添加位置信息
                location = vuln.get("location", {})
                if location:
                    elements.append(Paragraph(self._("Location"), self.styles["Heading3"]))

                    # 格式化位置信息
                    location_text = ""
                    for key, value in location.items():
                        location_text += f"<b>{key}:</b> {value}<br/>"

                    elements.append(Paragraph(location_text, self.styles["Normal"]))
                    elements.append(Spacer(1, 0.1 * inch))

                # 如果不是最后一个漏洞，添加分隔线
                if i < len(sorted_vulnerabilities):
                    elements.append(Spacer(1, 0.1 * inch))
                    elements.append(Paragraph("_" * 80, self.styles["Normal"]))
                    elements.append(Spacer(1, 0.1 * inch))

        # 生成PDF
        doc.build(
            elements,
            onFirstPage=self._create_header_footer,
            onLaterPages=self._create_header_footer,
        )

        logger.info(f"PDF报告已生成: {output_path}")
        return output_path

    def generate_batch_analysis_report(self, summary_data: Dict[str, Any], output_path: str) -> str:
        """
        生成批量分析摘要报告

        Args:
            summary_data: 摘要数据
            output_path: 输出文件路径

        Returns:
            生成的PDF文件路径
        """
        # 创建文档
        doc = SimpleDocTemplate(
            output_path,
            pagesize=self.page_size,
            leftMargin=inch,
            rightMargin=inch,
            topMargin=inch,
            bottomMargin=inch,
        )

        # 存储报告元素
        elements = []

        # 添加标题
        elements.append(Paragraph(self._("APK Batch Analysis Report"), self.styles["Title"]))
        elements.append(Spacer(1, 0.25 * inch))

        # 添加摘要信息
        timestamp = summary_data.get(
            "timestamp_readable", datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        duration = summary_data.get("duration", 0)
        total = summary_data.get("total_analyzed", 0)
        successful = summary_data.get("successful", 0)
        failed = summary_data.get("failed", 0)
        total_vulnerabilities = summary_data.get("total_vulnerabilities", 0)

        # 获取缓存统计
        cache_stats = summary_data.get("cached", {})
        total_cached = cache_stats.get("total", 0)
        incremental_cached = cache_stats.get("incremental", 0)
        basic_cached = cache_stats.get("basic", 0)
        cache_percentage = cache_stats.get("percentage", 0)

        # 添加摘要
        elements.append(Paragraph(self._("Analysis Summary"), self.styles["Heading1"]))

        summary_data = [
            [self._("Scan Date"), timestamp],
            [self._("Total APKs"), str(total)],
            [self._("Successful Analysis"), str(successful)],
            [self._("Failed Analysis"), str(failed)],
            [self._("Total Vulnerabilities"), str(total_vulnerabilities)],
            [self._("Analysis Duration"), f"{duration:.2f} {self._('seconds')}"],
            [self._("Cache Hit Rate"), f"{cache_percentage:.1f}%"],
        ]

        summary_table, _ = self._create_table(
            summary_data, [self._("Attribute"), self._("Value")], "", [2.5 * inch, 3.5 * inch]
        )
        elements.append(summary_table)
        elements.append(Spacer(1, 0.25 * inch))

        # 添加缓存统计图表
        if total_cached > 0:
            elements.append(Paragraph(self._("Cache Statistics"), self.styles["Heading2"]))
            elements.append(Spacer(1, 0.1 * inch))

            # 创建饼图数据
            pie_data = {
                self._("Incremental Cache"): incremental_cached,
                self._("Basic Cache"): basic_cached,
                self._("No Cache"): successful - total_cached,
            }

            # 只保留非零值
            pie_data = {k: v for k, v in pie_data.items() if v > 0}

            if pie_data:
                chart = self._create_pie_chart(pie_data, "")
                elements.append(chart)

                # 添加图表标题
                caption = Paragraph(
                    f"{self._('Figure')} {self.figure_count}: {self._('Cache Usage Distribution')}",
                    self.styles["Caption"],
                )
                elements.append(caption)
                elements.append(Spacer(1, 0.25 * inch))

        # 添加漏洞严重性分布
        if total_vulnerabilities > 0:
            elements.append(
                Paragraph(self._("Vulnerability Severity Distribution"), self.styles["Heading2"])
            )
            elements.append(Spacer(1, 0.1 * inch))

            # 获取漏洞统计
            vuln_by_severity = summary_data.get("vulnerability_summary", {}).get("by_severity", {})

            # 创建饼图数据
            pie_data = {
                self._("Critical"): vuln_by_severity.get("critical", 0),
                self._("High"): vuln_by_severity.get("high", 0),
                self._("Medium"): vuln_by_severity.get("medium", 0),
                self._("Low"): vuln_by_severity.get("low", 0),
                self._("Info"): vuln_by_severity.get("info", 0),
            }

            # 只保留非零值
            pie_data = {k: v for k, v in pie_data.items() if v > 0}

            if pie_data:
                chart = self._create_pie_chart(pie_data, "")
                elements.append(chart)

                # 添加图表标题
                caption = Paragraph(
                    f"{self._('Figure')} {self.figure_count}: {self._('Vulnerability Severity Distribution')}",
                    self.styles["Caption"],
                )
                elements.append(caption)
                elements.append(Spacer(1, 0.25 * inch))

        # 添加漏洞类型分布
        if total_vulnerabilities > 0:
            elements.append(
                Paragraph(self._("Vulnerability Type Distribution"), self.styles["Heading2"])
            )
            elements.append(Spacer(1, 0.1 * inch))

            # 获取漏洞类型统计
            vuln_by_type = summary_data.get("vulnerability_summary", {}).get("by_type", {})

            # 只保留非零值
            vuln_by_type = {k: v for k, v in vuln_by_type.items() if v > 0}

            if vuln_by_type:
                chart = self._create_bar_chart(vuln_by_type, "", limit=15)
                elements.append(chart)

                # 添加图表标题
                caption = Paragraph(
                    f"{self._('Figure')} {self.figure_count}: {self._('Vulnerability Type Distribution')}",
                    self.styles["Caption"],
                )
                elements.append(caption)
                elements.append(Spacer(1, 0.25 * inch))

        # 添加成功分析的APK列表
        if successful > 0:
            elements.append(PageBreak())
            elements.append(
                Paragraph(self._("Successfully Analyzed APKs"), self.styles["Heading1"])
            )
            elements.append(Spacer(1, 0.1 * inch))

            # 获取结果
            results = summary_data.get("results", [])
            successful_apks = [r for r in results if r.get("status") == "completed"]

            # 创建表格数据
            table_data = []
            for i, apk in enumerate(successful_apks, 1):
                apk_name = apk.get("apk", "")
                vuln_count = apk.get("vulnerabilities_count", 0)
                duration = apk.get("duration", 0)
                from_cache = self._("Yes") if apk.get("from_cache", False) else self._("No")
                cache_type = apk.get("cache_type", self._("None"))

                # 添加表格行
                table_data.append(
                    [str(i), apk_name, str(vuln_count), f"{duration:.2f}s", from_cache, cache_type]
                )

            # 创建表格
            if table_data:
                table, caption = self._create_table(
                    table_data,
                    [
                        "#",
                        self._("APK Name"),
                        self._("Vulnerabilities"),
                        self._("Duration"),
                        self._("Cached"),
                        self._("Cache Type"),
                    ],
                    self._("Successfully Analyzed APKs"),
                    [0.3 * inch, 2.5 * inch, 0.8 * inch, 0.8 * inch, 0.7 * inch, 1.0 * inch],
                )
                elements.append(table)
                elements.append(caption)
                elements.append(Spacer(1, 0.25 * inch))

        # 添加分析失败的APK列表
        if failed > 0:
            elements.append(Paragraph(self._("Failed Analysis APKs"), self.styles["Heading1"]))
            elements.append(Spacer(1, 0.1 * inch))

            # 获取结果
            results = summary_data.get("results", [])
            failed_apks = [r for r in results if r.get("status") != "completed"]

            # 创建表格数据
            table_data = []
            for i, apk in enumerate(failed_apks, 1):
                apk_name = apk.get("apk", "")
                error = apk.get("error", "")

                # 添加表格行
                table_data.append([str(i), apk_name, error])

            # 创建表格
            if table_data:
                table, caption = self._create_table(
                    table_data,
                    ["#", self._("APK Name"), self._("Error Information")],
                    self._("Failed Analysis APKs"),
                    [0.3 * inch, 2.0 * inch, 3.7 * inch],
                )
                elements.append(table)
                elements.append(caption)
                elements.append(Spacer(1, 0.25 * inch))

        # 生成PDF
        doc.build(
            elements,
            onFirstPage=self._create_header_footer,
            onLaterPages=self._create_header_footer,
        )

        logger.info(f"PDF报告已生成: {output_path}")
        return output_path


def generate_vulnerability_pdf(
    data: Dict[str, Any], output_path: str, language: str = "zh-CN"
) -> str:
    """
    生成漏洞分析PDF报告

    Args:
        data: 分析结果数据
        output_path: 输出文件路径
        language: 报告语言代码

    Returns:
        生成的PDF文件路径
    """
    if not REPORTLAB_AVAILABLE:
        logger.error("ReportLab库不可用，无法生成PDF报告")
        raise ImportError(
            "ReportLab库不可用，无法生成PDF报告。请安装必要的依赖: pip install reportlab"
        )

    # 创建报告生成器
    generator = PdfReportGenerator(language=language)

    # 生成报告
    return generator.generate_vulnerability_report(data, output_path)


def generate_batch_analysis_pdf(
    summary_data: Dict[str, Any], output_path: str, language: str = "zh-CN"
) -> str:
    """
    生成批量分析PDF报告

    Args:
        summary_data: 摘要数据
        output_path: 输出文件路径
        language: 报告语言代码

    Returns:
        生成的PDF文件路径
    """
    if not REPORTLAB_AVAILABLE:
        logger.error("ReportLab库不可用，无法生成PDF报告")
        raise ImportError(
            "ReportLab库不可用，无法生成PDF报告。请安装必要的依赖: pip install reportlab"
        )

    # 创建报告生成器
    generator = PdfReportGenerator(language=language)

    # 生成报告
    return generator.generate_batch_analysis_report(summary_data, output_path)


def convert_html_to_pdf(html_path: str, output_path: str) -> str:
    """
    将HTML报告转换为PDF格式

    Args:
        html_path: HTML文件路径
        output_path: 输出PDF文件路径

    Returns:
        生成的PDF文件路径

    Note:
        此功能需要安装weasyprint库: pip install weasyprint
    """
    try:
        from weasyprint import HTML

        # 转换HTML到PDF
        HTML(html_path).write_pdf(output_path)

        logger.info(f"PDF报告已从HTML生成: {output_path}")
        return output_path
    except ImportError:
        logger.error("weasyprint库不可用，无法将HTML转换为PDF")
        raise ImportError(
            "weasyprint库不可用，无法将HTML转换为PDF。请安装必要的依赖: pip install weasyprint"
        )
