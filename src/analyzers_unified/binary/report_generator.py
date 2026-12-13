#!/usr/bin/env python3
"""
二进制分析报告生成器

提供多种格式的分析报告生成功能，包括HTML、JSON、Markdown和PDF等，并支持自定义模板。
支持生成精简版(摘要)和完整版报告。
"""

import base64
import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, Optional, Tuple, Union


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("report_generator")

# 预定义报告类型
REPORT_TYPE_FULL = "full"  # 完整版报告
REPORT_TYPE_SUMMARY = "summary"  # 精华版报告

# 预定义报告格式
REPORT_FORMAT_HTML = "html"
REPORT_FORMAT_JSON = "json"
REPORT_FORMAT_MARKDOWN = "md"
REPORT_FORMAT_PDF = "pdf"

# HTML报告模板 - 完整版
HTML_TEMPLATE_FULL = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>二进制分析报告: {filename}</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 0;
            color: #333;
            background-color: #f8f9fa;
        }
        .container {
            width: 90%;
            max-width: 1200px;
            margin: 20px auto;
            background-color: #fff;
            padding: 20px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
            border-radius: 5px;
        }
        header {
            border-bottom: 1px solid #eee;
            padding-bottom: 10px;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .logo {
            max-width: 150px;
            max-height: 80px;
        }
        .header-text {
            flex: 1;
            padding-left: 20px;
        }
        h1, h2, h3, h4 {
            color: #2c3e50;
        }
        .report-meta {
            background-color: #f8f9fa;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        .file-info {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            margin-bottom: 20px;
        }
        .file-details {
            background-color: #f8f9fa;
            padding: 15px;
            border-radius: 5px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 15px;
        }
        table, th, td {
            border: 1px solid #ddd;
        }
        th, td {
            padding: 10px;
            text-align: left;
        }
        th {
            background-color: #f2f2f2;
        }
        .issue {
            margin-bottom: 15px;
            padding: 10px;
            border-radius: 5px;
            background-color: #f8f9fa;
        }
        .critical {
            border-left: 5px solid #dc3545;
        }
        .high {
            border-left: 5px solid #fd7e14;
        }
        .medium {
            border-left: 5px solid #ffc107;
        }
        .low {
            border-left: 5px solid #17a2b8;
        }
        .info {
            border-left: 5px solid #6c757d;
        }
        .badge {
            display: inline-block;
            padding: 3px 7px;
            border-radius: 3px;
            font-size: 12px;
            font-weight: bold;
            color: white;
            margin-right: 5px;
        }
        .badge-critical { background-color: #dc3545; }
        .badge-high { background-color: #fd7e14; }
        .badge-medium { background-color: #ffc107; color: #333; }
        .badge-low { background-color: #17a2b8; }
        .badge-info { background-color: #6c757d; }
        .summary {
            background-color: #e9ecef;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        .plugin-details {
            margin-top: 20px;
        }
        .footer {
            margin-top: 30px;
            padding-top: 10px;
            border-top: 1px solid #eee;
            font-size: 12px;
            color: #6c757d;
            text-align: center;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            {logo_img}
            <div class="header-text">
                <h1>二进制分析报告 (完整版)</h1>
                <div class="report-meta">
                    <p><strong>文件名:</strong> {filename}</p>
                    <p><strong>分析时间:</strong> {timestamp}</p>
                </div>
            </div>
        </header>

        <section id="report-summary" class="summary">
            <h2>报告摘要</h2>
            <p><strong>综合风险评估:</strong> {risk_level}</p>
            <p><strong>主要发现:</strong> 分析发现{critical_count}个严重问题，{high_count}个高危问题，{medium_count}个中危问题。</p>
            <p><strong>建议:</strong> {recommendations}</p>
        </section>

        <section id="file-summary">
            <h2>文件信息</h2>
            <div class="file-info">
                <div class="file-details">
                    <table>
                        <tr><th>属性</th><th>值</th></tr>
                        <tr><td>文件名</td><td>{filename}</td></tr>
                        <tr><td>文件大小</td><td>{filesize}</td></tr>
                        <tr><td>MD5</td><td>{md5}</td></tr>
                        <tr><td>SHA1</td><td>{sha1}</td></tr>
                        <tr><td>SHA256</td><td>{sha256}</td></tr>
                        <tr><td>文件类型</td><td>{filetype}</td></tr>
                        <tr><td>最后修改时间</td><td>{last_modified}</td></tr>
                    </table>
                </div>
                <div class="file-details">
                    <h3>分析摘要</h3>
                    <p><strong>使用的插件:</strong> {plugin_count}</p>
                    <p><strong>发现的问题:</strong> {issue_count}</p>
                    <p><strong>严重问题:</strong> {critical_count}</p>
                    <p><strong>高危问题:</strong> {high_count}</p>
                    <p><strong>中危问题:</strong> {medium_count}</p>
                    <p><strong>低危问题:</strong> {low_count}</p>
                    <p><strong>信息问题:</strong> {info_count}</p>
                </div>
            </div>
        </section>

        <section id="analysis-results">
            <h2>详细分析结果</h2>
            {analysis_results}
        </section>

        <div class="footer">
            <p>生成时间: {timestamp} | Rever二进制分析工具</p>
        </div>
    </div>
</body>
</html>
"""

# HTML报告模板 - 精华版
HTML_TEMPLATE_SUMMARY = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>二进制分析报告摘要: {filename}</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 0;
            color: #333;
            background-color: #f8f9fa;
        }
        .container {
            width: 90%;
            max-width: 1000px;
            margin: 20px auto;
            background-color: #fff;
            padding: 20px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
            border-radius: 5px;
        }
        header {
            border-bottom: 1px solid #eee;
            padding-bottom: 10px;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .logo {
            max-width: 150px;
            max-height: 80px;
        }
        .header-text {
            flex: 1;
            padding-left: 20px;
        }
        h1, h2, h3, h4 {
            color: #2c3e50;
        }
        .report-meta {
            background-color: #f8f9fa;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        .summary-box {
            background-color: #e9ecef;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            border-left: 5px solid #4CAF50;
        }
        .file-info {
            margin-bottom: 20px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 15px;
        }
        table, th, td {
            border: 1px solid #ddd;
        }
        th, td {
            padding: 10px;
            text-align: left;
        }
        th {
            background-color: #f2f2f2;
        }
        .key-findings {
            margin-bottom: 20px;
        }
        .issue {
            margin-bottom: 10px;
            padding: 10px;
            border-radius: 5px;
            background-color: #f8f9fa;
        }
        .critical {
            border-left: 5px solid #dc3545;
        }
        .high {
            border-left: 5px solid #fd7e14;
        }
        .badge {
            display: inline-block;
            padding: 3px 7px;
            border-radius: 3px;
            font-size: 12px;
            font-weight: bold;
            color: white;
            margin-right: 5px;
        }
        .badge-critical { background-color: #dc3545; }
        .badge-high { background-color: #fd7e14; }
        .badge-medium { background-color: #ffc107; color: #333; }
        .recommendations {
            background-color: #e2f0d9;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            border-left: 5px solid #4CAF50;
        }
        .footer {
            margin-top: 30px;
            padding-top: 10px;
            border-top: 1px solid #eee;
            font-size: 12px;
            color: #6c757d;
            text-align: center;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            {logo_img}
            <div class="header-text">
                <h1>二进制分析报告摘要</h1>
                <div class="report-meta">
                    <p><strong>文件名:</strong> {filename}</p>
                    <p><strong>分析时间:</strong> {timestamp}</p>
                </div>
            </div>
        </header>

        <section class="summary-box">
            <h2>分析摘要</h2>
            <p><strong>综合风险评估:</strong> {risk_level}</p>
            <p><strong>主要发现:</strong> 分析发现{critical_count}个严重问题，{high_count}个高危问题，{medium_count}个中危问题。</p>
        </section>

        <section class="file-info">
            <h2>文件信息</h2>
            <table>
                <tr><th>文件名</th><td>{filename}</td></tr>
                <tr><th>文件大小</th><td>{filesize}</td></tr>
                <tr><th>MD5</th><td>{md5}</td></tr>
                <tr><th>SHA256</th><td>{sha256}</td></tr>
                <tr><th>文件类型</th><td>{filetype}</td></tr>
            </table>
        </section>

        <section class="key-findings">
            <h2>关键发现</h2>
            {key_findings}
        </section>

        <section class="recommendations">
            <h2>安全建议</h2>
            <p>{recommendations}</p>
        </section>

        <div class="footer">
            <p>生成时间: {timestamp} | Rever二进制分析工具</p>
            <p><small>此报告为摘要版本，详细技术信息请参阅完整报告</small></p>
        </div>
    </div>
</body>
</html>
"""

# Markdown报告模板 - 完整版
MARKDOWN_TEMPLATE_FULL = """# 二进制分析报告 (完整版)

## 基本信息

- **文件名**: {filename}
- **分析时间**: {timestamp}
- **文件大小**: {filesize}
- **MD5**: {md5}
- **SHA1**: {sha1}
- **SHA256**: {sha256}
- **文件类型**: {filetype}
- **最后修改时间**: {last_modified}

## 报告摘要

- **综合风险评估**: {risk_level}
- **主要发现**: 分析发现{critical_count}个严重问题，{high_count}个高危问题，{medium_count}个中危问题。
- **安全建议**: {recommendations}

## 分析统计

- **使用的插件**: {plugin_count}
- **发现的问题**: {issue_count}
  - 严重问题: {critical_count}
  - 高危问题: {high_count}
  - 中危问题: {medium_count}
  - 低危问题: {low_count}
  - 信息问题: {info_count}

## 详细分析结果

{analysis_results_md}

---
*生成时间: {timestamp} | Rever二进制分析工具*
"""

# Markdown报告模板 - 精华版
MARKDOWN_TEMPLATE_SUMMARY = """# 二进制分析报告摘要

## 基本信息

- **文件名**: {filename}
- **分析时间**: {timestamp}
- **文件大小**: {filesize}
- **MD5**: {md5}
- **SHA256**: {sha256}
- **文件类型**: {filetype}

## 分析摘要

- **综合风险评估**: {risk_level}
- **主要发现**: 分析发现{critical_count}个严重问题，{high_count}个高危问题，{medium_count}个中危问题。

## 关键发现

{key_findings_md}

## 安全建议

{recommendations}

---
*生成时间: {timestamp} | Rever二进制分析工具*
*此报告为摘要版本，详细技术信息请参阅完整报告*
"""


def generate_report(
    analysis_results: Dict[str, Any],
    output_file: Optional[str] = None,
    report_format: str = REPORT_FORMAT_HTML,
    report_type: str = REPORT_TYPE_FULL,
    template: Optional[str] = None,
    logo_path: Optional[str] = None,
) -> Optional[str]:
    """生成二进制分析报告

    Args:
        analysis_results: 分析结果
        output_file: 输出文件路径，如果为None则返回报告内容
        report_format: 报告格式，支持"html", "json", "md", "pdf"
        report_type: 报告类型，"full"为完整版，"summary"为精华版摘要
        template: 自定义模板路径，如果为None则使用默认模板
        logo_path: 报告Logo路径，如果为None则不显示Logo

    Returns:
        如果output_file为None，则返回报告内容，否则写入文件并返回None
    """
    try:
        # 生成相应格式的报告
        if report_format.lower() == REPORT_FORMAT_JSON:
            # JSON格式不区分完整版和精华版，直接生成JSON
            report_content = json.dumps(analysis_results, ensure_ascii=False, indent=2)
        elif report_format.lower() == REPORT_FORMAT_HTML:
            # 生成HTML报告
            report_content = _generate_html_report(
                analysis_results, template, report_type, logo_path
            )
        elif report_format.lower() == REPORT_FORMAT_MARKDOWN:
            # 生成Markdown报告
            report_content = _generate_markdown_report(analysis_results, template, report_type)
        elif report_format.lower() == REPORT_FORMAT_PDF:
            # 先生成HTML，然后转换为PDF
            html_content = _generate_html_report(analysis_results, template, report_type, logo_path)
            report_content = _convert_html_to_pdf(
                html_content, output_file if output_file else "report.pdf"
            )
        else:
            logger.error(f"不支持的报告格式: {report_format}")
            return None

        if output_file:
            # 写入文件
            if report_format.lower() == REPORT_FORMAT_PDF:
                # PDF已在转换函数中写入文件
                return None
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(report_content)
            logger.info(f"报告已保存到: {output_file}")
            return None
        # 返回报告内容
        return report_content

    except Exception as e:
        logger.error(f"生成报告时出错: {e!s}")
        import traceback

        logger.debug(traceback.format_exc())
        return None


def _generate_html_report(
    analysis_results: Dict[str, Any],
    template: Optional[str] = None,
    report_type: str = REPORT_TYPE_FULL,
    logo_path: Optional[str] = None,
) -> str:
    """生成HTML报告

    Args:
        analysis_results: 分析结果
        template: HTML模板路径，如果为None则使用默认模板
        report_type: 报告类型，"full"为完整版，"summary"为精华版
        logo_path: Logo文件路径

    Returns:
        HTML报告内容
    """
    # 使用自定义模板或默认模板
    html_template = ""
    if template and os.path.exists(template):
        with open(template, encoding="utf-8") as f:
            html_template = f.read()
    else:
        if report_type == REPORT_TYPE_SUMMARY:
            html_template = HTML_TEMPLATE_SUMMARY
        else:
            html_template = HTML_TEMPLATE_FULL

    # 提取文件信息
    file_info = analysis_results.get("file_info", {})
    filename = file_info.get("filename", "未知文件")
    filesize = _format_file_size(file_info.get("file_size", 0))
    md5 = file_info.get("md5", "未计算")
    sha1 = file_info.get("sha1", "未计算")
    sha256 = file_info.get("sha256", "未计算")
    last_modified = file_info.get("last_modified", "未知")

    # 文件类型
    filetype = _determine_file_type(filename)

    # 提取分析结果
    plugin_results = analysis_results.get("analysis_results", {})

    # 统计问题数量和生成风险级别
    issue_count, critical_count, high_count, medium_count, low_count, info_count = _count_issues(
        plugin_results
    )
    risk_level, recommendations = _generate_risk_assessment(
        critical_count, high_count, medium_count
    )

    # 添加Logo
    logo_img = ""
    if logo_path and os.path.exists(logo_path):
        try:
            # 读取logo文件并转换为base64
            with open(logo_path, "rb") as f:
                logo_data = f.read()
                logo_b64 = base64.b64encode(logo_data).decode("utf-8")

                # 确定文件类型
                logo_ext = os.path.splitext(logo_path)[1].lower()
                if logo_ext == ".png":
                    mime_type = "image/png"
                elif logo_ext in [".jpg", ".jpeg"]:
                    mime_type = "image/jpeg"
                elif logo_ext == ".svg":
                    mime_type = "image/svg+xml"
                else:
                    mime_type = "image/png"  # 默认

                logo_img = f'<img src="data:{mime_type};base64,{logo_b64}" class="logo" alt="Logo">'
        except Exception as e:
            logger.warning(f"加载Logo时出错: {e!s}")

    # 根据报告类型生成不同内容
    if report_type == REPORT_TYPE_SUMMARY:
        # 为精华版报告生成关键发现
        key_findings_html = _generate_key_findings_html(plugin_results)

        # 填充模板
        html_report = html_template.format(
            logo_img=logo_img,
            filename=filename,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            filesize=filesize,
            md5=md5,
            sha256=sha256,
            filetype=filetype,
            risk_level=risk_level,
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            key_findings=key_findings_html,
            recommendations=recommendations,
        )
    else:
        # 为完整版生成详细分析结果
        analysis_html = _generate_detailed_analysis_html(plugin_results)

        # 填充模板
        html_report = html_template.format(
            logo_img=logo_img,
            filename=filename,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            filesize=filesize,
            md5=md5,
            sha1=sha1,
            sha256=sha256,
            filetype=filetype,
            last_modified=last_modified,
            plugin_count=len(plugin_results),
            issue_count=issue_count,
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            info_count=info_count,
            risk_level=risk_level,
            recommendations=recommendations,
            analysis_results=analysis_html,
        )

    return html_report


def _generate_markdown_report(
    analysis_results: Dict[str, Any],
    template: Optional[str] = None,
    report_type: str = REPORT_TYPE_FULL,
) -> str:
    """生成Markdown报告

    Args:
        analysis_results: 分析结果
        template: Markdown模板路径，如果为None则使用默认模板
        report_type: 报告类型，"full"为完整版，"summary"为精华版

    Returns:
        Markdown报告内容
    """
    # 使用自定义模板或默认模板
    md_template = ""
    if template and os.path.exists(template):
        with open(template, encoding="utf-8") as f:
            md_template = f.read()
    else:
        if report_type == REPORT_TYPE_SUMMARY:
            md_template = MARKDOWN_TEMPLATE_SUMMARY
        else:
            md_template = MARKDOWN_TEMPLATE_FULL

    # 提取文件信息
    file_info = analysis_results.get("file_info", {})
    filename = file_info.get("filename", "未知文件")
    filesize = _format_file_size(file_info.get("file_size", 0))
    md5 = file_info.get("md5", "未计算")
    sha1 = file_info.get("sha1", "未计算")
    sha256 = file_info.get("sha256", "未计算")
    last_modified = file_info.get("last_modified", "未知")

    # 文件类型
    filetype = _determine_file_type(filename)

    # 提取分析结果
    plugin_results = analysis_results.get("analysis_results", {})

    # 统计问题数量和生成风险级别
    issue_count, critical_count, high_count, medium_count, low_count, info_count = _count_issues(
        plugin_results
    )
    risk_level, recommendations = _generate_risk_assessment(
        critical_count, high_count, medium_count
    )

    # 根据报告类型生成不同内容
    if report_type == REPORT_TYPE_SUMMARY:
        # 为精华版报告生成关键发现
        key_findings_md = _generate_key_findings_md(plugin_results)

        # 填充模板
        md_report = md_template.format(
            filename=filename,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            filesize=filesize,
            md5=md5,
            sha256=sha256,
            filetype=filetype,
            risk_level=risk_level,
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            key_findings_md=key_findings_md,
            recommendations=recommendations,
        )
    else:
        # 为完整版生成详细分析结果
        analysis_results_md = _generate_detailed_analysis_md(plugin_results)

        # 填充模板
        md_report = md_template.format(
            filename=filename,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            filesize=filesize,
            md5=md5,
            sha1=sha1,
            sha256=sha256,
            filetype=filetype,
            last_modified=last_modified,
            plugin_count=len(plugin_results),
            issue_count=issue_count,
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            info_count=info_count,
            risk_level=risk_level,
            recommendations=recommendations,
            analysis_results_md=analysis_results_md,
        )

    return md_report


def _convert_html_to_pdf(html_content: str, output_file: str) -> Optional[str]:
    """将HTML内容转换为PDF

    Args:
        html_content: HTML内容
        output_file: 输出PDF文件路径

    Returns:
        如果转换成功，返回输出文件路径；否则返回None
    """
    try:
        # 尝试导入weasyprint
        try:
            from weasyprint import HTML

            logger.info("使用weasyprint生成PDF")
            HTML(string=html_content).write_pdf(output_file)
            logger.info(f"PDF报告已保存到: {output_file}")
            return output_file
        except ImportError:
            logger.warning("weasyprint未安装，尝试使用pdfkit")

            # 尝试导入pdfkit
            try:
                import pdfkit

                logger.info("使用pdfkit生成PDF")
                pdfkit.from_string(html_content, output_file)
                logger.info(f"PDF报告已保存到: {output_file}")
                return output_file
            except ImportError:
                logger.error(
                    "未安装PDF转换库。请安装weasyprint或pdfkit: pip install weasyprint 或 pip install pdfkit"
                )
                return None
            except Exception as e:
                logger.error(f"使用pdfkit转换PDF时出错: {e!s}")
                return None
    except Exception as e:
        logger.error(f"转换PDF时出错: {e!s}")
        return None


def _generate_key_findings_html(plugin_results: Dict[str, Any]) -> str:
    """生成精华版报告中的关键发现HTML

    Args:
        plugin_results: 插件分析结果

    Returns:
        关键发现HTML内容
    """
    key_findings_html = ""

    # 遍历所有插件结果，提取关键发现（严重和高危问题）
    for plugin_name, findings in plugin_results.items():
        if isinstance(findings, list):
            for finding in findings:
                severity = finding.get("severity", "").lower()
                if severity in ["critical", "high"]:
                    issue_type = finding.get("type", "未知")
                    description = finding.get("description", "无描述")

                    key_findings_html += f"""
                    <div class="issue {severity}">
                        <h4>
                            <span class="badge badge-{severity}">{severity.upper()}</span>
                            {issue_type}
                        </h4>
                        <p>{description}</p>
                    </div>
                    """

    if not key_findings_html:
        key_findings_html = "<p>未发现严重或高危问题</p>"

    return key_findings_html


def _generate_key_findings_md(plugin_results: Dict[str, Any]) -> str:
    """生成精华版报告中的关键发现Markdown

    Args:
        plugin_results: 插件分析结果

    Returns:
        关键发现Markdown内容
    """
    key_findings_md = ""

    # 遍历所有插件结果，提取关键发现（严重和高危问题）
    for plugin_name, findings in plugin_results.items():
        if isinstance(findings, list):
            for finding in findings:
                severity = finding.get("severity", "").lower()
                if severity in ["critical", "high"]:
                    issue_type = finding.get("type", "未知")
                    description = finding.get("description", "无描述")

                    severity_text = "严重" if severity == "critical" else "高危"
                    key_findings_md += f"### [{severity_text}] {issue_type}\n\n{description}\n\n"

    if not key_findings_md:
        key_findings_md = "未发现严重或高危问题"

    return key_findings_md


def _generate_detailed_analysis_html(plugin_results: Dict[str, Any]) -> str:
    """生成完整报告中的详细分析结果HTML

    Args:
        plugin_results: 插件分析结果

    Returns:
        详细分析结果HTML
    """
    analysis_html = ""

    for plugin_name, findings in plugin_results.items():
        analysis_html += f"<h3>{plugin_name}</h3>\n"

        if isinstance(findings, list) and findings:
            for finding in findings:
                severity = finding.get("severity", "info").lower()
                issue_type = finding.get("type", "未知")
                description = finding.get("description", "无描述")
                details = finding.get("details", "")

                analysis_html += f"""
                <div class="issue {severity}">
                    <h4>
                        <span class="badge badge-{severity}">
                            {severity.upper()}
                        </span>
                        {issue_type}
                    </h4>
                    <p>{description}</p>
                """

                if details:
                    analysis_html += f"<p><strong>详情:</strong> {details}</p>"

                analysis_html += "</div>\n"
        elif isinstance(findings, dict) and "error" in findings:
            analysis_html += f"""
            <div class="issue info">
                <p>分析出错: {findings["error"]}</p>
            </div>
            """
        else:
            analysis_html += "<p>没有发现或格式无效</p>\n"

    return analysis_html


def _generate_detailed_analysis_md(plugin_results: Dict[str, Any]) -> str:
    """生成完整报告中的详细分析结果Markdown

    Args:
        plugin_results: 插件分析结果

    Returns:
        详细分析结果Markdown
    """
    analysis_md = ""

    for plugin_name, findings in plugin_results.items():
        analysis_md += f"### {plugin_name}\n\n"

        if isinstance(findings, list) and findings:
            for finding in findings:
                severity = finding.get("severity", "info").lower()
                issue_type = finding.get("type", "未知")
                description = finding.get("description", "无描述")
                details = finding.get("details", "")

                # 转换严重级别为中文
                severity_text = {
                    "critical": "严重",
                    "high": "高危",
                    "medium": "中危",
                    "low": "低危",
                    "info": "信息",
                }.get(severity, severity)

                analysis_md += f"#### [{severity_text}] {issue_type}\n\n{description}\n\n"

                if details:
                    analysis_md += f"**详情:** {details}\n\n"

                analysis_md += "---\n\n"
        elif isinstance(findings, dict) and "error" in findings:
            analysis_md += f"分析出错: {findings['error']}\n\n"
        else:
            analysis_md += "没有发现或格式无效\n\n"

    return analysis_md


def _count_issues(plugin_results: Dict[str, Any]) -> Tuple[int, int, int, int, int, int]:
    """统计各类问题数量

    Args:
        plugin_results: 插件分析结果

    Returns:
        问题总数、严重问题数、高危问题数、中危问题数、低危问题数、信息问题数
    """
    issue_count = 0
    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0
    info_count = 0

    for plugin_name, findings in plugin_results.items():
        if isinstance(findings, list):
            issue_count += len(findings)
            for finding in findings:
                severity = finding.get("severity", "").lower()
                if severity == "critical":
                    critical_count += 1
                elif severity == "high":
                    high_count += 1
                elif severity == "medium":
                    medium_count += 1
                elif severity == "low":
                    low_count += 1
                else:
                    info_count += 1

    return issue_count, critical_count, high_count, medium_count, low_count, info_count


def _determine_file_type(filename: str) -> str:
    """根据文件名确定文件类型描述

    Args:
        filename: 文件名

    Returns:
        文件类型描述
    """
    filename_lower = filename.lower()
    if filename_lower.endswith(".exe") or filename_lower.endswith(".dll"):
        return "Windows PE文件"
    if filename_lower.endswith(".apk"):
        return "Android APK文件"
    if filename_lower.endswith(".elf") or filename_lower.endswith(".so"):
        return "ELF文件"
    if filename_lower.endswith(".dylib") or filename_lower.endswith(".bundle"):
        return "Mach-O文件"
    return "未知类型"


def _generate_risk_assessment(critical: int, high: int, medium: int) -> Tuple[str, str]:
    """根据问题数量生成风险评估和建议

    Args:
        critical: 严重问题数量
        high: 高危问题数量
        medium: 中危问题数量

    Returns:
        风险级别描述和建议
    """
    # 计算加权风险分数 (严重*10 + 高危*5 + 中危*2)
    risk_score = critical * 10 + high * 5 + medium * 2

    # 确定风险级别
    if risk_score >= 30 or critical >= 1:
        risk_level = "严重 (需立即处理)"
        recommendations = """
        该二进制文件存在严重安全隐患，强烈建议不要使用或安装。如已安装，应立即移除并进行系统安全检查。
        建议:
        1. 立即隔离该文件，停止使用
        2. 检查系统是否已被入侵
        3. 更新所有安全补丁
        4. 考虑寻找替代软件
        """
    elif risk_score >= 15 or high >= 2:
        risk_level = "高风险"
        recommendations = """
        该二进制文件存在高风险安全问题，不建议在生产环境中使用。
        建议:
        1. 考虑替代方案
        2. 如必须使用，应在隔离环境中运行
        3. 密切监控文件行为
        4. 更新所有安全补丁
        """
    elif risk_score >= 5 or medium >= 3:
        risk_level = "中等风险"
        recommendations = """
        该二进制文件存在一定安全风险，使用时需谨慎。
        建议:
        1. 升级到最新版本
        2. 限制文件权限
        3. 定期检查系统安全状态
        4. 在非核心环境中使用
        """
    else:
        risk_level = "低风险"
        recommendations = """
        该二进制文件风险较低，但仍需注意安全实践。
        建议:
        1. 保持软件更新
        2. 遵循最小权限原则
        3. 按照最佳安全实践使用
        """

    # 清理建议文本，删除多余空格
    recommendations = " ".join(line.strip() for line in recommendations.split("\n")).strip()

    return risk_level, recommendations


def _format_file_size(size_bytes: int) -> str:
    """格式化文件大小为人类可读格式

    Args:
        size_bytes: 文件大小（字节）

    Returns:
        格式化后的文件大小
    """
    if size_bytes < 1024:
        return f"{size_bytes} 字节"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"
    if size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"
