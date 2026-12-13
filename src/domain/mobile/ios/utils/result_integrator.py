#!/usr/bin/env python3
"""
结果整合器

负责整合分析结果，生成综合报告。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import json
import logging
import os
from datetime import datetime
from typing import Any, Optional


# 配置日志
logger = logging.getLogger(__name__)


class ResultIntegrator:
    """结果整合器，整合各分析模块的结果"""

    def __init__(self) -> None:
        """初始化结果整合器"""
        pass

    def integrate_results(self, static_results: Any, dynamic_results: Optional[Any] = None) -> Any:
        """
        整合分析结果

        参数:
            static_results (dict): 静态分析结果
            dynamic_results (dict): 动态分析结果，可选

        返回:
            dict: 整合后的结果
        """
        logger.info("整合分析结果")

        try:
            # 提取各部分结果
            metadata = static_results.get("metadata", {})
            binary = static_results.get("binary", {})
            resources = static_results.get("resources", {})
            code = static_results.get("code", {})
            security = static_results.get("security", {})

            # 处理应用基本信息
            app_info = self._extract_app_info(metadata)

            # 处理二进制信息
            binary_info = self._extract_binary_info(binary)

            # 整合安全发现
            security_findings = self._extract_security_findings(security)

            # 如果有动态分析结果，整合它们
            dynamic_findings = {}
            if dynamic_results:
                dynamic_findings = self._extract_dynamic_findings(dynamic_results)

            # 整合所有结果
            integrated_result = {
                "app_info": app_info,
                "binary_info": binary_info,
                "security_findings": security_findings,
                "dynamic_findings": dynamic_findings,
                "analysis_timestamp": datetime.now().isoformat(),
            }

            # 计算总体安全评分
            integrated_result["security_score"] = self._calculate_security_score(security_findings)

            # 添加安全建议
            integrated_result["recommendations"] = self._generate_recommendations(
                security_findings, dynamic_findings
            )

            return integrated_result

        except Exception as e:
            logger.error(f"整合分析结果时出错: {e}")
            return {"error": str(e), "analysis_timestamp": datetime.now().isoformat()}

    def _extract_app_info(self, metadata: Any) -> Any:
        """提取应用基本信息"""
        app_info = {
            "bundle_id": metadata.get("CFBundleIdentifier", ""),
            "bundle_name": metadata.get("CFBundleName", ""),
            "display_name": metadata.get("CFBundleDisplayName", ""),
            "version": metadata.get("CFBundleShortVersionString", ""),
            "build_version": metadata.get("CFBundleVersion", ""),
            "min_os_version": metadata.get("MinimumOSVersion", ""),
            "sdk_version": metadata.get("DTSDKName", ""),
        }

        # 提取权限信息
        permissions = metadata.get("permissions", {})
        if permissions:
            app_info["permissions"] = permissions

        # 提取URL Schemes
        url_schemes = metadata.get("url_schemes", {})
        if url_schemes:
            app_info["url_schemes"] = url_schemes

        return app_info

    def _extract_binary_info(self, binary: Any) -> Any:
        """提取二进制文件信息"""
        binary_info = {}

        # 提取文件信息
        if "file_info" in binary:
            binary_info["file_path"] = binary["file_info"].get("path", "")
            binary_info["file_size"] = binary["file_info"].get("size", 0)
            binary_info["file_type"] = binary["file_info"].get("file_output", "")

        # 提取文件类型
        if "file_type" in binary:
            binary_info["is_64bit"] = binary["file_type"].get("is_64bit", False)
            binary_info["file_type_detailed"] = binary["file_type"].get("file_type", "")

        # 提取架构信息
        if "architectures" in binary:
            binary_info["architectures"] = binary["architectures"]

        # 提取安全特性
        if "security_features" in binary:
            binary_info["security_features"] = binary["security_features"]

        # 提取动态库依赖
        if "libraries" in binary:
            binary_info["libraries"] = binary["libraries"]

        # 提取符号表统计信息
        if "symbols" in binary and "stats" in binary["symbols"]:
            binary_info["symbols_stats"] = binary["symbols"]["stats"]

        return binary_info

    def _extract_security_findings(self, security: Any) -> Any:
        """提取安全发现"""
        findings = {
            "vulnerabilities": [],
            "issues_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "security_score": 0,
        }

        # 提取漏洞信息
        if "vulnerabilities" in security:
            findings["vulnerabilities"] = security["vulnerabilities"]

            # 按严重性统计
            for vuln in security["vulnerabilities"]:
                severity = vuln.get("severity", "").lower()
                if severity in findings["issues_by_severity"]:
                    findings["issues_by_severity"][severity] += 1

        # 提取安全评分
        if "security_score" in security:
            findings["security_score"] = security["security_score"]

        # 提取统计信息
        if "stats" in security:
            findings["stats"] = security["stats"]

        return findings

    def _extract_dynamic_findings(self, dynamic_results: Any) -> Any:
        """提取动态分析发现"""
        findings = {
            "api_calls": {},
            "network_activity": {},
            "file_access": {},
            "security_issues": [],
        }

        # 提取API调用信息
        if "api_calls" in dynamic_results:
            findings["api_calls"] = dynamic_results["api_calls"]

        # 提取网络活动
        if "network_activity" in dynamic_results:
            findings["network_activity"] = dynamic_results["network_activity"]

        # 提取文件访问
        if "file_access" in dynamic_results:
            findings["file_access"] = dynamic_results["file_access"]

        # 提取安全问题
        if "security_issues" in dynamic_results:
            findings["security_issues"] = dynamic_results["security_issues"]

        # 提取数据泄漏信息
        if "data_leakage" in dynamic_results:
            findings["data_leakage"] = dynamic_results["data_leakage"]

        return findings

    def _calculate_security_score(self, security_findings: Any) -> int:
        """计算总体安全评分"""
        # 如果已经有安全评分，直接返回
        if security_findings.get("security_score", 0) > 0:
            return security_findings["security_score"]

        try:
            # 获取不同严重性的问题数量
            critical = security_findings["issues_by_severity"]["critical"]
            high = security_findings["issues_by_severity"]["high"]
            medium = security_findings["issues_by_severity"]["medium"]
            low = security_findings["issues_by_severity"]["low"]

            # 基础分数：100分
            base_score = 100

            # 减分：根据问题严重性
            penalty = critical * 15 + high * 10 + medium * 5 + low * 2

            # 确保最终分数在0-100之间
            final_score = max(0, min(100, base_score - penalty))

            return round(final_score, 1)

        except Exception as e:
            logger.error(f"计算安全评分时出错: {e}")
            return 0

    def _generate_recommendations(self, security_findings: Any, dynamic_findings: Any) -> Any:
        """生成安全建议"""
        recommendations = []

        # 根据发现的漏洞生成建议
        vulnerabilities = security_findings.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            if "recommendation" in vuln and vuln["recommendation"] not in recommendations:
                recommendations.append(vuln["recommendation"])

        # 如果有动态分析发现的安全问题，也生成建议
        if dynamic_findings:
            security_issues = dynamic_findings.get("security_issues", [])
            for issue in security_issues:
                if "recommendation" in issue and issue["recommendation"] not in recommendations:
                    recommendations.append(issue["recommendation"])

        # 按优先级排序（假设更短的建议更重要）
        recommendations.sort(key=len)

        # 只返回前10个建议，避免过多
        return recommendations[:10]

    def generate_report(self, integrated_results: Any, format: str = "json") -> Any:
        """
        生成报告

        参数:
            integrated_results (dict): 整合后的结果
            format (str): 报告格式 (json, html, pdf)

        返回:
            str: 报告内容或文件路径
        """
        logger.info(f"生成{format}格式报告")

        try:
            if format == "json":
                return json.dumps(integrated_results, indent=2)
            if format == "html":
                return self._generate_html_report(integrated_results)
            if format == "pdf":
                return self._generate_pdf_report(integrated_results)
            logger.warning(f"不支持的报告格式: {format}，使用JSON格式")
            return json.dumps(integrated_results, indent=2)

        except Exception as e:
            logger.error(f"生成报告时出错: {e}")
            return json.dumps({"error": str(e)})

    def _generate_html_report(self, integrated_results: Any) -> Any:
        """生成HTML格式报告"""
        # 简单的HTML报告实现
        app_info = integrated_results.get("app_info", {})
        security_findings = integrated_results.get("security_findings", {})
        security_score = integrated_results.get("security_score", 0)

        # 创建简单的HTML
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>iOS应用安全分析报告 - {app_info.get("display_name", "")}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        h1, h2, h3 {{ color: #333; }}
        .score {{ font-size: 24px; font-weight: bold; }}
        .high {{ color: red; }}
        .medium {{ color: orange; }}
        .low {{ color: blue; }}
        .info {{ color: green; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
    <h1>iOS应用安全分析报告</h1>
    <h2>应用信息</h2>
    <table>
        <tr><th>名称</th><td>{app_info.get("display_name", "")}</td></tr>
        <tr><th>Bundle ID</th><td>{app_info.get("bundle_id", "")}</td></tr>
        <tr><th>版本</th><td>{app_info.get("version", "")}</td></tr>
        <tr><th>最低iOS版本</th><td>{app_info.get("min_os_version", "")}</td></tr>
    </table>

    <h2>安全评分</h2>
    <div class="score">{security_score}/100</div>

    <h2>安全发现</h2>
    <table>
        <tr>
            <th>严重性</th>
            <th>问题类型</th>
            <th>描述</th>
            <th>建议</th>
        </tr>
"""

        # 添加漏洞信息
        vulnerabilities = security_findings.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "").lower()
            html += f"""
        <tr>
            <td class="{severity}">{severity.capitalize()}</td>
            <td>{vuln.get("issue_type", "")}</td>
            <td>{vuln.get("issue_description", "")}</td>
            <td>{vuln.get("recommendation", "")}</td>
        </tr>"""

        # 完成HTML
        html += """
    </table>

    <h2>安全建议</h2>
    <ul>
"""

        # 添加建议
        recommendations = integrated_results.get("recommendations", [])
        for rec in recommendations:
            html += f"        <li>{rec}</li>\n"

        html += (
            """
    </ul>

    <footer>
        <p>报告生成时间: """
            + integrated_results.get("analysis_timestamp", "")
            + """</p>
        <p>Powered by Innora-Sentinel</p>
    </footer>
</body>
</html>"""
        )

        return html

    def _generate_pdf_report(self, integrated_results: Any) -> str:
        """生成PDF格式报告"""
        # 先生成HTML报告
        html_report = self._generate_html_report(integrated_results)

        # 尝试使用HTML到PDF转换工具
        try:
            # 首先尝试使用WeasyPrint
            import tempfile

            from weasyprint import HTML

            # 创建临时文件
            with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as temp_html:
                temp_html_path = temp_html.name
                temp_html.write(html_report.encode("utf-8"))

            # 创建临时PDF输出文件
            _fd, pdf_path = tempfile.mkstemp(suffix=".pdf")
            os.close(_fd)

            # 转换为PDF
            HTML(filename=temp_html_path).write_pdf(pdf_path)

            # 清理临时HTML文件
            os.unlink(temp_html_path)

            logger.info(f"生成PDF报告: {pdf_path}")
            return pdf_path

        except ImportError:
            logger.warning("WeasyPrint不可用，尝试使用pdfkit")

            try:
                import pdfkit

                # 创建临时PDF输出文件
                _fd, pdf_path = tempfile.mkstemp(suffix=".pdf")
                os.close(_fd)

                # 转换为PDF
                pdfkit.from_string(html_report, pdf_path)

                logger.info(f"生成PDF报告: {pdf_path}")
                return pdf_path

            except ImportError:
                logger.warning("pdfkit不可用，无法生成PDF报告")
                return "PDF生成失败，请安装WeasyPrint或pdfkit: pip install weasyprint 或 pip install pdfkit"

        except Exception as e:
            logger.error(f"生成PDF报告时出错: {e}")
            return f"PDF生成出错: {e}"
