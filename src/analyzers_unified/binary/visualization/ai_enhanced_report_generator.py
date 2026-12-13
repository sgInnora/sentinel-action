#!/usr/bin/env python3
"""
AI增强的报告生成器
------------------

基于现有的报告生成器，提供AI增强功能的适配器
"""

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.analyzers_unified.reporting.base_report_generator import (
    MultiFormatReportGenerator,
    ReportFormat,
)

# 导入基础报告生成器
from src.report_generator import ReportGenerator


logger = logging.getLogger(__name__)


class AIEnhancedReportGenerator(MultiFormatReportGenerator):
    """
    AI增强的报告生成器

    在传统报告生成器的基础上，提供AI增强功能
    """

    def __init__(
        self,
        use_ai: bool = True,
        ai_engine: Optional[str] = None,
        template_path: Optional[str] = None,
    ):
        """
        初始化AI增强的报告生成器

        Args:
            use_ai: 是否使用AI增强功能
            ai_engine: AI引擎名称
            template_path: 模板文件路径
        """
        super().__init__(template_path=template_path)
        self.use_ai = use_ai
        self.ai_engine = ai_engine
        self.report_generator = ReportGenerator()
        logger.info(f"AI增强报告生成器已初始化，AI状态: {use_ai}, 引擎: {ai_engine}")

    def generate_report(
        self, analysis_result: Dict[str, Any], format: str, output_path: str
    ) -> str:
        """
        生成分析报告

        Args:
            analysis_result: 分析结果
            format: 报告格式 (markdown, html, pdf, json)
            output_path: 输出文件路径

        Returns:
            str: 生成的报告路径
        """
        try:
            # 准备临时JSON文件保存分析结果
            temp_json_path = output_path.replace(f".{format}", "_temp.json")

            # 保存分析结果到临时文件
            import json

            with open(temp_json_path, "w", encoding="utf-8") as f:
                json.dump(analysis_result, f, indent=2)

            # 加载分析数据
            if not self.report_generator.load_analysis_data(temp_json_path):
                raise Exception("加载分析数据失败")

            # 生成报告
            success = self.report_generator.save_report(output_path, format)

            # 清理临时文件
            if os.path.exists(temp_json_path):
                os.remove(temp_json_path)

            if success:
                logger.info(f"报告生成成功: {output_path}")
                return output_path
            raise Exception("报告生成失败")

        except Exception as e:
            logger.error(f"生成报告时出错: {e!s}", exc_info=True)
            raise

    def generate_security_report(self, analysis_result: Dict[str, Any]) -> str:
        """
        生成安全分析报告（Markdown格式）

        Args:
            analysis_result: 分析结果

        Returns:
            str: Markdown格式的报告内容
        """
        try:
            # 使用报告生成器生成报告
            self.report_generator.analysis_data = analysis_result
            self.report_generator.report_data = {}

            # 处理各部分数据
            self.report_generator.process_security_findings()
            self.report_generator.process_detailed_analysis()
            self.report_generator.process_security_mechanisms()
            self.report_generator.process_app_specific_data()
            self.report_generator.process_threat_analysis()
            self.report_generator.process_recommendations()
            self.report_generator.process_user_guidance()
            self.report_generator.process_appendix()

            # 生成报告内容
            report_content = self.report_generator.generate_report()

            return report_content

        except Exception as e:
            logger.error(f"生成安全报告时出错: {e!s}", exc_info=True)
            return f"# 报告生成失败\n\n错误信息: {e!s}"

    def generate_html_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成HTML报告"""
        try:
            # 使用基础报告生成器生成HTML
            temp_json_path = "/tmp/temp_analysis.json"
            import json

            with open(temp_json_path, "w", encoding="utf-8") as f:
                json.dump(analysis_result, f, indent=2)

            self.report_generator.load_analysis_data(temp_json_path)

            # 处理数据
            self.report_generator.process_security_findings()
            self.report_generator.process_detailed_analysis()

            # 生成HTML内容
            html_content = self.report_generator.generate_report()

            # 清理临时文件
            if os.path.exists(temp_json_path):
                os.remove(temp_json_path)

            return html_content

        except Exception as e:
            logger.error(f"生成HTML报告失败: {e!s}")
            return f"<html><body><h1>报告生成失败</h1><p>错误信息: {e!s}</p></body></html>"

    def generate_pdf_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成PDF报告"""
        # 先生成HTML，再转换为PDF
        html_content = self.generate_html_report(analysis_result)
        # 注意：这里返回HTML内容，实际PDF转换在上层处理
        return html_content

    def generate_markdown_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成Markdown报告"""
        return self.generate_security_report(analysis_result)

    def get_supported_formats(self) -> List[ReportFormat]:
        """获取支持的报告格式"""
        return [ReportFormat.HTML, ReportFormat.PDF, ReportFormat.MARKDOWN, ReportFormat.JSON]
