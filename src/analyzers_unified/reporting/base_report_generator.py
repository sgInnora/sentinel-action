#!/usr/bin/env python3
"""
统一报告生成器基类
------------------

为所有报告生成器提供统一的接口和基础功能，确保一致性和可扩展性。
"""

import logging
from abc import ABC, abstractmethod
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


logger = logging.getLogger(__name__)


class ReportFormat(Enum):
    """支持的报告格式"""

    HTML = "html"
    PDF = "pdf"
    MARKDOWN = "markdown"
    JSON = "json"
    XML = "xml"
    EXCEL = "excel"


class ReportType(Enum):
    """报告类型"""

    SECURITY = "security"
    ANALYSIS = "analysis"
    SUMMARY = "summary"
    DETAILED = "detailed"
    COMPARISON = "comparison"


class BaseReportGenerator(ABC):
    """
    报告生成器基类

    提供统一的报告生成接口和通用功能
    """

    def __init__(self, template_path: Optional[str] = None) -> None:
        """
        初始化报告生成器

        Args:
            template_path: 模板文件路径
        """
        self.template_path = template_path
        self.analysis_data: Dict[str, Any] = {}
        self.report_data: Dict[str, Any] = {}
        self.metadata: Dict[str, Any] = {
            "generated_at": datetime.now(),
            "generator_version": "1.0.0",
            "generator_name": self.__class__.__name__,
        }

        logger.info(f"初始化报告生成器: {self.__class__.__name__}")

    @abstractmethod
    def generate_report(self, analysis_result: Dict[str, Any], **kwargs: Any) -> str:
        """
        生成报告

        Args:
            analysis_result: 分析结果数据
            **kwargs: 其他参数

        Returns:
            str: 生成的报告内容或文件路径
        """
        pass

    @abstractmethod
    def get_supported_formats(self) -> List[ReportFormat]:
        """
        获取支持的报告格式

        Returns:
            List[ReportFormat]: 支持的格式列表
        """
        pass

    def validate_format(self, format: Union[str, ReportFormat]) -> ReportFormat:
        """
        验证报告格式

        Args:
            format: 报告格式

        Returns:
            ReportFormat: 验证后的格式

        Raises:
            ValueError: 不支持的格式
        """
        if isinstance(format, str):
            format = format.lower()
            try:
                format = ReportFormat(format)
            except ValueError:
                raise ValueError(f"不支持的报告格式: {format}")

        if format not in self.get_supported_formats():
            raise ValueError(f"生成器 {self.__class__.__name__} 不支持格式: {format.value}")

        return format

    def prepare_analysis_data(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        预处理分析数据

        Args:
            analysis_result: 原始分析结果

        Returns:
            Dict[str, Any]: 处理后的数据
        """
        # 基础数据清理和标准化
        processed_data = analysis_result.copy()

        # 添加生成时间戳
        processed_data["metadata"] = {**processed_data.get("metadata", {}), **self.metadata}

        return processed_data

    def save_report(self, content: str, output_path: str) -> bool:
        """
        保存报告到文件

        Args:
            content: 报告内容
            output_path: 输出文件路径

        Returns:
            bool: 是否保存成功
        """
        try:
            # 确保输出目录存在
            output_dir = Path(output_path).parent
            output_dir.mkdir(parents=True, exist_ok=True)

            # 保存文件
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(content)

            logger.info(f"报告已保存到: {output_path}")
            return True

        except Exception as e:
            logger.error(f"保存报告失败: {e!s}", exc_info=True)
            return False

    def get_default_filename(self, format: ReportFormat, prefix: str = "report") -> str:
        """
        获取默认文件名

        Args:
            format: 报告格式
            prefix: 文件名前缀

        Returns:
            str: 默认文件名
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return f"{prefix}_{timestamp}.{format.value}"

    def get_template_content(self, template_name: str) -> str:
        """
        获取模板内容

        Args:
            template_name: 模板名称

        Returns:
            str: 模板内容
        """
        if not self.template_path:
            raise ValueError("未设置模板路径")

        template_file = Path(self.template_path) / template_name

        if not template_file.exists():
            raise FileNotFoundError(f"模板文件不存在: {template_file}")

        with open(template_file, encoding="utf-8") as f:
            return f.read()


class MultiFormatReportGenerator(BaseReportGenerator):
    """
    多格式报告生成器基类

    为支持多种格式的报告生成器提供通用实现
    """

    def generate_html_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成HTML报告"""
        raise NotImplementedError("子类必须实现HTML报告生成")

    def generate_pdf_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成PDF报告"""
        raise NotImplementedError("子类必须实现PDF报告生成")

    def generate_markdown_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成Markdown报告"""
        raise NotImplementedError("子类必须实现Markdown报告生成")

    def generate_json_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成JSON报告"""
        import json

        processed_data = self.prepare_analysis_data(analysis_result)
        return json.dumps(processed_data, indent=2, ensure_ascii=False)

    def generate_report(
        self,
        analysis_result: Dict[str, Any],
        format: Union[str, ReportFormat] = ReportFormat.HTML,
        output_path: Optional[str] = None,
        **kwargs: Any,
    ) -> str:
        """
        生成指定格式的报告

        Args:
            analysis_result: 分析结果
            format: 报告格式
            output_path: 输出文件路径
            **kwargs: 其他参数

        Returns:
            str: 报告内容或文件路径
        """
        format = self.validate_format(format)

        # 根据格式调用相应的生成方法
        if format == ReportFormat.HTML:
            content = self.generate_html_report(analysis_result)
        elif format == ReportFormat.PDF:
            content = self.generate_pdf_report(analysis_result)
        elif format == ReportFormat.MARKDOWN:
            content = self.generate_markdown_report(analysis_result)
        elif format == ReportFormat.JSON:
            content = self.generate_json_report(analysis_result)
        else:
            raise ValueError(f"不支持的格式: {format}")

        # 如果指定了输出路径，保存文件
        if output_path:
            if self.save_report(content, output_path):
                return output_path
            raise Exception("保存报告失败")

        return content

    def get_supported_formats(self) -> List[ReportFormat]:
        """获取支持的格式"""
        return [ReportFormat.HTML, ReportFormat.PDF, ReportFormat.MARKDOWN, ReportFormat.JSON]
