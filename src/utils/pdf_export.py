#!/usr/bin/env python3

"""
PDF报告导出模块

该模块提供将HTML报告和分析结果转换为PDF格式的功能，
支持HackerOne工作流和批量APK分析系统。

作者: Claude
日期: 2025-04-15
"""

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# 尝试导入PDF生成依赖
try:
    # 尝试导入WeasyPrint用于HTML转PDF
    from weasyprint import CSS, HTML

    WEASYPRINT_AVAILABLE = True
except ImportError:
    logger.warning("WeasyPrint未安装，HTML转PDF功能不可用。安装命令: pip install weasyprint")
    WEASYPRINT_AVAILABLE = False

# 尝试导入ReportLab用于直接生成PDF
try:
    from src.utils.pdf_report_generator import (
        PdfReportGenerator,
        generate_batch_analysis_pdf,
        generate_vulnerability_pdf,
    )

    REPORTLAB_AVAILABLE = True
except ImportError:
    logger.warning("未找到PDF报告生成器模块，直接PDF生成功能受限")
    REPORTLAB_AVAILABLE = False


class PdfReportExporter:
    """PDF报告导出类"""

    def __init__(self, output_dir: str = None, language: str = "zh-CN") -> None:
        """
        初始化PDF报告导出器

        Args:
            output_dir: 输出目录，如果为None则使用原始报告所在目录
            language: 报告语言代码
        """
        self.output_dir = output_dir
        self.language = language

        # 检查依赖可用性
        if not WEASYPRINT_AVAILABLE and not REPORTLAB_AVAILABLE:
            logger.warning("PDF生成依赖未安装，导出功能不可用")
            logger.warning("请安装必要的依赖: pip install weasyprint")
            logger.warning("或确保src.utils.pdf_report_generator模块可用")

    def _get_output_path(self, input_path: str, output_path: Optional[str] = None) -> str:
        """
        获取输出路径

        Args:
            input_path: 输入文件路径
            output_path: 指定的输出路径（可选）

        Returns:
            输出文件路径
        """
        if output_path:
            return output_path

        # 从输入路径生成输出路径
        input_dir = os.path.dirname(input_path)
        input_filename = os.path.basename(input_path)
        input_base, _ = os.path.splitext(input_filename)

        # 使用指定的输出目录或输入文件所在目录
        output_dir = self.output_dir or input_dir

        # 确保输出目录存在
        os.makedirs(output_dir, exist_ok=True)

        # 生成输出路径
        output_path = os.path.join(output_dir, f"{input_base}.pdf")

        return output_path

    def html_to_pdf(self, html_path: str, output_path: Optional[str] = None) -> str:
        """
        将HTML文件转换为PDF

        Args:
            html_path: HTML文件路径
            output_path: 输出PDF路径（可选）

        Returns:
            生成的PDF文件路径

        Raises:
            ImportError: 如果WeasyPrint未安装
            FileNotFoundError: 如果HTML文件不存在
        """
        if not WEASYPRINT_AVAILABLE:
            raise ImportError("WeasyPrint未安装，HTML转PDF功能不可用")

        # 检查文件是否存在
        if not os.path.exists(html_path):
            raise FileNotFoundError(f"HTML文件不存在: {html_path}")

        # 获取输出路径
        pdf_path = self._get_output_path(html_path, output_path)

        try:
            logger.info(f"正在将HTML转换为PDF: {html_path} -> {pdf_path}")
            start_time = time.time()

            # 读取HTML内容
            with open(html_path, encoding="utf-8") as f:
                html_content = f.read()

            # 添加自定义CSS，优化PDF输出
            css_content = """
            @page {
                size: A4;
                margin: 1cm;
            }
            body {
                font-family: 'Microsoft YaHei', 'SimSun', Arial, sans-serif;
            }
            table {
                page-break-inside: auto;
            }
            tr {
                page-break-inside: avoid;
                page-break-after: auto;
            }
            """

            # 使用WeasyPrint转换为PDF
            HTML(string=html_content).write_pdf(pdf_path, stylesheets=[CSS(string=css_content)])

            duration = time.time() - start_time
            logger.info(f"PDF生成完成，耗时: {duration:.2f}秒")

            return pdf_path

        except Exception as e:
            logger.error(f"HTML转PDF失败: {e}")
            raise

    def generate_vulnerability_pdf(self, data: Dict[str, Any], output_path: str) -> str:
        """
        直接生成漏洞分析PDF报告

        Args:
            data: 分析结果数据
            output_path: 输出PDF路径

        Returns:
            生成的PDF文件路径

        Raises:
            ImportError: 如果ReportLab不可用
        """
        if not REPORTLAB_AVAILABLE:
            raise ImportError("PDF报告生成器模块不可用，无法直接生成PDF")

        try:
            logger.info(f"正在生成漏洞分析PDF报告: {output_path}")
            start_time = time.time()

            # 使用PDF报告生成器
            pdf_path = generate_vulnerability_pdf(data, output_path, language=self.language)

            duration = time.time() - start_time
            logger.info(f"PDF生成完成，耗时: {duration:.2f}秒")

            return pdf_path

        except Exception as e:
            logger.error(f"生成漏洞分析PDF报告失败: {e}")
            raise

    def generate_batch_analysis_pdf(self, summary_data: Dict[str, Any], output_path: str) -> str:
        """
        直接生成批量分析PDF报告

        Args:
            summary_data: 批量分析摘要数据
            output_path: 输出PDF路径

        Returns:
            生成的PDF文件路径

        Raises:
            ImportError: 如果ReportLab不可用
        """
        if not REPORTLAB_AVAILABLE:
            raise ImportError("PDF报告生成器模块不可用，无法直接生成PDF")

        try:
            logger.info(f"正在生成批量分析PDF报告: {output_path}")
            start_time = time.time()

            # 使用PDF报告生成器
            pdf_path = generate_batch_analysis_pdf(
                summary_data, output_path, language=self.language
            )

            duration = time.time() - start_time
            logger.info(f"PDF生成完成，耗时: {duration:.2f}秒")

            return pdf_path

        except Exception as e:
            logger.error(f"生成批量分析PDF报告失败: {e}")
            raise

    def convert_result_to_pdf(self, result_file: str, output_path: Optional[str] = None) -> str:
        """
        将JSON结果文件转换为PDF报告

        Args:
            result_file: JSON结果文件路径
            output_path: 输出PDF路径（可选）

        Returns:
            生成的PDF文件路径
        """
        try:
            # 检查文件是否存在
            if not os.path.exists(result_file):
                raise FileNotFoundError(f"结果文件不存在: {result_file}")

            # 获取输出路径
            pdf_path = self._get_output_path(result_file, output_path)

            # 读取JSON数据
            with open(result_file, encoding="utf-8") as f:
                data = json.load(f)

            # 检查相应的HTML文件是否存在
            html_path = os.path.splitext(result_file)[0] + ".html"

            if os.path.exists(html_path):
                # 如果HTML文件存在，使用HTML转PDF
                logger.info(f"找到对应的HTML文件，使用HTML转PDF: {html_path}")
                return self.html_to_pdf(html_path, pdf_path)
            # 否则直接生成PDF
            logger.info("未找到对应的HTML文件，直接生成PDF")
            return self.generate_vulnerability_pdf(data, pdf_path)

        except Exception as e:
            logger.error(f"结果转PDF失败: {e}")
            raise

    def export_all_reports(
        self, directory: str, pattern: str = "*_analysis.json", recursive: bool = False
    ) -> List[str]:
        """
        导出目录中所有匹配的报告为PDF

        Args:
            directory: 目录路径
            pattern: 文件名匹配模式
            recursive: 是否递归搜索子目录

        Returns:
            生成的PDF文件路径列表
        """
        import glob

        # 构建搜索模式
        if recursive:
            search_pattern = os.path.join(directory, "**", pattern)
        else:
            search_pattern = os.path.join(directory, pattern)

        # 查找匹配的文件
        result_files = glob.glob(search_pattern, recursive=recursive)

        if not result_files:
            logger.warning(f"未找到匹配的报告文件: {search_pattern}")
            return []

        logger.info(f"找到 {len(result_files)} 个匹配的报告文件")

        # 导出PDF
        pdf_files = []
        for result_file in result_files:
            try:
                pdf_path = self.convert_result_to_pdf(result_file)
                pdf_files.append(pdf_path)
            except Exception as e:
                logger.error(f"导出PDF失败 ({result_file}): {e}")

        logger.info(f"成功导出 {len(pdf_files)} 个PDF报告")
        return pdf_files

    def export_batch_summary(self, summary_file: str, output_path: Optional[str] = None) -> str:
        """
        导出批量分析摘要为PDF

        Args:
            summary_file: 摘要JSON文件路径
            output_path: 输出PDF路径（可选）

        Returns:
            生成的PDF文件路径
        """
        try:
            # 检查文件是否存在
            if not os.path.exists(summary_file):
                raise FileNotFoundError(f"摘要文件不存在: {summary_file}")

            # 获取输出路径
            pdf_path = self._get_output_path(summary_file, output_path)

            # 读取JSON数据
            with open(summary_file, encoding="utf-8") as f:
                data = json.load(f)

            # 检查相应的HTML文件是否存在
            html_path = os.path.splitext(summary_file)[0] + ".html"

            if os.path.exists(html_path):
                # 如果HTML文件存在，使用HTML转PDF
                logger.info(f"找到对应的HTML文件，使用HTML转PDF: {html_path}")
                return self.html_to_pdf(html_path, pdf_path)
            # 否则直接生成PDF
            logger.info("未找到对应的HTML文件，直接生成PDF")
            return self.generate_batch_analysis_pdf(data, pdf_path)

        except Exception as e:
            logger.error(f"摘要转PDF失败: {e}")
            raise


def add_pdf_export_to_hackerone_workflow() -> None:
    """为HackerOne工作流添加PDF导出功能"""
    try:
        # 导入工作流模块
        from hackerone_workflow_enhanced import generate_html_report

        # 定义PDF报告生成函数
        def generate_pdf_report(
            program_handle: str, analysis_result: Dict, output_path: str
        ) -> None:
            """
            生成PDF格式的分析报告

            Args:
                program_handle: HackerOne项目标识符
                analysis_result: 分析结果
                output_path: 输出文件路径
            """
            # 首先生成HTML报告（使用同样的逻辑）
            html_path = os.path.splitext(output_path)[0] + ".html"
            generate_html_report(program_handle, analysis_result, html_path)

            # 将HTML转换为PDF
            exporter = PdfReportExporter()
            try:
                pdf_path = exporter.html_to_pdf(html_path, output_path)
                logger.info(f"PDF报告已生成: {pdf_path}")
            except Exception as e:
                logger.error(f"生成PDF报告失败: {e}")
                # 如果转换失败，使用直接生成方式
                try:
                    exporter.generate_vulnerability_pdf(analysis_result, output_path)
                    logger.info(f"PDF报告已直接生成: {output_path}")
                except Exception as e2:
                    logger.error(f"直接生成PDF报告失败: {e2}")
                    raise

        # 导出模块以供使用
        return generate_pdf_report

    except ImportError as e:
        logger.error(f"无法导入HackerOne工作流模块: {e}")
        return None


def add_pdf_export_to_batch_analyzer() -> None:
    """为批量APK分析工具添加PDF导出功能"""
    try:
        # 导入批量分析模块
        from batch_analyze_apks import generate_html_report

        # 定义PDF报告生成函数
        def generate_pdf_report(summary_data: Dict[str, Any], output_path: str) -> None:
            """
            生成PDF格式的批量分析报告

            Args:
                summary_data: 分析摘要数据
                output_path: 输出文件路径
            """
            # 首先生成HTML报告（使用同样的逻辑）
            html_path = os.path.splitext(output_path)[0] + ".html"
            generate_html_report(summary_data, html_path)

            # 将HTML转换为PDF
            exporter = PdfReportExporter()
            try:
                pdf_path = exporter.html_to_pdf(html_path, output_path)
                logger.info(f"PDF报告已生成: {pdf_path}")
            except Exception as e:
                logger.error(f"生成PDF报告失败: {e}")
                # 如果转换失败，使用直接生成方式
                try:
                    exporter.generate_batch_analysis_pdf(summary_data, output_path)
                    logger.info(f"PDF报告已直接生成: {output_path}")
                except Exception as e2:
                    logger.error(f"直接生成PDF报告失败: {e2}")
                    raise

        # 导出模块以供使用
        return generate_pdf_report

    except ImportError as e:
        logger.error(f"无法导入批量分析模块: {e}")
        return None


def main() -> int:
    """主函数"""
    parser = argparse.ArgumentParser(description="PDF报告导出工具")

    # 添加命令行参数
    parser.add_argument("-f", "--file", help="要转换的HTML或JSON文件路径")
    parser.add_argument("-d", "--directory", help="要处理的目录路径")
    parser.add_argument("-o", "--output", help="输出PDF文件或目录路径")
    parser.add_argument("-s", "--summary", help="处理批量分析摘要文件")
    parser.add_argument("-r", "--recursive", action="store_true", help="递归搜索子目录")
    parser.add_argument("-p", "--pattern", default="*_analysis.json", help="文件名匹配模式")
    parser.add_argument("-l", "--language", default="zh-CN", help="报告语言代码")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出详细日志")

    # 解析命令行参数
    args = parser.parse_args()

    # 设置日志级别
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # 创建导出器
    exporter = PdfReportExporter(args.output, args.language)

    try:
        # 处理单个文件
        if args.file:
            if args.file.endswith(".html"):
                output_path = args.output or os.path.splitext(args.file)[0] + ".pdf"
                pdf_path = exporter.html_to_pdf(args.file, output_path)
                print(f"PDF报告已生成: {pdf_path}")
            else:
                output_path = args.output or os.path.splitext(args.file)[0] + ".pdf"
                pdf_path = exporter.convert_result_to_pdf(args.file, output_path)
                print(f"PDF报告已生成: {pdf_path}")

        # 处理目录
        elif args.directory:
            pdf_files = exporter.export_all_reports(args.directory, args.pattern, args.recursive)
            print(f"成功导出 {len(pdf_files)} 个PDF报告")

        # 处理摘要文件
        elif args.summary:
            output_path = args.output or os.path.splitext(args.summary)[0] + ".pdf"
            pdf_path = exporter.export_batch_summary(args.summary, output_path)
            print(f"摘要PDF报告已生成: {pdf_path}")

        else:
            parser.print_help()

    except Exception as e:
        print(f"错误: {e}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
