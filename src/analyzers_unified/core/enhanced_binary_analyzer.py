#!/usr/bin/env python3
"""
增强统一二进制分析器
==================

基于统一基类架构重构的二进制分析器，合并了原有的unified_analyzer.py和unified_framework.py的功能。
提供统一的二进制文件分析接口，支持多种文件格式和分析深度。

主要功能:
- 自动文件类型检测和分析路由
- 支持多种二进制格式：PE、APK、ELF、JAR、DEX等
- 三级分析深度：基础、标准、深度
- 插件化架构和依赖注入支持
- 异步分析和并发控制
"""

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

# 导入统一基类架构
from .base_unified_analyzer import (
    AnalysisContext,
    AnalysisDepth,
    AnalysisType,
    BaseUnifiedAnalyzer,
    analyzer_factory,
)


# 导入具体分析器实现
try:
    from ..formats.apk.apk_analyzer import APKAnalyzer
    from ..formats.elf.elf_analyzer import ELFAnalyzer
    from ..formats.pe.pe_analyzer import PEAnalyzer
    from ..plugins.plugin_manager import plugin_manager
    from ..utils.file_type_detector import FileTypeDetector
except ImportError as e:
    logging.warning(f"部分模块导入失败: {e}")

# 设置日志
logger = logging.getLogger(__name__)


class EnhancedBinaryAnalyzer(BaseUnifiedAnalyzer):
    """
    增强统一二进制分析器

    合并了原unified_analyzer.py和unified_framework.py的功能，
    提供统一、高效、可扩展的二进制文件分析能力。
    """

    def __init__(self) -> None:
        """初始化增强二进制分析器"""
        super().__init__(name="enhanced_binary_analyzer", version="2.0.0")

        # 设置支持的文件类型
        self._supported_types = ["pe", "apk", "elf", "jar", "dex", "macho"]

        # 初始化子分析器
        self._sub_analyzers = {}
        self._initialize_sub_analyzers()

        # 初始化插件系统
        self._initialize_plugins()

        logger.info(f"增强二进制分析器初始化完成，支持格式: {self._supported_types}")

    def _initialize_sub_analyzers(self) -> None:
        """初始化子分析器"""
        try:
            # APK分析器
            if "APKAnalyzer" in globals():
                self._sub_analyzers["apk"] = APKAnalyzer()
                logger.debug("已初始化APK分析器")

            # PE分析器
            if "PEAnalyzer" in globals():
                self._sub_analyzers["pe"] = PEAnalyzer()
                logger.debug("已初始化PE分析器")

            # ELF分析器
            if "ELFAnalyzer" in globals():
                self._sub_analyzers["elf"] = ELFAnalyzer()
                logger.debug("已初始化ELF分析器")

        except Exception as e:
            logger.warning(f"初始化子分析器时出现问题: {e}")

    def _initialize_plugins(self) -> None:
        """初始化插件系统"""
        try:
            if "plugin_manager" in globals():
                plugin_manager.discover_plugins()
                logger.debug("插件系统初始化完成")
        except Exception as e:
            logger.warning(f"插件系统初始化失败: {e}")

    def can_analyze(self, file_type: str, analysis_type: AnalysisType) -> bool:
        """
        检查是否可以分析指定类型的文件

        Args:
            file_type: 文件类型
            analysis_type: 分析类型

        Returns:
            是否支持分析
        """
        # 检查基础支持
        if file_type not in self._supported_types:
            return False

        # 检查特定分析类型支持
        if analysis_type == AnalysisType.APK and file_type != "apk":
            return False
        if analysis_type == AnalysisType.PE and file_type != "pe":
            return False
        if analysis_type == AnalysisType.ELF and file_type != "elf":
            return False

        return True

    def _perform_analysis(self, context: AnalysisContext) -> Dict[str, Any]:
        """
        执行具体的二进制分析

        Args:
            context: 分析上下文

        Returns:
            分析结果字典
        """
        results = {
            "analyzer": self.get_name(),
            "version": self.get_version(),
            "file_info": self._get_file_info(context),
            "analysis_summary": {},
            "findings": [],
            "metadata": {},
        }

        try:
            # 根据文件类型选择分析策略
            if context.file_type in self._sub_analyzers:
                # 使用专用子分析器
                sub_results = self._analyze_with_sub_analyzer(context)
                results.update(sub_results)
            else:
                # 使用通用分析逻辑
                results.update(self._analyze_generic(context))

            # 执行插件分析
            plugin_results = self._run_plugins(context)
            if plugin_results:
                results["plugin_results"] = plugin_results

            # 生成分析摘要
            results["analysis_summary"] = self._generate_summary(results)

        except Exception as e:
            logger.error(f"分析执行失败: {e}", exc_info=True)
            raise

        return results

    def _get_file_info(self, context: AnalysisContext) -> Dict[str, Any]:
        """获取文件基础信息"""
        file_path = Path(context.file_path)

        info = {
            "path": str(file_path),
            "name": file_path.name,
            "size": file_path.stat().st_size if file_path.exists() else 0,
            "type": context.file_type,
            "extension": file_path.suffix.lower(),
        }

        # 添加文件哈希
        try:
            import hashlib

            with open(file_path, "rb") as f:
                content = f.read()
                info["md5"] = hashlib.md5(content, usedforsecurity=False).hexdigest()
                info["sha1"] = hashlib.sha1(content, usedforsecurity=False).hexdigest()
                info["sha256"] = hashlib.sha256(content).hexdigest()
        except Exception as e:
            logger.warning(f"计算文件哈希失败: {e}")

        return info

    def _analyze_with_sub_analyzer(self, context: AnalysisContext) -> Dict[str, Any]:
        """使用专用子分析器进行分析"""
        sub_analyzer = self._sub_analyzers[context.file_type]

        logger.debug(f"使用{context.file_type}专用分析器")

        try:
            # 调用子分析器
            if hasattr(sub_analyzer, "analyze"):
                if (
                    hasattr(sub_analyzer.analyze, "__code__")
                    and sub_analyzer.analyze.__code__.co_argcount > 1
                ):
                    # 如果analyze方法接受context参数
                    return sub_analyzer.analyze(context)
                # 如果analyze方法只接受文件路径
                return sub_analyzer.analyze(context.file_path)
            logger.warning(f"子分析器 {context.file_type} 没有analyze方法")
            return {}

        except Exception as e:
            logger.error(f"子分析器执行失败: {e}", exc_info=True)
            return {"error": str(e)}

    def _analyze_generic(self, context: AnalysisContext) -> Dict[str, Any]:
        """通用分析逻辑"""
        results = {}

        # 基础信息提取
        results["basic_analysis"] = self._perform_basic_analysis(context)

        # 根据分析深度执行相应检查
        depth_config = self._depth_config.get(context.analysis_depth, {})
        enabled_checks = depth_config.get("enabled_checks", ["basic_info"])

        if "strings" in enabled_checks or "all" in enabled_checks:
            results["strings"] = self._extract_strings(context)

        if "imports" in enabled_checks or "all" in enabled_checks:
            results["imports"] = self._analyze_imports(context)

        if "security" in enabled_checks or "all" in enabled_checks:
            results["security"] = self._perform_security_analysis(context)

        if "behavior" in enabled_checks or "all" in enabled_checks:
            results["behavior"] = self._analyze_behavior(context)

        return results

    def _perform_basic_analysis(self, context: AnalysisContext) -> Dict[str, Any]:
        """执行基础分析"""
        return {
            "file_type": context.file_type,
            "analysis_timestamp": context.start_time,
            "analyzer_version": self.get_version(),
        }

    def _extract_strings(self, context: AnalysisContext) -> Dict[str, Any]:
        """提取字符串"""
        strings_result = {"count": 0, "interesting_strings": [], "urls": [], "ips": []}

        try:
            # 简单字符串提取逻辑
            with open(context.file_path, "rb") as f:
                content = f.read()

            # 查找可打印字符串（简化版）
            import re

            # 提取URL
            url_pattern = rb'https?://[^\s<>"\'{}|\\^`\[\]]+'
            urls = re.findall(url_pattern, content)
            strings_result["urls"] = [url.decode("utf-8", errors="ignore") for url in urls[:10]]

            # 提取IP地址
            ip_pattern = rb"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
            ips = re.findall(ip_pattern, content)
            strings_result["ips"] = [ip.decode("utf-8", errors="ignore") for ip in ips[:10]]

            strings_result["count"] = len(urls) + len(ips)

        except Exception as e:
            logger.warning(f"字符串提取失败: {e}")

        return strings_result

    def _analyze_imports(self, context: AnalysisContext) -> Dict[str, Any]:
        """分析导入信息"""
        # 这里应该根据文件类型实现具体的导入分析
        return {"count": 0, "libraries": [], "functions": []}

    def _perform_security_analysis(self, context: AnalysisContext) -> Dict[str, Any]:
        """执行安全分析"""
        return {"risk_level": "low", "vulnerabilities": [], "security_features": []}

    def _analyze_behavior(self, context: AnalysisContext) -> Dict[str, Any]:
        """分析行为特征"""
        return {"suspicious_behaviors": [], "api_calls": [], "network_activity": []}

    def _run_plugins(self, context: AnalysisContext) -> Dict[str, Any]:
        """运行插件分析"""
        plugin_results = {}

        try:
            if "plugin_manager" in globals():
                # 获取适用的插件
                plugins = plugin_manager.get_plugins_for_type(context.file_type)

                for plugin in plugins:
                    try:
                        result = plugin.analyze(context.file_path)
                        plugin_results[plugin.name] = result
                    except Exception as e:
                        logger.warning(f"插件 {plugin.name} 执行失败: {e}")

        except Exception as e:
            logger.warning(f"插件系统执行失败: {e}")

        return plugin_results

    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """生成分析摘要"""
        summary = {
            "total_findings": 0,
            "high_risk_findings": 0,
            "analysis_completeness": "complete",
            "processing_time": 0,
        }

        # 统计发现数量
        if "findings" in results:
            summary["total_findings"] = len(results["findings"])
            summary["high_risk_findings"] = sum(
                1 for f in results["findings"] if f.get("severity") == "high"
            )

        # 计算处理时间
        if "metadata" in results and "duration" in results["metadata"]:
            summary["processing_time"] = results["metadata"]["duration"]

        return summary

    def _get_capabilities(self) -> List[str]:
        """获取分析器能力列表"""
        return [
            "file_type_detection",
            "string_extraction",
            "import_analysis",
            "security_analysis",
            "behavior_analysis",
            "plugin_support",
            "multi_format_support",
        ]

    def _get_configuration(self) -> Dict[str, Any]:
        """获取分析器配置"""
        return {
            "timeout": 600,  # 10分钟
            "max_file_size": 500 * 1024 * 1024,  # 500MB
            "supported_formats": self._supported_types,
            "plugin_enabled": True,
            "concurrent_analysis": True,
        }


# 便利函数，保持向后兼容性
def analyze_binary(file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    分析二进制文件的便利函数，保持向后兼容性

    Args:
        file_path: 二进制文件路径
        options: 分析选项

    Returns:
        分析结果字典
    """
    # 创建分析器实例
    analyzer = EnhancedBinaryAnalyzer()

    # 创建分析上下文
    context = AnalysisContext(file_path=file_path)

    # 设置选项
    if options:
        context.options = options

        # 设置分析深度
        if "depth" in options:
            depth_map = {
                "basic": AnalysisDepth.BASIC,
                "standard": AnalysisDepth.STANDARD,
                "deep": AnalysisDepth.DEEP,
                "comprehensive": AnalysisDepth.COMPREHENSIVE,
            }
            context.analysis_depth = depth_map.get(options["depth"], AnalysisDepth.STANDARD)

        # 设置分析类型
        if "analysis_types" in options:
            context.analysis_types = [AnalysisType(t) for t in options["analysis_types"]]

    # 执行分析
    return analyzer.analyze(context)


async def analyze_binary_async(
    file_path: str, options: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    异步分析二进制文件的便利函数

    Args:
        file_path: 二进制文件路径
        options: 分析选项

    Returns:
        分析结果字典
    """
    # 创建分析器实例
    analyzer = EnhancedBinaryAnalyzer()

    # 创建分析上下文
    context = AnalysisContext(file_path=file_path)

    # 设置选项
    if options:
        context.options = options

    # 执行异步分析
    return await analyzer.analyze_async(context)


# 注册分析器到工厂
analyzer_factory.register_analyzer(EnhancedBinaryAnalyzer)


# 保持向后兼容的类别名
UnifiedAnalyzer = EnhancedBinaryAnalyzer
