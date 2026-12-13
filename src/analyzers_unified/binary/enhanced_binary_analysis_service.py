#!/usr/bin/env python3
"""
增强的二进制分析服务
--------------------

集成了AI增强的APK分析器与传统二进制分析系统，
提供统一的分析入口点，同时保留传统分析系统的能力。
"""

import asyncio
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from src.ai_enhanced_apk_analyzer import AIEnhancedAPKAnalyzer
from src.analyzers_unified.binary.android.apk_analyzer import APKAnalyzer
from src.analyzers_unified.binary.core.binary_analyzer import BinaryAnalyzer
from src.api.services.analysis_service import AnalysisService


# 配置日志
logger = logging.getLogger(__name__)


class EnhancedBinaryAnalysisService:
    """
    增强的二进制分析服务

    集成了AI增强分析器和传统分析流程，为不同类型的二进制文件提供统一的分析接口。
    """

    def __init__(self, use_ai: bool = True) -> None:
        """
        初始化增强的二进制分析服务

        Args:
            use_ai: 是否使用AI增强分析功能，默认为True
        """
        self.use_ai = use_ai
        self.ai_analyzer = AIEnhancedAPKAnalyzer() if use_ai else None
        self.apk_analyzer = APKAnalyzer()
        self.binary_analyzer = BinaryAnalyzer()
        self.analysis_service = AnalysisService()

        logger.info(f"增强的二进制分析服务已初始化，AI增强功能状态: {use_ai}")

    async def analyze_binary(
        self, binary_path: str, analysis_type: str = "full", output_dir: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        统一的二进制分析入口点

        Args:
            binary_path: 二进制文件路径
            analysis_type: 分析类型 ("full", "quick", "security", "performance")
            output_dir: 分析结果输出目录，如果为None则使用默认目录

        Returns:
            Dict[str, Any]: 分析结果
        """
        # 验证文件存在
        if not os.path.exists(binary_path):
            error_msg = f"文件不存在: {binary_path}"
            logger.error(error_msg)
            return {"error": error_msg}

        # 确定输出目录
        if output_dir is None:
            output_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "analysis_results"
            )

        os.makedirs(output_dir, exist_ok=True)

        # 确定文件类型
        file_path = Path(binary_path)
        file_ext = file_path.suffix.lower()

        try:
            # APK文件特殊处理
            if file_ext == ".apk":
                logger.info(f"开始分析APK文件: {binary_path}")

                # 使用AI增强分析器(如果启用)
                if self.use_ai and self.ai_analyzer:
                    logger.info("使用AI增强分析器")
                    result = await self.ai_analyzer.analyze_apk(binary_path)
                else:
                    logger.info("使用传统APK分析器")
                    result = await self.apk_analyzer.analyze(binary_path, analysis_type)

                # 注册结果到分析服务
                self.analysis_service.register_results(binary_path, result)

                return result

            # 其他二进制文件
            logger.info(f"开始分析二进制文件: {binary_path}")
            result = await self.binary_analyzer.analyze(binary_path, analysis_type)

            # 注册结果到分析服务
            self.analysis_service.register_results(binary_path, result)

            return result

        except Exception as e:
            error_msg = f"分析文件时出错: {e!s}"
            logger.error(error_msg, exc_info=True)
            return {"error": error_msg, "exception": str(e)}

    async def batch_analyze(
        self, binary_paths: List[str], analysis_type: str = "full"
    ) -> Dict[str, Dict[str, Any]]:
        """
        批量分析多个二进制文件

        Args:
            binary_paths: 二进制文件路径列表
            analysis_type: 分析类型 ("full", "quick", "security", "performance")

        Returns:
            Dict[str, Dict[str, Any]]: 以文件路径为键的分析结果字典
        """
        results = {}

        # 创建分析任务
        tasks = [self.analyze_binary(path, analysis_type) for path in binary_paths]

        # 并行执行所有任务
        completed_results = await asyncio.gather(*tasks, return_exceptions=True)

        # 整理结果
        for path, result in zip(binary_paths, completed_results):
            if isinstance(result, Exception):
                results[path] = {"error": f"分析失败: {result!s}"}
            else:
                results[path] = result

        return results

    def toggle_ai_enhancement(self, enabled: bool = True) -> None:
        """
        启用或禁用AI增强功能

        Args:
            enabled: 是否启用AI增强，默认为True
        """
        if enabled and not self.use_ai:
            self.use_ai = True
            self.ai_analyzer = AIEnhancedAPKAnalyzer()
            logger.info("AI增强功能已启用")
        elif not enabled and self.use_ai:
            self.use_ai = False
            self.ai_analyzer = None
            logger.info("AI增强功能已禁用")

    def get_recent_analysis_results(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        获取最近的分析结果

        Args:
            limit: 返回结果的最大数量

        Returns:
            List[Dict[str, Any]]: 最近的分析结果列表
        """
        return self.analysis_service.get_recent_results(limit)
