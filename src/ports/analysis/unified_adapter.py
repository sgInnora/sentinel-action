#!/usr/bin/env python3

"""
统一分析器适配器

提供向后兼容性，允许通过src.core.unified_analyzer路径访问UnifiedApkAnalyzer
"""

import importlib
import logging
import os
import sys
from typing import Any, Dict, Optional


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("unified_analyzer_adapter")

try:
    # 尝试导入新的适配器
    from src.adapters.analysis import UnifiedAnalyzerAdapter

    # 创建适配器实例
    UnifiedApkAnalyzer = UnifiedAnalyzerAdapter()
    logger.info("成功导入UnifiedAnalyzerAdapter并创建实例")
except ImportError as e:
    logger.error(f"导入UnifiedAnalyzerAdapter失败: {e!s}")

    # 尝试导入原始分析器
    try:
        from src.analyzers_unified.binary.unified_apk_analyzer import UnifiedAPKAnalyzer

        # 重命名为兼容的名称
        UnifiedApkAnalyzer = UnifiedAPKAnalyzer
        logger.info("回退到原始UnifiedAPKAnalyzer")
    except ImportError as e2:
        logger.error(f"导入UnifiedAPKAnalyzer失败: {e2!s}")

        # 创建一个简单的模拟类作为后备
        class UnifiedApkAnalyzer:
            """兼容性类以防真实分析器不可用"""

            def __init__(self, *args: Any, **kwargs: Any) -> None:
                logger.warning("使用模拟版UnifiedApkAnalyzer - 真实分析器不可用")

            def analyze(self, apk_path: Any, options: Optional[Any] = None) -> Any:
                """模拟分析方法"""
                return {
                    "error": "无法加载真实分析器模块，请确保src.analyzers_unified.binary.unified_apk_analyzer或src.adapters.analysis可用",
                    "apk_path": apk_path,
                    "options": options or {},
                }
