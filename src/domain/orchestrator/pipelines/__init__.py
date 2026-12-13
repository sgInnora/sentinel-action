"""
Analysis Pipelines - 预定义的分析管道
======================================

包含各种已编排的分析管道，使用DSL定义。

Available Pipelines:
- APKFullPipeline: 完整APK分析 (解包 → 静态 → 动态 → AI → 报告)
"""

from .apk_full_pipeline import APKFullPipeline, create_apk_full_pipeline


__all__ = [
    "APKFullPipeline",
    "create_apk_full_pipeline",
]
