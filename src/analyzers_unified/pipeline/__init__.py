"""
AnalysisPipeline - 端到端分析编排层
====================================

将 Innora-Sentinel 各功能模块串联为完整的分析工作流。
支持 APK/ELF/PE/Mach-O 端到端深度分析。

架构:
    AnalysisPipeline → [Stage1, Stage2, ...] → PipelineContext → Report

使用方式:
    pipeline = AnalysisPipeline(config)
    result = await pipeline.run("/path/to/target")

版本: 0.3.7-beta
"""

from .context import PipelineConfig, PipelineContext, StageStatus
from .pipeline import AnalysisPipeline


__all__ = [
    "PipelineContext",
    "PipelineConfig",
    "StageStatus",
    "AnalysisPipeline",
]
