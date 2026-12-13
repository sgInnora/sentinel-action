#!/usr/bin/env python3
"""
统一分析器模块

整合了analysis和binary_analysis中的重复模块，提供统一的分析器接口。

使用延迟导入(lazy import)避免导入时链式错误。
"""

import sys
from typing import Any


__all__ = [
    "APKAnalyzer",
    "PEAnalyzer",
    "ELFAnalyzer",
    "BaseAnalyzer",
    "AIEnhancedAnalyzer",
    "AIIntegrationManager",
    "ai_integration_manager",
    "AIEnhancedAPKAnalyzer",
    "AnalysisStatus",
    "AnalysisType",
    "SeverityLevel",
    "AnalysisResult",
    "Finding",
]

__version__ = "0.8.0"
__author__ = "Innora-Sentinel Team"


def __getattr__(name: str) -> Any:
    """延迟导入(lazy import)：按需加载模块"""
    _lazy_imports = {
        "APKAnalyzer": ("formats.apk.apk_analyzer", "APKAnalyzer"),
        "PEAnalyzer": ("formats.pe.pe_analyzer", "PEAnalyzer"),
        "ELFAnalyzer": ("formats.elf.elf_analyzer", "ELFAnalyzer"),
        "BaseAnalyzer": ("core.base_analyzer", "BaseAnalyzer"),
        "AIEnhancedAnalyzer": ("core.ai_enhanced_analyzer", "AIEnhancedAnalyzer"),
        "AIIntegrationManager": ("core.ai_integration", "AIIntegrationManager"),
        "ai_integration_manager": ("core.ai_integration", "ai_integration_manager"),
        "AIEnhancedAPKAnalyzer": ("formats.apk.ai_apk_analyzer", "AIEnhancedAPKAnalyzer"),
        "AnalysisStatus": ("models.base_models", "AnalysisStatus"),
        "AnalysisType": ("models.base_models", "AnalysisType"),
        "SeverityLevel": ("models.base_models", "SeverityLevel"),
        "AnalysisResult": ("models.base_models", "AnalysisResult"),
        "Finding": ("models.base_models", "Finding"),
    }

    if name in _lazy_imports:
        module_path, attr_name = _lazy_imports[name]
        try:
            module = __import__(
                f"src.analyzers_unified.{module_path}",
                fromlist=[attr_name],
            )
            return getattr(module, attr_name)
        except (ImportError, AttributeError) as e:
            raise AttributeError(f"无法导入 {name} (from {module_path}): {e}") from e

    raise AttributeError(f"模块 'src.analyzers_unified' 没有属性 '{name}'")
