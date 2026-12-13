"""
iOS沙盒分析模块

提供iOS应用沙盒数据分析和沙盒隔离绕过检测功能。

作者: Claude
日期: 2025-05-28
版本: 0.1.0
"""

from .sandbox_analysis_manager import SandboxAnalysisManager
from .sandbox_bypass_detector import BypassTechnique, SandboxBypassDetector, SeverityLevel
from .sandbox_data_analyzer import FileType, ProtectionClass, SandboxDataAnalyzer, SensitivityLevel


__all__ = [
    "SandboxDataAnalyzer",
    "SandboxBypassDetector",
    "SandboxAnalysisManager",
    "SensitivityLevel",
    "FileType",
    "ProtectionClass",
    "BypassTechnique",
    "SeverityLevel",
]
