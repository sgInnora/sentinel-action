"""
iOS分析核心模块

提供iOS应用安全分析的核心组件，包括适配器框架、沙盒分析和安全检查引擎。

作者: Claude
日期: 2025-04-30
"""

from .ios_adapter_framework import IOSAdapterFramework
from .sandbox_analysis_manager import SandboxAnalysisManager
from .security_check_engine import SecurityCheckEngine


__version__ = "0.3.8-beta"
