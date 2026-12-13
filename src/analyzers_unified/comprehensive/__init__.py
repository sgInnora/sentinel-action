"""
全量APK分析框架
==============

整合静态和动态分析能力，提供APK的全方位安全分析。

主要组件:
- ComprehensiveAPKAnalyzer: APK综合分析器
- StaticAnalysisEngine: 静态分析引擎
- SecurityCheckEngine: 安全检查引擎
- AdvancedAnalysisEngine: 高级分析引擎
- AnalysisFusionEngine: 分析结果融合引擎
"""

from .advanced_analysis_engine import AdvancedAnalysisEngine
from .analysis_fusion_engine import AnalysisFusionEngine
from .comprehensive_analyzer import ComprehensiveAPKAnalyzer
from .security_check_engine import SecurityCheckEngine
from .static_analysis_engine import StaticAnalysisEngine


__all__ = [
    "ComprehensiveAPKAnalyzer",
    "StaticAnalysisEngine",
    "SecurityCheckEngine",
    "AdvancedAnalysisEngine",
    "AnalysisFusionEngine",
]

__version__ = "0.3.8-beta"
