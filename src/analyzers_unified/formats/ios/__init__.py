"""
iOS格式分析器模块

提供统一的iOS应用分析功能，包括IPA文件分析、静态分析、动态分析等。
集成到analyzers_unified框架中，提供企业级iOS安全分析能力。

主要功能:
- IPA文件解析和提取
- 静态代码分析
- 动态行为分析
- 安全漏洞检测
- MASVS合规检查
- 专业报告生成

作者: Claude
日期: 2025-06-07
版本: 1.0.0
"""

from .ios_analyzer import IOSAnalyzer
from .ipa_analyzer import IPAAnalyzer


__all__ = ["IOSAnalyzer", "IPAAnalyzer"]

__version__ = "0.3.8-beta"
