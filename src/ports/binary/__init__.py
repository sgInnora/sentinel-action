#!/usr/bin/env python3
"""
二进制分析适配器模块

提供与旧版二进制分析系统的兼容层
"""

try:
    from .binary_adapter import BinaryAnalyzerFactory, BinaryFormatAnalyzer

    __all__ = ["BinaryAnalyzerFactory", "BinaryFormatAnalyzer"]
except ImportError:
    __all__ = []
