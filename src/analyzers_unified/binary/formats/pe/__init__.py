#!/usr/bin/env python3
"""
PE文件分析模块

此模块实现了PE文件格式的分析功能，包括静态特征提取、行为分析、漏洞检测等。
"""

from .analyzer import PEAnalyzer


__all__ = ["PEAnalyzer"]
