#!/usr/bin/env python3

"""
二进制分析通用功能包

此包提供与特定二进制格式无关的通用分析功能，用于增强所有二进制分析器的能力。
包含安全评分、漏洞扫描、字符串分析等功能。

作者: Claude
日期: 2025-04-06
"""

from .common_analyzer import (
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    RISK_NONE,
    CompositeAnalyzer,
    InsecureFunctionDetector,
    SecurityScoreEvaluator,
    StringAnalyzer,
    VulnerabilityScanner,
    analyze_binary,
)


__all__ = [
    "SecurityScoreEvaluator",
    "VulnerabilityScanner",
    "InsecureFunctionDetector",
    "StringAnalyzer",
    "CompositeAnalyzer",
    "analyze_binary",
    "RISK_NONE",
    "RISK_LOW",
    "RISK_MEDIUM",
    "RISK_HIGH",
    "RISK_CRITICAL",
]
