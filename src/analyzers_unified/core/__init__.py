#!/usr/bin/env python3
"""
analyzers_unified.core 包

Re-export核心类，避免循环导入。
BaseAnalyzer定义在base_analyzer.py中。
"""

from .base_analyzer import BaseAnalyzer
from .signature_verifier import (
    SignatureSchemeResult,
    check_janus_vulnerability,
    detect_signature_schemes,
)


try:
    from .models import AnalysisContext, AnalysisResult, SecurityIssue
except ImportError:
    AnalysisResult = None
    SecurityIssue = None
    AnalysisContext = None

__all__ = [
    "BaseAnalyzer",
    "AnalysisResult",
    "SecurityIssue",
    "AnalysisContext",
    "SignatureSchemeResult",
    "check_janus_vulnerability",
    "detect_signature_schemes",
]
