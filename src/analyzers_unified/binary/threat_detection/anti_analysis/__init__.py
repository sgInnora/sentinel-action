"""
Anti-Analysis Detection Module for Rever-APK.

This module provides detection capabilities for anti-debugging, anti-VM,
and other anti-analysis techniques commonly used in malware.

Author: Rever-APK Team
Date: 2025-04-06
"""

from .anti_debug_detector import (
    AntiAnalysisEvidence,
    AntiDebugDetector,
    AntiDebugType,
    AntiVMType,
    analyze_binary,
)


__all__ = [
    "AntiDebugType",
    "AntiVMType",
    "AntiAnalysisEvidence",
    "AntiDebugDetector",
    "analyze_binary",
]
