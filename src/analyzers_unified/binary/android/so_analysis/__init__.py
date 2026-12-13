"""
SO library analysis module for Android binaries.

This module provides specialized tools for analyzing Android native libraries (.so files),
including symbol resolution, function analysis, vulnerability detection, and more.
"""

from .so_library_analyzer import SOLibraryAnalysisResult, SOLibraryAnalyzer, SOLibraryType


__all__ = ["SOLibraryAnalyzer", "SOLibraryAnalysisResult", "SOLibraryType"]
