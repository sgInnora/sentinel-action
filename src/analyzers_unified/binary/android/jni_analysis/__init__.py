"""
JNI analysis module for Android binaries.

This module provides specialized tools for analyzing Java Native Interface (JNI)
implementations in Android applications, including function mapping, security analysis,
and vulnerability detection.
"""

from .jni_analyzer import JNIAnalysisResult, JNIAnalyzer, JNIFunctionMapping


__all__ = ["JNIAnalyzer", "JNIAnalysisResult", "JNIFunctionMapping"]
