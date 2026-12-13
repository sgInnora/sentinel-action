#!/usr/bin/env python3

"""
二进制分析工具包

此包含公共的二进制分析工具函数和类，用于支持各种分析器的实现。

作者: Claude
日期: 2025-04-06
"""

from .entropy_calculator import (
    analyze_section_entropy,
    calculate_entropy,
    calculate_file_entropy,
    calculate_file_section_entropy,
    is_probably_packed,
)

# 导入文件类型检测器
from .file_type_detector import FileTypeDetector
from .string_classifier import (
    STRING_CLASS_API_KEY,
    STRING_CLASS_COMMAND,
    STRING_CLASS_CONFIG,
    STRING_CLASS_CREDENTIAL,
    STRING_CLASS_CRYPTO,
    STRING_CLASS_EMAIL,
    STRING_CLASS_IP,
    STRING_CLASS_PATH,
    STRING_CLASS_REGISTRY,
    STRING_CLASS_SENSITIVE,
    STRING_CLASS_UNKNOWN,
    STRING_CLASS_URL,
    classify_string,
    find_sensitive_strings,
    is_suspicious_string,
)
