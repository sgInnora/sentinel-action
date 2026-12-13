#!/usr/bin/env python3
"""
二进制差异分析模块

提供用于比较和分析不同版本二进制文件差异的工具，支持函数级别的变更识别、
补丁分析和安全修复评估。
"""

from .binary_differ import BinaryDiff, BinaryDiffer, DiffType, FunctionDiff


__all__ = ["BinaryDiffer", "BinaryDiff", "FunctionDiff", "DiffType"]
