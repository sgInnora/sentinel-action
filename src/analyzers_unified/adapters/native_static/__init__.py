#!/usr/bin/env python3

"""
原生静态分析器适配器
==================

提供原生Python实现的静态分析功能，完全替代Ghidra。
"""

from .adapter import NativeStaticAdapter, create_native_static_adapter


__all__ = ["NativeStaticAdapter", "create_native_static_adapter"]
