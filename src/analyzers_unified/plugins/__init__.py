#!/usr/bin/env python3

"""
Radare2 插件系统
==============

基于Radare2的插件架构优化，支持三大类插件：
1. architectures/ - CPU架构支持扩展
2. formats/ - 文件格式支持增强
3. analysis/ - 分析插件库

Phase 11.3 完成日期: 2025-05-29
"""

from .plugin_base import PluginPriority, PluginType, RadarePluginBase
from .plugin_manager import RadarePluginManager
from .plugin_registry import PluginRegistry


__all__ = [
    "RadarePluginBase",
    "PluginType",
    "PluginPriority",
    "RadarePluginManager",
    "PluginRegistry",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel Team"
