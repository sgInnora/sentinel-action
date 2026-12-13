#!/usr/bin/env python3
"""
ELF 分析插件系统

这个模块提供了用于增强 ELF 文件分析的插件系统基础结构。
所有的 ELF 分析插件都应该实现 enhance_elf_analysis 函数。
"""

from collections.abc import Callable
from typing import Any, Dict, List, Optional


# 定义插件函数类型
ElfAnalysisPluginFunc = Callable[[str], List[Dict[str, Any]]]
