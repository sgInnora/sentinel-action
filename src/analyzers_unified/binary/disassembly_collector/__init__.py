"""
反汇编和调试资源收集模块

该模块用于自动收集和整理各种二进制文件的反汇编和调试信息，
为漏洞分析和特征提取提供数据源。
"""

from .collector import DebugResourceCollector, DisassemblyCollector


__all__ = ["DisassemblyCollector", "DebugResourceCollector"]
