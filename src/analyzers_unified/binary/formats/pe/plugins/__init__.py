#!/usr/bin/env python3
"""
PE文件分析插件包

此包包含了用于分析PE文件的各种插件，如反调试技术检测、恶意行为分析等。
"""

import importlib
import inspect
import os
from typing import List, Type

from src.analyzers_unified.binary.plugins import BinaryAnalysisPlugin


# 当前目录
_current_dir = os.path.dirname(os.path.abspath(__file__))

# 插件列表，会在模块加载时自动填充
plugins = []


def _discover_plugins() -> None:
    """发现当前目录下的所有插件"""
    global plugins

    # 遍历当前目录中的所有Python文件
    for file in os.listdir(_current_dir):
        if file.endswith(".py") and not file.startswith("__"):
            try:
                # 导入模块
                module_name = file[:-3]  # 去掉.py后缀
                module = importlib.import_module(
                    f"src.analyzers_unified.binary.formats.pe.plugins.{module_name}"
                )

                # 查找模块中的插件类
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    # 检查是否是BinaryAnalysisPlugin的子类，但不是BinaryAnalysisPlugin本身
                    if (
                        issubclass(obj, BinaryAnalysisPlugin)
                        and obj.__module__ == module.__name__
                        and obj is not BinaryAnalysisPlugin
                    ):
                        # 实例化插件并添加到列表
                        plugin_instance = obj()
                        plugins.append(plugin_instance)
                        print(f"已加载PE插件: {name}")
            except Exception as e:
                print(f"加载PE插件 {file} 时出错: {e!s}")


# 自动发现并注册插件
_discover_plugins()

# 导出的插件列表
__all__ = ["plugins"]
