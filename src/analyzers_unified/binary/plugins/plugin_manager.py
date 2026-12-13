#!/usr/bin/env python3
"""
插件管理模块

提供统一的插件加载、管理和发现功能，支持各种文件格式的分析插件。
"""

import importlib
import importlib.util
import inspect
import logging
import os
import sys
from typing import Any, Dict, List, Optional, Set, Type


try:
    # Try relative import first
    from . import BinaryAnalysisPlugin, PluginRegistry
except (ImportError, ValueError):
    # Fall back to absolute import
    from src.analyzers_unified.binary.plugins import BinaryAnalysisPlugin, PluginRegistry

# 设置日志
logger = logging.getLogger("binary_analyzer.plugin_manager")


class PluginManager:
    """插件管理器，负责发现、加载和管理插件"""

    def __init__(self) -> None:
        """初始化插件管理器"""
        self.registry = PluginRegistry()
        self.loaded_plugins = {}  # 按类型组织的已加载插件实例

    def discover_plugins(self, search_paths: Optional[List[str]] = None) -> None:
        """发现可用的插件

        Args:
            search_paths: 要搜索的路径列表，如果未指定，则使用默认路径
        """
        if not search_paths:
            # 默认插件目录
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            search_paths = [
                os.path.join(base_dir, "formats", "pe", "plugins"),
                os.path.join(base_dir, "formats", "apk", "plugins"),
                os.path.join(base_dir, "formats", "elf", "plugins"),
                os.path.join(base_dir, "plugins"),
            ]

        for path in search_paths:
            if os.path.exists(path):
                self.registry.discover_plugins(path)
                logger.info(f"从 {path} 发现插件")

    def load_plugins(self, format_type: str) -> List[BinaryAnalysisPlugin]:
        """加载指定格式的所有插件

        Args:
            format_type: 文件格式类型，如 "pe"、"apk"、"elf" 等

        Returns:
            加载的插件实例列表
        """
        # 如果已经加载过，直接返回
        if format_type in self.loaded_plugins:
            return self.loaded_plugins[format_type]

        # 从注册表获取插件类
        plugins = []
        plugin_classes = self.registry.get_plugins(format_type).get(format_type, [])

        if not plugin_classes:
            logger.warning(f"没有找到 {format_type} 类型的插件")
        else:
            logger.info(f"找到 {len(plugin_classes)} 个 {format_type} 类型的插件")

        # 实例化所有插件
        for plugin_class in plugin_classes:
            try:
                plugin = plugin_class()
                plugins.append(plugin)
                logger.info(f"加载插件: {plugin.name}")
            except Exception as e:
                logger.error(f"初始化插件 {plugin_class.__name__} 失败: {e!s}")

        # 记录加载的插件
        self.loaded_plugins[format_type] = plugins
        return plugins

    def load_plugin_from_path(
        self, plugin_path: str, format_type: str
    ) -> Optional[BinaryAnalysisPlugin]:
        """从指定路径加载单个插件

        Args:
            plugin_path: 插件文件路径
            format_type: 文件格式类型

        Returns:
            加载的插件实例，如果加载失败则返回None
        """
        try:
            # 确保文件存在且是Python文件
            if not os.path.exists(plugin_path) or not plugin_path.endswith(".py"):
                logger.error(f"无效的插件路径: {plugin_path}")
                return None

            # 计算模块名
            module_name = os.path.splitext(os.path.basename(plugin_path))[0]

            # 处理路径和模块名
            dir_path = os.path.dirname(plugin_path)
            if dir_path not in sys.path:
                sys.path.insert(0, dir_path)

            # 导入模块
            module = importlib.import_module(module_name)

            # 查找插件类
            plugin_instance = None
            for name, obj in inspect.getmembers(module):
                if (
                    inspect.isclass(obj)
                    and issubclass(obj, BinaryAnalysisPlugin)
                    and obj is not BinaryAnalysisPlugin
                ):
                    # 查找是否有实例
                    for attr_name, attr_value in module.__dict__.items():
                        if isinstance(attr_value, obj):
                            plugin_instance = attr_value
                            break

                    # 如果没有找到实例，创建一个
                    if plugin_instance is None:
                        plugin_instance = obj()

                    # 注册并返回
                    self.registry.register_plugin(obj.__class__, format_type)
                    if format_type not in self.loaded_plugins:
                        self.loaded_plugins[format_type] = []
                    self.loaded_plugins[format_type].append(plugin_instance)
                    return plugin_instance

            logger.warning(f"在 {plugin_path} 中未找到有效的插件类")
            return None

        except Exception as e:
            logger.error(f"加载插件 {plugin_path} 失败: {e!s}")
            return None

    def get_available_formats(self) -> List[str]:
        """获取所有可用的文件格式类型

        Returns:
            文件格式类型列表
        """
        return list(self.registry.get_plugins().keys())

    def get_plugin_info(self, format_type: Optional[str] = None) -> Dict[str, List[Dict[str, Any]]]:
        """获取插件信息

        Args:
            format_type: 可选的文件格式类型过滤

        Returns:
            按格式类型组织的插件信息字典
        """
        info = {}

        # 获取所有格式类型
        formats = [format_type] if format_type else self.get_available_formats()

        # 收集每种格式的插件信息
        for fmt in formats:
            if fmt not in info:
                info[fmt] = []

            # 加载插件
            plugins = self.load_plugins(fmt)

            # 收集信息
            for plugin in plugins:
                info[fmt].append(plugin.get_info())

        return info


# 创建全局插件管理器实例
plugin_manager = PluginManager()

# 在导入时自动发现插件
plugin_manager.discover_plugins()

# 导出
__all__ = ["PluginManager", "plugin_manager"]
