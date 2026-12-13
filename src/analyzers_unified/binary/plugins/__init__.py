#!/usr/bin/env python3
"""
二进制分析插件系统

此模块定义了二进制分析插件系统的基础组件，包括插件基类、注册机制和插件发现功能。
"""

import importlib
import importlib.util
import inspect
import os
import sys
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Type


class BinaryAnalysisPlugin(ABC):
    """二进制分析插件基类"""

    def __init__(self) -> None:
        """初始化插件

        子类应该覆盖这些属性，提供插件的基本信息
        """
        self.name = "Base Plugin"
        self.description = "基础插件类，不应该直接使用"
        self.version = "1.0.0"
        self.supported_formats = []  # 支持的文件格式，如[".exe", ".dll"]
        self.findings = []  # 发现的问题列表

    @abstractmethod
    def analyze(self, file_path: str) -> List[Dict[str, Any]]:
        """分析二进制文件

        Args:
            file_path: 要分析的文件路径

        Returns:
            分析结果列表，每个结果是一个字典，至少包含:
            - type: 发现类型
            - severity: 严重程度 (critical, high, medium, low, info)
            - description: 描述
        """
        pass

    def is_supported(self, file_path: str) -> bool:
        """检查是否支持分析给定的文件

        Args:
            file_path: 文件路径

        Returns:
            如果支持分析该文件则返回True，否则返回False
        """
        for fmt in self.supported_formats:
            if file_path.lower().endswith(fmt.lower()):
                return True
        return False

    def get_info(self) -> Dict[str, Any]:
        """获取插件信息

        Returns:
            包含插件信息的字典
        """
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "supported_formats": self.supported_formats,
        }


class PluginRegistry:
    """插件注册表，用于注册和发现插件"""

    _instance = None  # 单例实例
    _plugins = {}  # 注册的插件

    def __new__(cls) -> Any:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._plugins = {}
        return cls._instance

    def register_plugin(self, plugin_class: Type[BinaryAnalysisPlugin], format_type: str) -> None:
        """注册插件

        Args:
            plugin_class: 插件类
            format_type: 文件格式类型 (如 "pe", "apk", "elf")
        """
        if format_type not in self._plugins:
            self._plugins[format_type] = []
        self._plugins[format_type].append(plugin_class)

    def get_plugins(
        self, format_type: Optional[str] = None
    ) -> Dict[str, List[Type[BinaryAnalysisPlugin]]]:
        """获取注册的插件

        Args:
            format_type: 可选的文件格式类型过滤

        Returns:
            如果指定了format_type，返回该格式的插件列表
            否则返回所有插件的字典，按格式分组
        """
        if format_type:
            return {format_type: self._plugins.get(format_type, [])}
        return self._plugins

    def discover_plugins(self, plugin_dir: str = None) -> None:
        """从指定目录发现并加载插件

        Args:
            plugin_dir: 包含插件的目录
        """
        if plugin_dir is None:
            # 默认使用当前目录
            plugin_dir = os.path.dirname(__file__)

        for root, _, files in os.walk(plugin_dir):
            for file in files:
                if file.endswith(".py") and not file.startswith("_"):
                    try:
                        # 直接尝试导入模块
                        module_name = os.path.splitext(file)[0]
                        spec = None

                        # 添加包含插件的目录到PYTHONPATH
                        if root not in sys.path:
                            sys.path.insert(0, root)

                        # 尝试从包内导入
                        try:
                            # 计算相对路径
                            module_parts = []
                            parent_dir = root
                            while os.path.exists(os.path.join(parent_dir, "__init__.py")):
                                module_parts.insert(0, os.path.basename(parent_dir))
                                parent_dir = os.path.dirname(parent_dir)

                            # 如果找到包结构，进行相对导入
                            if module_parts:
                                module_path = ".".join(module_parts + [module_name])
                                module = importlib.import_module(module_path)
                            else:
                                # 简单导入
                                module = importlib.import_module(module_name)
                        except ImportError as e:
                            # 如果第一种方法失败，尝试直接导入文件作为模块
                            if "No module named" in str(e):
                                try:
                                    # 简单的导入
                                    module = importlib.import_module(module_name)
                                except ImportError:
                                    # 最后直接加载文件
                                    import importlib.util as importlib_util

                                    spec = importlib_util.spec_from_file_location(
                                        module_name, os.path.join(root, file)
                                    )
                                    module = importlib_util.module_from_spec(spec)
                                    spec.loader.exec_module(module)
                            else:
                                raise

                        # 查找并注册插件类
                        for _, obj in inspect.getmembers(module):
                            if (
                                inspect.isclass(obj)
                                and issubclass(obj, BinaryAnalysisPlugin)
                                and obj is not BinaryAnalysisPlugin
                            ):
                                # 通过文件路径推断格式类型
                                path_str = os.path.abspath(root).lower()
                                if "pe" in path_str or "pe" in file.lower():
                                    self.register_plugin(obj, "pe")
                                elif "apk" in path_str or "apk" in file.lower():
                                    self.register_plugin(obj, "apk")
                                elif "elf" in path_str or "elf" in file.lower():
                                    self.register_plugin(obj, "elf")
                                elif "macho" in path_str or "macho" in file.lower():
                                    self.register_plugin(obj, "macho")
                                else:
                                    # 通用插件
                                    self.register_plugin(obj, "common")
                    except Exception as e:
                        print(f"加载插件模块 {file} 失败: {e!s}")


# 导出
__all__ = ["BinaryAnalysisPlugin", "PluginRegistry"]
