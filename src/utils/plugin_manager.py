#!/usr/bin/env python3

"""
插件管理器

用于动态加载和管理二进制分析插件，解决相对导入问题
"""

import importlib
import importlib.util
import logging
import os
import sys
from collections.abc import Callable
from typing import Any, Dict, List, Optional


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("plugin_manager")


class PluginManager:
    """插件管理器类"""

    def __init__(self, plugin_dirs: List[str] = None) -> None:
        """初始化插件管理器

        Args:
            plugin_dirs: 插件目录列表，如果为None则使用默认目录
        """
        # 设置默认插件目录
        self.plugin_dirs = plugin_dirs or [
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "plugins"),
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "formats/pe/plugins"),
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "formats/elf/plugins"),
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "formats/apk/plugins"),
        ]

        # 已加载的插件
        self.plugins: Dict[str, Any] = {}

        # 插件分类映射
        self.plugin_categories: Dict[str, List[str]] = {
            "generic": [],
            "pe": [],
            "elf": [],
            "apk": [],
        }

    def discover_plugins(self) -> Dict[str, List[str]]:
        """发现可用的插件

        Returns:
            按类别分组的插件名称列表
        """
        for plugin_dir in self.plugin_dirs:
            if not os.path.exists(plugin_dir):
                logger.warning(f"插件目录不存在: {plugin_dir}")
                continue

            logger.info(f"搜索插件目录: {plugin_dir}")
            category = self._get_category_from_path(plugin_dir)

            for filename in os.listdir(plugin_dir):
                if filename.endswith(".py") and not filename.startswith("_"):
                    plugin_name = os.path.splitext(filename)[0]
                    self.plugin_categories[category].append(plugin_name)

        return self.plugin_categories

    def load_plugin(self, plugin_name: str, category: str = None) -> Optional[Any]:
        """加载指定的插件

        Args:
            plugin_name: 插件名称
            category: 插件类别，如果为None则搜索所有类别

        Returns:
            加载的插件模块或None（如果加载失败）
        """
        # 如果已加载，直接返回
        if plugin_name in self.plugins:
            return self.plugins[plugin_name]

        # 确定搜索范围
        search_categories = [category] if category else self.plugin_categories.keys()

        for cat in search_categories:
            for plugin_dir in self.plugin_dirs:
                if self._get_category_from_path(plugin_dir) != cat:
                    continue

                plugin_path = os.path.join(plugin_dir, f"{plugin_name}.py")
                if not os.path.exists(plugin_path):
                    continue

                try:
                    # 使用spec动态导入模块
                    spec = importlib.util.spec_from_file_location(
                        f"plugin.{cat}.{plugin_name}", plugin_path
                    )
                    if not spec or not spec.loader:
                        logger.error(f"无法为插件创建规范: {plugin_name}.py")
                        continue

                    module = importlib.util.module_from_spec(spec)
                    sys.modules[spec.name] = module
                    spec.loader.exec_module(module)

                    self.plugins[plugin_name] = module
                    logger.info(f"成功加载插件: {plugin_name}")
                    return module

                except Exception as e:
                    logger.error(f"加载插件 {plugin_name} 失败: {e!s}")

        logger.error(f"未找到插件: {plugin_name}")
        return None

    def load_plugins_by_category(self, category: str) -> Dict[str, Any]:
        """按类别加载插件

        Args:
            category: 插件类别

        Returns:
            加载的插件字典 {插件名: 插件模块}
        """
        result = {}
        for plugin_name in self.plugin_categories.get(category, []):
            plugin = self.load_plugin(plugin_name, category)
            if plugin:
                result[plugin_name] = plugin

        return result

    def load_all_plugins(self) -> Dict[str, Any]:
        """加载所有发现的插件

        Returns:
            加载的插件字典 {插件名: 插件模块}
        """
        # 先发现所有插件
        self.discover_plugins()

        # 加载所有插件
        for category in self.plugin_categories:
            self.load_plugins_by_category(category)

        return self.plugins

    def get_plugin_instance(self, plugin_name: str, *args: Any, **kwargs: Any) -> Optional[Any]:
        """获取插件实例

        尝试从插件模块中找到主类并实例化

        Args:
            plugin_name: 插件名称
            *args: 传递给插件构造函数的位置参数
            **kwargs: 传递给插件构造函数的关键字参数

        Returns:
            插件实例或None（如果无法创建实例）
        """
        plugin_module = self.load_plugin(plugin_name)
        if not plugin_module:
            return None

        # 尝试查找插件的主类
        # 通常类名与插件名相似，只是采用驼峰命名法
        camel_case_name = "".join(word.capitalize() for word in plugin_name.split("_"))

        # 尝试几种可能的类名模式
        possible_class_names = [
            camel_case_name,
            f"{camel_case_name}Plugin",
            f"{camel_case_name}Analyzer",
            plugin_name,
        ]

        for class_name in possible_class_names:
            if hasattr(plugin_module, class_name):
                try:
                    plugin_class = getattr(plugin_module, class_name)
                    return plugin_class(*args, **kwargs)
                except Exception as e:
                    logger.error(f"实例化插件 {plugin_name} 类 {class_name} 失败: {e!s}")

        logger.error(f"在插件 {plugin_name} 中找不到合适的类")
        return None

    def _get_category_from_path(self, path: str) -> str:
        """从路径推断插件类别

        Args:
            path: 插件目录路径

        Returns:
            插件类别
        """
        path = path.lower()
        if "pe/plugins" in path:
            return "pe"
        if "elf/plugins" in path:
            return "elf"
        if "apk/plugins" in path:
            return "apk"
        return "generic"


# 创建全局插件管理器实例
plugin_manager = PluginManager()


def load_plugin(plugin_name: str, category: str = None) -> Optional[Any]:
    """加载指定的插件（全局快捷函数）

    Args:
        plugin_name: 插件名称
        category: 插件类别，如果为None则搜索所有类别

    Returns:
        加载的插件模块或None（如果加载失败）
    """
    return plugin_manager.load_plugin(plugin_name, category)


def get_plugin_instance(plugin_name: str, *args: Any, **kwargs: Any) -> Optional[Any]:
    """获取插件实例（全局快捷函数）

    Args:
        plugin_name: 插件名称
        *args: 传递给插件构造函数的位置参数
        **kwargs: 传递给插件构造函数的关键字参数

    Returns:
        插件实例或None（如果无法创建实例）
    """
    return plugin_manager.get_plugin_instance(plugin_name, *args, **kwargs)


def discover_plugins() -> Dict[str, List[str]]:
    """发现可用的插件（全局快捷函数）

    Returns:
        按类别分组的插件名称列表
    """
    return plugin_manager.discover_plugins()


def load_plugins_by_category(category: str) -> Dict[str, Any]:
    """按类别加载插件（全局快捷函数）

    Args:
        category: 插件类别

    Returns:
        加载的插件字典 {插件名: 插件模块}
    """
    return plugin_manager.load_plugins_by_category(category)


# 快速测试
if __name__ == "__main__":
    print("发现插件...")
    plugins = discover_plugins()
    for category, plugin_list in plugins.items():
        print(f"[{category}]: {', '.join(plugin_list)}")

    print("\n尝试加载插件...")
    for category in plugins:
        for plugin_name in plugins[category][:2]:  # 每个类别尝试加载前两个插件
            plugin = load_plugin(plugin_name)
            if plugin:
                print(f"成功加载 {plugin_name}")

                # 尝试创建实例
                instance = get_plugin_instance(plugin_name)
                if instance:
                    print(f"成功创建 {plugin_name} 实例: {type(instance).__name__}")
