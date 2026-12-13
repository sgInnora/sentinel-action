#!/usr/bin/env python3

"""
插件注册表
========

管理所有已注册的插件类，提供插件发现和查询功能。
"""

import logging
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Type

from .plugin_base import PluginType, RadarePluginBase


class PluginRegistry:
    """插件注册表"""

    def __init__(self) -> None:
        """初始化插件注册表"""
        self.logger = logging.getLogger(__name__)

        # 插件类存储
        self._plugin_classes: Dict[str, Type[RadarePluginBase]] = {}

        # 按类型分组的插件类
        self._plugins_by_type: Dict[PluginType, List[Type[RadarePluginBase]]] = defaultdict(list)

        # 禁用的插件
        self._disabled_plugins: Set[str] = set()

    def register_plugin_class(self, plugin_class: Type[RadarePluginBase]) -> bool:
        """
        注册插件类

        Args:
            plugin_class: 插件类

        Returns:
            注册是否成功
        """
        try:
            # 创建临时实例获取元数据
            temp_instance = plugin_class()
            plugin_name = temp_instance.metadata.name
            plugin_type = temp_instance.metadata.plugin_type

            # 检查是否已注册
            if plugin_name in self._plugin_classes:
                self.logger.warning(f"插件 {plugin_name} 已存在，将被覆盖")

            # 注册插件类
            self._plugin_classes[plugin_name] = plugin_class
            self._plugins_by_type[plugin_type].append(plugin_class)

            self.logger.debug(f"注册插件类: {plugin_name} (类型: {plugin_type.value})")
            return True

        except Exception as e:
            self.logger.error(f"注册插件类失败: {e}")
            return False

    def unregister_plugin_class(self, plugin_name: str) -> bool:
        """
        注销插件类

        Args:
            plugin_name: 插件名称

        Returns:
            注销是否成功
        """
        if plugin_name not in self._plugin_classes:
            return False

        try:
            plugin_class = self._plugin_classes[plugin_name]
            temp_instance = plugin_class()
            plugin_type = temp_instance.metadata.plugin_type

            # 从注册表中移除
            del self._plugin_classes[plugin_name]
            self._plugins_by_type[plugin_type].remove(plugin_class)
            self._disabled_plugins.discard(plugin_name)

            self.logger.info(f"注销插件类: {plugin_name}")
            return True

        except Exception as e:
            self.logger.error(f"注销插件类失败: {e}")
            return False

    def get_plugin_class(self, plugin_name: str) -> Optional[Type[RadarePluginBase]]:
        """
        获取插件类

        Args:
            plugin_name: 插件名称

        Returns:
            插件类或None
        """
        return self._plugin_classes.get(plugin_name)

    def get_all_plugin_classes(self) -> List[Type[RadarePluginBase]]:
        """获取所有插件类"""
        return list(self._plugin_classes.values())

    def get_enabled_plugin_classes(self) -> List[Type[RadarePluginBase]]:
        """获取所有启用的插件类"""
        return [
            plugin_class
            for name, plugin_class in self._plugin_classes.items()
            if name not in self._disabled_plugins
        ]

    def get_plugins_by_type(self, plugin_type: PluginType) -> List[Type[RadarePluginBase]]:
        """
        根据类型获取插件类

        Args:
            plugin_type: 插件类型

        Returns:
            插件类列表
        """
        return [
            plugin_class
            for plugin_class in self._plugins_by_type[plugin_type]
            if self._get_plugin_name(plugin_class) not in self._disabled_plugins
        ]

    def get_plugins_by_format(self, file_format: str) -> List[Type[RadarePluginBase]]:
        """
        根据文件格式获取支持的插件类

        Args:
            file_format: 文件格式

        Returns:
            支持该格式的插件类列表
        """
        compatible_plugins = []

        for plugin_class in self.get_enabled_plugin_classes():
            try:
                temp_instance = plugin_class()
                if temp_instance.can_handle(file_format, ""):
                    compatible_plugins.append(plugin_class)
            except Exception as e:
                self.logger.error(f"检查插件兼容性失败: {e}")

        return compatible_plugins

    def get_plugins_by_architecture(self, architecture: str) -> List[Type[RadarePluginBase]]:
        """
        根据CPU架构获取支持的插件类

        Args:
            architecture: CPU架构

        Returns:
            支持该架构的插件类列表
        """
        compatible_plugins = []

        for plugin_class in self.get_enabled_plugin_classes():
            try:
                temp_instance = plugin_class()
                if temp_instance.can_handle("", architecture):
                    compatible_plugins.append(plugin_class)
            except Exception as e:
                self.logger.error(f"检查插件兼容性失败: {e}")

        return compatible_plugins

    def disable_plugin(self, plugin_name: str) -> bool:
        """
        禁用插件

        Args:
            plugin_name: 插件名称

        Returns:
            禁用是否成功
        """
        if plugin_name in self._plugin_classes:
            self._disabled_plugins.add(plugin_name)
            self.logger.info(f"插件 {plugin_name} 已禁用")
            return True
        return False

    def enable_plugin(self, plugin_name: str) -> bool:
        """
        启用插件

        Args:
            plugin_name: 插件名称

        Returns:
            启用是否成功
        """
        if plugin_name in self._plugin_classes:
            self._disabled_plugins.discard(plugin_name)
            self.logger.info(f"插件 {plugin_name} 已启用")
            return True
        return False

    def is_plugin_enabled(self, plugin_name: str) -> bool:
        """
        检查插件是否启用

        Args:
            plugin_name: 插件名称

        Returns:
            是否启用
        """
        return plugin_name in self._plugin_classes and plugin_name not in self._disabled_plugins

    def count(self, plugin_type: Optional[PluginType] = None, enabled_only: bool = False) -> int:
        """
        统计插件数量

        Args:
            plugin_type: 插件类型（可选）
            enabled_only: 是否只统计启用的插件

        Returns:
            插件数量
        """
        if plugin_type:
            plugins = self._plugins_by_type[plugin_type]
        else:
            plugins = list(self._plugin_classes.values())

        if enabled_only:
            plugins = [p for p in plugins if self._get_plugin_name(p) not in self._disabled_plugins]

        return len(plugins)

    def get_plugin_info_summary(self) -> Dict[str, Any]:
        """获取插件注册表摘要信息"""
        summary = {
            "total_plugins": len(self._plugin_classes),
            "enabled_plugins": len(self._plugin_classes) - len(self._disabled_plugins),
            "disabled_plugins": len(self._disabled_plugins),
            "plugins_by_type": {},
        }

        for plugin_type in PluginType:
            total_count = len(self._plugins_by_type[plugin_type])
            enabled_count = len(
                [
                    p
                    for p in self._plugins_by_type[plugin_type]
                    if self._get_plugin_name(p) not in self._disabled_plugins
                ]
            )

            summary["plugins_by_type"][plugin_type.value] = {
                "total": total_count,
                "enabled": enabled_count,
                "disabled": total_count - enabled_count,
            }

        return summary

    def list_all_plugins(self) -> List[Dict[str, Any]]:
        """列出所有插件的基本信息"""
        plugins_info = []

        for plugin_name, plugin_class in self._plugin_classes.items():
            try:
                temp_instance = plugin_class()
                metadata = temp_instance.metadata

                plugins_info.append(
                    {
                        "name": plugin_name,
                        "version": metadata.version,
                        "description": metadata.description,
                        "author": metadata.author,
                        "type": metadata.plugin_type.value,
                        "priority": metadata.priority.value,
                        "enabled": plugin_name not in self._disabled_plugins,
                        "supported_formats": metadata.supported_formats,
                        "supported_architectures": metadata.supported_architectures,
                        "dependencies": metadata.dependencies,
                    }
                )

            except Exception as e:
                self.logger.error(f"获取插件信息失败 {plugin_name}: {e}")
                plugins_info.append({"name": plugin_name, "error": str(e), "enabled": False})

        return plugins_info

    def _get_plugin_name(self, plugin_class: Type[RadarePluginBase]) -> str:
        """获取插件名称"""
        try:
            temp_instance = plugin_class()
            return temp_instance.metadata.name
        except Exception:
            return plugin_class.__name__

    def clear(self) -> None:
        """清空注册表"""
        self._plugin_classes.clear()
        self._plugins_by_type.clear()
        self._disabled_plugins.clear()
        self.logger.info("插件注册表已清空")
