#!/usr/bin/env python3
"""
APK文件分析器

此模块是APK文件分析的主要入口，集成了所有APK分析插件，并提供统一的分析接口。
"""

import importlib
import inspect
import logging
import os
import zipfile
from typing import Any, Dict, List, Optional

from src.analyzers_unified.binary.plugins import BinaryAnalysisPlugin, PluginRegistry


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("apk_analyzer")


class APKAnalyzer:
    """APK文件分析器，集成各种APK分析插件"""

    def __init__(self) -> None:
        """初始化APK分析器及加载所有插件"""
        self.plugins = []
        self._load_plugins()

    def _load_plugins(self) -> None:
        """加载所有APK分析插件"""
        # 从插件注册表加载插件
        registry = PluginRegistry()

        # 首先尝试发现当前已安装的插件
        try:
            # 获取当前脚本目录下的plugins目录
            current_dir = os.path.dirname(os.path.abspath(__file__))
            plugins_dir = os.path.join(current_dir, "plugins")

            # 添加插件目录到搜索路径
            if plugins_dir not in registry._plugins:
                # 发现插件
                registry.discover_plugins(plugins_dir)
        except Exception as e:
            logger.warning(f"发现APK插件时出错: {str(e)}")

        # 获取所有APK类型的插件
        apk_plugins = registry.get_plugins("apk").get("apk", [])

        # 如果在注册表中找不到插件，尝试手动加载
        if not apk_plugins:
            try:
                # 获取plugins目录
                current_dir = os.path.dirname(os.path.abspath(__file__))
                plugins_dir = os.path.join(current_dir, "plugins")

                if os.path.exists(plugins_dir):
                    for file in os.listdir(plugins_dir):
                        if file.endswith(".py") and not file.startswith("__"):
                            try:
                                # 计算模块路径
                                module_name = file[:-3]  # 去掉.py后缀
                                module_path = (
                                    f"src.binary_analysis.formats.apk.plugins.{module_name}"
                                )

                                # 加载模块
                                module = importlib.import_module(module_path)

                                # 查找模块中继承自BinaryAnalysisPlugin的类
                                for name, obj in inspect.getmembers(module):
                                    if (
                                        inspect.isclass(obj)
                                        and issubclass(obj, BinaryAnalysisPlugin)
                                        and obj is not BinaryAnalysisPlugin
                                    ):
                                        # 查找模块中已实例化的plugin对象
                                        plugin_instance = None
                                        for attr_name, attr_value in module.__dict__.items():
                                            if isinstance(attr_value, obj):
                                                plugin_instance = attr_value
                                                break

                                        # 如果没有找到实例，创建一个
                                        if plugin_instance is None:
                                            plugin_instance = obj()

                                        # 添加到插件列表
                                        self.plugins.append(plugin_instance)
                                        logger.info(f"加载APK插件: {plugin_instance.name}")
                            except Exception as e:
                                logger.warning(f"加载APK插件 {file} 时出错: {str(e)}")
            except Exception as e:
                logger.warning(f"手动加载APK插件时出错: {str(e)}")
        else:
            # 使用注册表中找到的插件类创建实例
            for plugin_class in apk_plugins:
                try:
                    plugin = plugin_class()
                    self.plugins.append(plugin)
                    logger.info(f"从注册表加载APK插件: {plugin.name}")
                except Exception as e:
                    logger.warning(f"初始化插件 {plugin_class.__name__} 时出错: {str(e)}")

        # 记录加载的插件数量
        logger.info(f"成功加载 {len(self.plugins)} 个APK插件")

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """分析APK文件

        Args:
            file_path: APK文件路径
            options: 分析选项，可控制使用哪些插件和分析深度

        Returns:
            包含分析结果的字典
        """
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return {"error": "文件不存在"}

        if not self._is_apk_file(file_path):
            logger.error(f"不是有效的APK文件: {file_path}")
            return {"error": "不是有效的APK文件"}

        try:
            # 初始化结果字典
            results = {
                "file_info": self._get_file_info(file_path),
                "analysis_results": {},
            }

            # 应用所有插件
            for plugin in self.plugins:
                plugin_name = plugin.__class__.__name__
                try:
                    plugin_results = plugin.analyze(file_path)
                    results["analysis_results"][plugin_name] = plugin_results
                except Exception as e:
                    logger.error(f"插件 {plugin_name} 分析出错: {str(e)}")
                    results["analysis_results"][plugin_name] = {"error": f"分析出错: {str(e)}"}

            return results
        except Exception as e:
            logger.error(f"APK分析出错: {str(e)}")
            return {"error": str(e)}

    def _is_apk_file(self, file_path: str) -> bool:
        """检查文件是否为有效的APK文件"""
        if not file_path.lower().endswith(".apk"):
            return False

        try:
            # 检查是否为有效的ZIP文件
            with zipfile.ZipFile(file_path, "r") as z:
                # 检查是否包含AndroidManifest.xml
                file_list = z.namelist()
                return "AndroidManifest.xml" in file_list
        except zipfile.BadZipFile:
            return False
        except Exception:
            return False

    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息"""
        import hashlib
        from datetime import datetime

        file_info = {
            "filename": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "last_modified": datetime.fromtimestamp(os.path.getmtime(file_path)).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
        }

        # 计算哈希
        md5 = hashlib.md5(usedforsecurity=False)
        sha1 = hashlib.sha1(usedforsecurity=False)
        sha256 = hashlib.sha256()

        with open(file_path, "rb") as f:
            # 读取文件分块计算哈希，避免大文件一次性加载到内存
            for chunk in iter(lambda: f.read(4096), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)

        file_info["md5"] = md5.hexdigest()
        file_info["sha1"] = sha1.hexdigest()
        file_info["sha256"] = sha256.hexdigest()

        return file_info

    def get_available_plugins(self) -> List[str]:
        """获取所有可用的分析插件名称"""
        return [plugin.__class__.__name__ for plugin in self.plugins]

    def get_plugin_by_name(self, name: str) -> Any:
        """通过名称获取插件实例"""
        for plugin in self.plugins:
            if plugin.__class__.__name__ == name:
                return plugin
        return None
