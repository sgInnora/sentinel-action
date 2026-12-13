#!/usr/bin/env python3
"""
二进制分析器基类

独立模块以避免 analyzers 包的 __init__ 与各子分析器之间的循环导入。
APKAnalyzer / PEAnalyzer / ELFAnalyzer 直接从此模块导入 BaseAnalyzer，
__init__.py 从此模块重导出以保持向后兼容。
"""

import hashlib
import logging
import os
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional


try:
    # Try relative import first
    from ..plugins import BinaryAnalysisPlugin
except (ImportError, ValueError):
    # Fall back to absolute import
    from binary_analysis.plugins import BinaryAnalysisPlugin


class BaseAnalyzer(ABC):
    """二进制分析器基类"""

    def __init__(self, analyzer_type: str) -> None:
        """初始化分析器

        Args:
            analyzer_type: 分析器类型，如 "pe"、"apk"、"elf" 等
        """
        self.analyzer_type = analyzer_type
        self.plugins = []
        self.logger = logging.getLogger(f"binary_analyzer.{analyzer_type}")

    @abstractmethod
    def _is_valid_file(self, file_path: str) -> bool:
        """检查文件是否为有效的目标类型文件

        Args:
            file_path: 文件路径

        Returns:
            如果文件是有效的目标类型文件，则返回True，否则返回False
        """
        pass

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """分析文件

        Args:
            file_path: 文件路径
            options: 分析选项，可控制使用哪些插件和分析深度

        Returns:
            包含分析结果的字典
        """
        if not os.path.exists(file_path):
            self.logger.error(f"文件不存在: {file_path}")
            return {"error": "文件不存在"}

        if not self._is_valid_file(file_path):
            self.logger.error(f"不是有效的{self.analyzer_type.upper()}文件: {file_path}")
            return {"error": f"不是有效的{self.analyzer_type.upper()}文件"}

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
                    self.logger.error(f"插件 {plugin_name} 分析出错: {e!s}")
                    results["analysis_results"][plugin_name] = {"error": f"分析出错: {e!s}"}

            return results
        except Exception as e:
            self.logger.error(f"{self.analyzer_type.upper()}分析出错: {e!s}")
            return {"error": str(e)}

    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息

        Args:
            file_path: 文件路径

        Returns:
            包含文件基本信息的字典
        """
        file_info = {
            "filename": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "file_type": self.analyzer_type,
            "last_modified": datetime.fromtimestamp(os.path.getmtime(file_path)).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
        }

        # 计算哈希
        md5 = hashlib.md5(usedforsecurity=False)
        sha1 = hashlib.sha1(usedforsecurity=False)
        sha256 = hashlib.sha256()

        # 分块读取文件计算哈希，避免大文件一次性加载到内存
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)

        file_info["md5"] = md5.hexdigest()
        file_info["sha1"] = sha1.hexdigest()
        file_info["sha256"] = sha256.hexdigest()

        return file_info

    def get_available_plugins(self) -> List[str]:
        """获取所有可用的分析插件名称

        Returns:
            插件名称列表
        """
        return [plugin.__class__.__name__ for plugin in self.plugins]

    def get_plugin_by_name(self, name: str) -> Optional[BinaryAnalysisPlugin]:
        """通过名称获取插件实例

        Args:
            name: 插件名称

        Returns:
            插件实例，如果未找到则返回None
        """
        for plugin in self.plugins:
            if plugin.__class__.__name__ == name:
                return plugin
        return None


__all__ = ["BaseAnalyzer"]
