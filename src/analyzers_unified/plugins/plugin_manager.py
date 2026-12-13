#!/usr/bin/env python3

"""
Radare2 插件管理器
================

管理和协调所有Radare2插件的加载、执行和生命周期。
支持插件优先级、依赖检查和并发执行。
"""

import asyncio
import importlib
import inspect
import logging
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type

from .plugin_base import (
    AnalysisPlugin,
    ArchitecturePlugin,
    FormatPlugin,
    PluginPriority,
    PluginResult,
    PluginType,
    RadarePluginBase,
)
from .plugin_registry import PluginRegistry


class PluginLoadError(Exception):
    """插件加载错误"""

    pass


class PluginExecutionError(Exception):
    """插件执行错误"""

    pass


class RadarePluginManager:
    """Radare2插件管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化插件管理器

        Args:
            config: 管理器配置
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)

        # 插件注册表
        self.registry = PluginRegistry()

        # 插件实例缓存
        self._plugin_instances: Dict[str, RadarePluginBase] = {}

        # 插件执行统计
        self._execution_stats = defaultdict(dict)

        # 并发控制
        self.max_concurrent_plugins = self.config.get("max_concurrent_plugins", 5)
        self._execution_semaphore = asyncio.Semaphore(self.max_concurrent_plugins)

        # 插件目录配置
        self.plugin_directories = self.config.get(
            "plugin_directories",
            [
                Path(__file__).parent / "architectures",
                Path(__file__).parent / "formats",
                Path(__file__).parent / "analysis",
            ],
        )

        # 初始化状态
        self.initialized = False

    async def initialize(self) -> bool:
        """
        初始化插件管理器

        Returns:
            初始化是否成功
        """
        try:
            # 自动发现和加载插件
            await self._discover_plugins()

            # 验证插件依赖
            await self._validate_plugin_dependencies()

            # 初始化所有插件
            await self._initialize_plugins()

            self.initialized = True
            self.logger.info(f"插件管理器初始化成功，共加载 {len(self._plugin_instances)} 个插件")
            return True

        except Exception as e:
            self.logger.error(f"插件管理器初始化失败: {e}")
            return False

    async def _discover_plugins(self) -> None:
        """自动发现插件"""
        self.logger.info("开始自动发现插件...")

        for plugin_dir in self.plugin_directories:
            if not plugin_dir.exists():
                self.logger.warning(f"插件目录不存在: {plugin_dir}")
                continue

            await self._scan_plugin_directory(plugin_dir)

        self.logger.info(f"插件发现完成，注册了 {self.registry.count()} 个插件类")

    async def _scan_plugin_directory(self, plugin_dir: Path) -> None:
        """扫描插件目录"""
        for py_file in plugin_dir.rglob("*.py"):
            if py_file.name.startswith("__"):
                continue

            try:
                await self._load_plugin_from_file(py_file)
            except Exception as e:
                self.logger.error(f"加载插件文件失败 {py_file}: {e}")

    async def _load_plugin_from_file(self, plugin_file: Path) -> None:
        """从文件加载插件"""
        # 构建模块名
        relative_path = plugin_file.relative_to(Path(__file__).parent.parent.parent)
        module_name = str(relative_path.with_suffix("").as_posix().replace("/", "."))

        try:
            # 动态导入模块
            module = importlib.import_module(module_name)

            # 查找插件类
            for name, obj in inspect.getmembers(module, inspect.isclass):
                if (
                    issubclass(obj, RadarePluginBase)
                    and obj != RadarePluginBase
                    and not inspect.isabstract(obj)
                ):
                    # 注册插件类
                    self.registry.register_plugin_class(obj)
                    self.logger.debug(f"注册插件类: {name} from {module_name}")

        except Exception as e:
            self.logger.error(f"导入插件模块失败 {module_name}: {e}")

    async def _validate_plugin_dependencies(self) -> None:
        """验证插件依赖"""
        self.logger.info("验证插件依赖...")

        for plugin_class in self.registry.get_all_plugin_classes():
            try:
                # 创建临时实例进行依赖检查
                temp_instance = plugin_class()
                is_valid, missing_deps = temp_instance.validate_dependencies()

                if not is_valid:
                    self.logger.warning(
                        f"插件 {temp_instance.metadata.name} 缺失依赖: {missing_deps}"
                    )
                    self.registry.disable_plugin(temp_instance.metadata.name)
                else:
                    self.logger.debug(f"插件 {temp_instance.metadata.name} 依赖验证通过")

            except Exception as e:
                self.logger.error(f"验证插件依赖失败: {e}")

    async def _initialize_plugins(self) -> None:
        """初始化所有插件"""
        self.logger.info("初始化插件实例...")

        for plugin_class in self.registry.get_enabled_plugin_classes():
            try:
                # 创建插件实例
                plugin_config = self.config.get("plugins", {}).get(plugin_class.__name__, {})
                plugin_instance = plugin_class(plugin_config)

                # 初始化插件
                if await plugin_instance.initialize():
                    self._plugin_instances[plugin_instance.metadata.name] = plugin_instance
                    self.logger.info(f"插件 {plugin_instance.metadata.name} 初始化成功")
                else:
                    self.logger.error(f"插件 {plugin_instance.metadata.name} 初始化失败")

            except Exception as e:
                self.logger.error(f"创建插件实例失败: {e}")

    async def execute_plugins(
        self,
        r2_session: Any,
        context: Dict[str, Any],
        plugin_types: Optional[List[PluginType]] = None,
        file_format: Optional[str] = None,
        architecture: Optional[str] = None,
    ) -> Dict[str, PluginResult]:
        """
        执行插件分析

        Args:
            r2_session: Radare2会话对象
            context: 执行上下文
            plugin_types: 要执行的插件类型列表
            file_format: 文件格式（用于过滤插件）
            architecture: CPU架构（用于过滤插件）

        Returns:
            插件执行结果字典
        """
        if not self.initialized:
            await self.initialize()

        # 获取适用的插件
        applicable_plugins = self._get_applicable_plugins(plugin_types, file_format, architecture)

        if not applicable_plugins:
            self.logger.warning("没有找到适用的插件")
            return {}

        self.logger.info(f"准备执行 {len(applicable_plugins)} 个插件")

        # 按优先级排序
        sorted_plugins = sorted(
            applicable_plugins, key=lambda p: p.metadata.priority.value, reverse=True
        )

        # 并发执行插件
        results = {}
        tasks = []

        for plugin in sorted_plugins:
            task = asyncio.create_task(self._execute_single_plugin(plugin, r2_session, context))
            tasks.append((plugin.metadata.name, task))

        # 等待所有任务完成
        for plugin_name, task in tasks:
            try:
                result = await task
                results[plugin_name] = result

                # 更新统计信息
                self._update_execution_stats(plugin_name, result)

            except Exception as e:
                self.logger.error(f"插件 {plugin_name} 执行异常: {e}")
                results[plugin_name] = PluginResult(
                    success=False,
                    data={},
                    errors=[str(e)],
                    warnings=[],
                    execution_time=0.0,
                    plugin_name=plugin_name,
                    metadata={},
                )

        self.logger.info(
            f"插件执行完成，成功: {sum(1 for r in results.values() if r.success)}/{len(results)}"
        )

        return results

    async def _execute_single_plugin(
        self, plugin: RadarePluginBase, r2_session: Any, context: Dict[str, Any]
    ) -> PluginResult:
        """执行单个插件"""
        async with self._execution_semaphore:
            return await plugin.execute(r2_session, context)

    def _get_applicable_plugins(
        self,
        plugin_types: Optional[List[PluginType]] = None,
        file_format: Optional[str] = None,
        architecture: Optional[str] = None,
    ) -> List[RadarePluginBase]:
        """获取适用的插件列表"""
        applicable_plugins = []

        for plugin in self._plugin_instances.values():
            # 检查插件类型
            if plugin_types and plugin.metadata.plugin_type not in plugin_types:
                continue

            # 检查文件格式和架构兼容性
            if file_format or architecture:
                if not plugin.can_handle(file_format or "", architecture or ""):
                    continue

            # 检查插件是否启用
            if not plugin.metadata.enabled:
                continue

            applicable_plugins.append(plugin)

        return applicable_plugins

    def _update_execution_stats(self, plugin_name: str, result: PluginResult) -> None:
        """更新插件执行统计信息"""
        if plugin_name not in self._execution_stats:
            self._execution_stats[plugin_name] = {
                "total_executions": 0,
                "successful_executions": 0,
                "failed_executions": 0,
                "total_execution_time": 0.0,
                "average_execution_time": 0.0,
                "last_execution": None,
            }

        stats = self._execution_stats[plugin_name]
        stats["total_executions"] += 1
        stats["total_execution_time"] += result.execution_time
        stats["last_execution"] = datetime.now()

        if result.success:
            stats["successful_executions"] += 1
        else:
            stats["failed_executions"] += 1

        # 计算平均执行时间
        stats["average_execution_time"] = stats["total_execution_time"] / stats["total_executions"]

    def get_plugin_info(self, plugin_name: str) -> Optional[Dict[str, Any]]:
        """获取插件信息"""
        if plugin_name not in self._plugin_instances:
            return None

        plugin = self._plugin_instances[plugin_name]
        stats = self._execution_stats.get(plugin_name, {})

        return {
            "metadata": {
                "name": plugin.metadata.name,
                "version": plugin.metadata.version,
                "description": plugin.metadata.description,
                "author": plugin.metadata.author,
                "plugin_type": plugin.metadata.plugin_type.value,
                "priority": plugin.metadata.priority.value,
                "supported_formats": plugin.metadata.supported_formats,
                "supported_architectures": plugin.metadata.supported_architectures,
                "dependencies": plugin.metadata.dependencies,
                "enabled": plugin.metadata.enabled,
                "created_at": plugin.metadata.created_at.isoformat(),
            },
            "stats": stats,
            "execution_stats": plugin.get_execution_stats(),
        }

    def get_all_plugins_info(self) -> Dict[str, Dict[str, Any]]:
        """获取所有插件信息"""
        return {name: self.get_plugin_info(name) for name in self._plugin_instances.keys()}

    def enable_plugin(self, plugin_name: str) -> bool:
        """启用插件"""
        if plugin_name in self._plugin_instances:
            self._plugin_instances[plugin_name].metadata.enabled = True
            self.logger.info(f"插件 {plugin_name} 已启用")
            return True
        return False

    def disable_plugin(self, plugin_name: str) -> bool:
        """禁用插件"""
        if plugin_name in self._plugin_instances:
            self._plugin_instances[plugin_name].metadata.enabled = False
            self.logger.info(f"插件 {plugin_name} 已禁用")
            return True
        return False

    async def reload_plugin(self, plugin_name: str) -> bool:
        """重新加载插件"""
        if plugin_name not in self._plugin_instances:
            return False

        try:
            # 清理旧插件
            old_plugin = self._plugin_instances[plugin_name]
            await old_plugin.cleanup()

            # 重新创建插件实例
            plugin_class = type(old_plugin)
            plugin_config = self.config.get("plugins", {}).get(plugin_class.__name__, {})
            new_plugin = plugin_class(plugin_config)

            # 初始化新插件
            if await new_plugin.initialize():
                self._plugin_instances[plugin_name] = new_plugin
                self.logger.info(f"插件 {plugin_name} 重新加载成功")
                return True
            # 如果初始化失败，恢复旧插件
            self._plugin_instances[plugin_name] = old_plugin
            await old_plugin.initialize()
            self.logger.error(f"插件 {plugin_name} 重新加载失败，已恢复旧版本")
            return False

        except Exception as e:
            self.logger.error(f"重新加载插件 {plugin_name} 失败: {e}")
            return False

    async def shutdown(self) -> None:
        """关闭插件管理器"""
        self.logger.info("关闭插件管理器...")

        # 清理所有插件
        cleanup_tasks = [plugin.cleanup() for plugin in self._plugin_instances.values()]

        if cleanup_tasks:
            await asyncio.gather(*cleanup_tasks, return_exceptions=True)

        self._plugin_instances.clear()
        self._execution_stats.clear()

        self.logger.info("插件管理器已关闭")


# 创建全局插件管理器实例（供 from ..plugins.plugin_manager import plugin_manager 使用）
plugin_manager = RadarePluginManager()
