"""absorption #14: Objection 插件架构模式吸收 (B 口径)

Objection 1.12.5 (SensePost, GPL-3.0) — 插件架构模式吸收 (clean-room)
模式: 命名空间+命令注册+RPC 桥架构
注意: 动态分析功能 unavailable (stnel-only 铁律 — frida 已卸载)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class ObjectionStylePlugin:
    """Objection 风格插件 (命名空间+命令注册模式吸收)"""

    namespace: str  # 插件命名空间 (如 "android", "ios", "memory")
    commands: Dict[str, Callable] = field(default_factory=dict)  # 命令注册表
    description: str = ""
    version: str = "1.0.0"


class PluginCommandRegistry:
    """命令注册表 (Objection 插件架构模式 — clean-room 实现)。

    模式吸收要点:
    1. 命名空间隔离: 每个插件有独立命名空间
    2. 命令注册: 插件通过 register() 注册命令
    3. 命令发现: list_commands() 按命名空间查询
    4. RPC 桥: execute() 分发到对应命令 (模拟 RPC 桥接)
    """

    def __init__(self) -> None:
        self._plugins: Dict[str, ObjectionStylePlugin] = {}

    def register_plugin(self, plugin: ObjectionStylePlugin) -> None:
        """注册插件 (命名空间去重)。"""
        if plugin.namespace in self._plugins:
            raise ValueError(f"Plugin namespace already registered: {plugin.namespace}")
        self._plugins[plugin.namespace] = plugin

    def register_command(self, namespace: str, name: str, func: Callable) -> None:
        """向已有插件注册命令。"""
        if namespace not in self._plugins:
            self._plugins[namespace] = ObjectionStylePlugin(namespace=namespace)
        self._plugins[namespace].commands[name] = func

    def execute(self, namespace: str, command: str, *args: Any, **kwargs: Any) -> Any:
        """执行命令 (RPC 桥分发)。"""
        plugin = self._plugins.get(namespace)
        if not plugin:
            return {"error": f"Unknown namespace: {namespace}"}
        func = plugin.commands.get(command)
        if not func:
            return {"error": f"Unknown command: {namespace}.{command}"}
        return func(*args, **kwargs)

    def list_commands(self, namespace: Optional[str] = None) -> Dict[str, List[str]]:
        """列出命令 (按命名空间)。"""
        if namespace:
            plugin = self._plugins.get(namespace)
            return {namespace: list(plugin.commands.keys())} if plugin else {}
        return {ns: list(p.commands.keys()) for ns, p in self._plugins.items()}

    def get_plugin(self, namespace: str) -> Optional[ObjectionStylePlugin]:
        return self._plugins.get(namespace)


# 全局注册表 (单例模式)
_registry: Optional[PluginCommandRegistry] = None


def get_registry() -> PluginCommandRegistry:
    """获取全局插件命令注册表。"""
    global _registry
    if _registry is None:
        _registry = PluginCommandRegistry()
    return _registry


def is_available() -> bool:
    """objection 包是否可导入 (架构参考)。"""
    try:
        import objection  # noqa: F401

        return True
    except ImportError:
        return False


def get_dynamic_status() -> str:
    """动态分析功能状态 (stnel-only 铁律)。"""
    return "unavailable"  # frida 已卸载, 仅 certus 可用


__all__ = [
    "ObjectionStylePlugin",
    "PluginCommandRegistry",
    "get_registry",
    "is_available",
    "get_dynamic_status",
]
