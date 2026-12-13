"""fastmcp 跨版本兼容层。

fastmcp <4: FastMCP._tool_manager._tools (dict name -> Tool)
fastmcp >=4: FastMCP._local_provider._components (dict "tool:name@v" -> Tool)

所有需要同步枚举/查询单个已注册工具的代码必须经由本模块，
禁止直接访问 `_tool_manager`（fastmcp 4.1.4 起已移除，AttributeError）。
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any


def iter_registered_tools(mcp: Any) -> Iterator[tuple[str, object]]:
    """Yield (name, tool) for every registered tool, tolerant across fastmcp versions."""
    manager = getattr(mcp, "_tool_manager", None)
    if manager is not None:
        tools = getattr(manager, "_tools", None)
        if isinstance(tools, Mapping):
            yield from tools.items()
        return
    provider = getattr(mcp, "_local_provider", None)
    components = getattr(provider, "_components", None)
    if isinstance(components, dict):
        for key, tool in components.items():
            if str(key).startswith("tool:"):
                # key 形如 "tool:hello@"，工具名取中间段
                name = str(key)[len("tool:") :].rsplit("@", 1)[0]
                yield name, tool


def registered_tools_map(mcp: Any) -> dict[str, object]:
    """name -> tool 的同步映射（后注册覆盖先注册，与旧版 _tools 语义一致）。"""
    return dict(iter_registered_tools(mcp))


def get_registered_tool(mcp: Any, name: str) -> Any:
    """按名取单个已注册工具；不存在返回 None。"""
    return registered_tools_map(mcp).get(name)
