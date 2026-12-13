"""Small import-fast compatibility layer for local tool registration.

Some FULL_PENTEST v2 modules only need a LangChain-like callable surface during
registry discovery. Importing ``langchain_core.tools`` at module import time is
too expensive in the current environment, so this decorator attaches the minimal
attributes used by Sentinel registries: name, description, args_schema, and
invoke().
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol, cast, overload


class ToolCallable(Protocol):
    """A plain function augmented by :func:`tool` with the minimal LangChain-tool
    surface used by Sentinel registries.

    Declaring these attributes lets type checkers resolve ``.invoke``/``.run``/
    ``.name`` etc. on decorated tools (they are monkey-patched at runtime by
    :func:`tool`), while the object stays directly callable.
    """

    __tool_name__: str
    name: str
    description: str
    args_schema: Any

    def __call__(self, *args: Any, **kwargs: Any) -> Any: ...

    def invoke(self, payload: Any = ..., **kwargs: Any) -> Any: ...

    def run(self, payload: Any = ..., **kwargs: Any) -> Any: ...


@overload
def tool(name: Callable[..., Any]) -> ToolCallable: ...


@overload
def tool(
    name: str | None = ..., *, args_schema: Any = ..., **_: Any
) -> Callable[[Callable[..., Any]], ToolCallable]: ...


def tool(
    name: str | Callable[..., Any] | None = None, *, args_schema: Any = None, **_: Any
) -> ToolCallable | Callable[[Callable[..., Any]], ToolCallable]:
    """Decorate a function with the local LangChain-tool surface used here."""

    def decorate(func: Callable[..., Any]) -> ToolCallable:
        tool_name = name if isinstance(name, str) else getattr(func, "__name__", "tool")
        description = (getattr(func, "__doc__", None) or "").strip()

        def invoke(payload: Any = None, **kwargs: Any) -> Any:
            if payload is None:
                return func(**kwargs)
            if isinstance(payload, dict):
                merged = dict(payload)
                merged.update(kwargs)
                return func(**merged)
            if kwargs:
                return func(payload, **kwargs)
            return func(payload)

        # Attach the tool surface. Go through an ``Any`` alias so the dynamic
        # attributes are accepted by type checkers without resorting to setattr
        # (ruff B010); ``tool_obj`` is the same object as ``func`` at runtime.
        tool_obj: Any = func
        tool_obj.__tool_name__ = tool_name
        tool_obj.name = tool_name
        tool_obj.description = description
        tool_obj.args_schema = args_schema
        tool_obj.invoke = invoke
        tool_obj.run = invoke
        return cast(ToolCallable, func)

    if callable(name) and not isinstance(name, str):
        func = name
        name = None
        return decorate(func)

    return decorate
