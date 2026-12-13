"""Core package with side-effect-free imports.

Configuration and error modules are used by the API during startup.  Loading
the global ``System`` singleton here previously initialized AI/vector optional
dependencies for every ``src.core.*`` import.  The compatibility export remains
available, but is resolved only when callers explicitly request ``system``.
"""

from __future__ import annotations

from typing import Any


__all__ = ["system"]


def __getattr__(name: str) -> Any:
    if name != "system":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from .system import system

    globals()[name] = system
    return system
