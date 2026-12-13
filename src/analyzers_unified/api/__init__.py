"""Unified analyzer routes with lazy compatibility exports.

Importing one v1 route must not initialize every AI provider and analyzer.
Applications still import concrete routers explicitly, while older callers can
continue using the names exported here.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any


_ROUTERS = {
    "analysis_router": ".v1.analysis",
    "apk_analysis_router": ".v1.apk_analysis",
    "ai_analysis_router": ".v1.ai_analysis",
    "security_router": ".v1.security",
    "comparison_router": ".v1.comparison",
    "apk_tracker_router": ".v1.apk_tracker",
}

__all__ = list(_ROUTERS)


def __getattr__(name: str) -> Any:
    module_name = _ROUTERS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    router = import_module(module_name, __name__).router
    globals()[name] = router
    return router
