"""
可选依赖管理器 — 替代373个 try/except ImportError fallback

5LLM共识: try/except ImportError是"试试看"集成,导致:
- 依赖关系运行时动态发现(R3 Critic)
- 静默失败导致AttributeError在调用栈深处暴露(R3 Critic)
- 移动一个文件可能连锁触发373个未知路径失效(R3 Critic)

此模块提供显式的可选依赖声明,启动时明确报告缺失状态。

Usage:
    from src.core.optional_deps import optional_import, require_import

    # 方式1: 可选导入(返回None如果不可用)
    androguard = optional_import("androguard.core.apk", "APK")

    # 方式2: 必需导入(启动时报错)
    angr = require_import("angr", reason="二进制符号执行分析")

    # 方式3: 延迟导入(首次使用时才导入)
    @lazy_import("src.analyzers_unified.formats.apk.apk_analyzer", "APKAnalyzer")
    def get_apk_analyzer(): ...
"""

from __future__ import annotations

import importlib
import logging
import sys
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, TypeVar


logger = logging.getLogger(__name__)

T = TypeVar("T")

# 全局注册表: 记录所有可选依赖状态
_dependency_registry: Dict[str, Dict[str, Any]] = {}


def optional_import(
    module_path: str,
    *names: str,
    package: Optional[str] = None,
) -> Any:
    """可选导入: 返回模块/类,或None

    Args:
        module_path: 模块路径 (如 "androguard.core.apk")
        *names: 要导入的名称 (如 "APK", "APKAnalyzer")
        package: 相对导入的包名

    Returns:
        模块对象或指定的类/函数,导入失败返回None

    Example:
        APK = optional_import("androguard.core.apk", "APK")
        if APK is not None:
            apk = APK("test.apk")
    """
    try:
        module = importlib.import_module(module_path, package)
        _dependency_registry[module_path] = {
            "available": True,
            "names": list(names),
        }
        if not names:
            return module
        if len(names) == 1:
            return getattr(module, names[0], None)
        return tuple(getattr(module, n, None) for n in names)
    except (ImportError, ModuleNotFoundError) as e:
        _dependency_registry[module_path] = {
            "available": False,
            "error": str(e),
            "names": list(names),
        }
        logger.debug("Optional dependency not available: %s (%s)", module_path, e)
        if len(names) <= 1:
            return None
        return tuple(None for _ in names)


def require_import(
    module_path: str,
    *names: str,
    reason: str = "",
) -> Any:
    """必需导入: 失败时抛出明确错误

    Args:
        module_path: 模块路径
        *names: 要导入的名称
        reason: 为什么需要此依赖(用于错误消息)
    """
    result = optional_import(module_path, *names)
    if result is None:
        msg = f"Required dependency not available: {module_path}"
        if reason:
            msg += f" (needed for: {reason})"
        if names:
            msg += f" [importing: {', '.join(names)}]"
        raise ImportError(msg)
    return result


def lazy_import(module_path: str, *names: str) -> Callable:
    """延迟导入装饰器: 首次调用时才导入

    Usage:
        @lazy_import("src.heavy_module", "HeavyClass")
        def get_heavy_class(): ...

        # 首次调用时才实际导入
        cls = get_heavy_class()
    """
    _cache: Dict[str, Any] = {}

    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if "result" not in _cache:
                _cache["result"] = optional_import(module_path, *names)
            return _cache["result"]

        wrapper.__name__ = func.__name__
        wrapper.__doc__ = func.__doc__
        return wrapper

    return decorator


def get_dependency_status() -> Dict[str, bool]:
    """获取所有已注册可选依赖的状态"""
    return {path: info["available"] for path, info in _dependency_registry.items()}


def get_missing_dependencies() -> List[str]:
    """获取所有缺失的可选依赖列表"""
    return [path for path, info in _dependency_registry.items() if not info["available"]]


def report_dependency_status() -> str:
    """生成可选依赖状态报告"""
    available = sum(1 for info in _dependency_registry.values() if info["available"])
    missing = sum(1 for info in _dependency_registry.values() if not info["available"])
    total = len(_dependency_registry)

    lines = [f"Optional Dependencies: {available}/{total} available, {missing} missing"]
    for path, info in sorted(_dependency_registry.items()):
        status = "OK" if info["available"] else "MISSING"
        lines.append(f"  [{status}] {path}")
        if not info["available"] and "error" in info:
            lines.append(f"         Error: {info['error']}")
    return "\n".join(lines)
