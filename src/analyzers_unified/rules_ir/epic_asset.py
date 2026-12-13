"""absorption #13: Epic Hooking API 模式吸收 (B 口径)

Epic Hooking (直取) — Xposed 兼容 API + ART entry 替换
模式吸收: hook 注册表 + 方法拦截 + before/after 回调 + 兼容层
消费方: register_hook() 供动态分析管线消费
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class HookPoint:
    """hook 点 (方法级)"""

    class_name: str  # 目标类 (如 "java.lang.String")
    method_name: str  # 目标方法 (如 "getBytes")
    param_types: List[str] = field(default_factory=list)  # 参数类型
    return_type: str = ""  # 返回类型


@dataclass
class HookCallback:
    """hook 回调 (before/after 模式 — Xposed 兼容)"""

    before: Optional[Callable] = None  # 方法调用前 (可修改参数)
    after: Optional[Callable] = None  # 方法调用后 (可修改返回值)


@dataclass
class HookEntry:
    """已注册的 hook"""

    point: HookPoint
    callback: HookCallback
    priority: int = 0  # 优先级 (高先执行)
    active: bool = True
    invocation_count: int = 0


class HookRegistry:
    """hook 注册表 (Epic/Xposed 兼容模式 — clean-room 实现)。

    模式吸收要点:
    1. 方法级 hook: class+method+params 精确定位
    2. before/after 回调: Xposed XC_MethodHook 兼容模式
    3. 优先级排序: 多 hook 同点时按优先级执行
    4. 兼容层: Xposed API 风格 (findAndHookMethod)
    """

    def __init__(self) -> None:
        self._hooks: Dict[str, List[HookEntry]] = {}  # key: "class#method"

    @staticmethod
    def _make_key(class_name: str, method_name: str) -> str:
        return f"{class_name}#{method_name}"

    def register_hook(
        self,
        point: HookPoint,
        callback: HookCallback,
        priority: int = 0,
    ) -> str:
        """注册 hook (Xposed findAndHookMethod 兼容)。

        Returns:
            hook_id (用于注销)
        """
        key = self._make_key(point.class_name, point.method_name)
        entry = HookEntry(point=point, callback=callback, priority=priority)
        hook_id = f"{key}@{id(entry)}"

        if key not in self._hooks:
            self._hooks[key] = []
        self._hooks[key].append(entry)

        # 按优先级排序 (高优先)
        self._hooks[key].sort(key=lambda e: -e.priority)

        return hook_id

    def unregister_hook(self, hook_id: str) -> bool:
        """注销 hook。"""
        key = hook_id.split("@")[0]
        if key in self._hooks:
            before = len(self._hooks[key])
            self._hooks[key] = [e for e in self._hooks[key] if f"{key}@{id(e)}" != hook_id]
            return len(self._hooks[key]) < before
        return False

    def get_hooks(self, class_name: str, method_name: str) -> List[HookEntry]:
        """获取指定点的所有 hook。"""
        key = self._make_key(class_name, method_name)
        return [e for e in self._hooks.get(key, []) if e.active]

    def invoke_before(self, class_name: str, method_name: str, args: tuple) -> List[Any]:
        """执行所有 before 回调 (按优先级)。"""
        results = []
        for entry in self.get_hooks(class_name, method_name):
            if entry.callback.before:
                try:
                    result = entry.callback.before(*args)
                    results.append(result)
                except Exception as e:
                    results.append({"hook_error": str(e)})
            entry.invocation_count += 1
        return results

    def invoke_after(self, class_name: str, method_name: str, result: Any, args: tuple) -> Any:
        """执行所有 after 回调 (可修改返回值)。"""
        current_result = result
        for entry in self.get_hooks(class_name, method_name):
            if entry.callback.after:
                try:
                    modified = entry.callback.after(current_result, *args)
                    if modified is not None:
                        current_result = modified
                except Exception:
                    pass  # after 失败不阻断
        return current_result

    def list_hook_points(self) -> List[str]:
        """列出所有 hook 点。"""
        return list(self._hooks.keys())

    def get_stats(self) -> Dict[str, int]:
        """统计信息。"""
        total = sum(len(v) for v in self._hooks.values())
        active = sum(1 for v in self._hooks.values() for e in v if e.active)
        return {"total_hooks": total, "active_hooks": active, "hook_points": len(self._hooks)}


# Xposed 兼容层 (简化 API)
class XposedCompat:
    """Xposed API 兼容层 (findAndHookMethod 风格)"""

    def __init__(self, registry: Optional[HookRegistry] = None) -> None:
        self.registry = registry or HookRegistry()

    def find_and_hook_method(
        self,
        class_name: str,
        method_name: str,
        before: Optional[Callable] = None,
        after: Optional[Callable] = None,
        priority: int = 0,
    ) -> str:
        """Xposed 风格: findAndHookMethod。"""
        point = HookPoint(class_name=class_name, method_name=method_name)
        callback = HookCallback(before=before, after=after)
        return self.registry.register_hook(point, callback, priority)


__all__ = [
    "HookPoint",
    "HookCallback",
    "HookEntry",
    "HookRegistry",
    "XposedCompat",
]
