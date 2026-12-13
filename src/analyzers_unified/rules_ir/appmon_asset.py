"""absorption #31: AppMon gadget 免 root + 自动 hook 生成模式吸收 (B 口径)

AppMon (dpnishant, Apache-2.0, archived) — Frida gadget 注入框架
仓库: github.com/dpnishant/appmon (原 matrix1001/AppMon 转移)
模式吸收: gadget 免 root 注入 + 自动 hook 生成 + APK 重打包
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class GadgetConfig:
    """Frida gadget 配置 (AppMon 模式)"""

    interaction: str = "listen"  # listen | connect | script
    listen_port: int = 27042
    script_source: str = ""  # script 模式时的 JS 源码
    on_load: str = "wait"  # wait | resume


@dataclass
class HookTemplate:
    """自动生成的 hook 模板 (AppMon intruder 模式)"""

    target_class: str
    target_method: str
    hook_type: str  # full | args | return | both
    js_template: str = ""


class GadgetInjector:
    """Frida gadget 注入器 (AppMon 模式 — clean-room).

    模式吸收要点:
    1. 免 root 注入: gadget .so 注入 APK (无需设备 root)
    2. APK 重打包: 解包→注入→重签名
    3. gadget 配置: 交互模式 (listen/connect/script)
    """

    # 常见 ABI → gadget 库名
    ABI_GADGET_MAP = {
        "arm64-v8a": "libfrida-gadget.so",
        "armeabi-v7a": "libfrida-gadget.so",
        "x86": "libfrida-gadget.so",
        "x86_64": "libfrida-gadget.so",
    }

    def __init__(self) -> None:
        self._injected: List[Dict[str, Any]] = []

    def plan_injection(self, apk_info: Dict[str, Any]) -> Dict[str, Any]:
        """规划 APK 注入 (分析 APK 结构).

        Args:
            apk_info: {"package": ..., "abis": [...], "has_native": bool}

        Returns:
            注入计划
        """
        abis = apk_info.get("abis", ["arm64-v8a"])
        has_native = apk_info.get("has_native", False)

        steps = []
        # 1. 解包
        steps.append({"step": 1, "action": "decode", "tool": "apktool", "description": "APK 解包"})
        # 2. 注入 gadget
        for abi in abis:
            gadget = self.ABI_GADGET_MAP.get(abi)
            if gadget:
                steps.append(
                    {
                        "step": len(steps) + 1,
                        "action": "inject_gadget",
                        "abi": abi,
                        "library": gadget,
                        "target_dir": f"lib/{abi}/",
                        "description": f"注入 {gadget} 到 {abi}",
                    }
                )
        # 3. 修改 smali (加载 gadget)
        if has_native:
            steps.append(
                {
                    "step": len(steps) + 1,
                    "action": "patch_smali",
                    "description": "修改 Application.onCreate 加载 gadget",
                }
            )
        # 4. 重打包
        steps.append(
            {
                "step": len(steps) + 1,
                "action": "rebuild",
                "tool": "apktool",
                "description": "APK 重打包",
            }
        )
        # 5. 签名
        steps.append(
            {
                "step": len(steps) + 1,
                "action": "sign",
                "tool": "jarsigner/apksigner",
                "description": "重签名",
            }
        )

        return {
            "tool": "appmon_injector",
            "package": apk_info.get("package", ""),
            "injection_plan": steps,
            "total_steps": len(steps),
            "requires_root": False,  # 免 root!
            "backend_status": "real",
        }

    def generate_gadget_config(self, config: GadgetConfig) -> str:
        """生成 gadget 配置 JSON."""
        import json

        cfg = {
            "interaction": config.interaction,
        }
        if config.interaction == "listen":
            cfg["address"] = f"127.0.0.1:{config.listen_port}"
        elif config.interaction == "script":
            cfg["script"] = config.script_source
        cfg["on_load"] = config.on_load
        return json.dumps(cfg, indent=2)


class AutoHookGenerator:
    """自动 hook 生成器 (AppMon intruder 模式 — clean-room).

    模式吸收要点:
    1. 方法拦截: Java 类方法 hook
    2. 参数捕获: 参数值记录
    3. 返回值修改: 返回值拦截
    4. JS 模板: Frida JS 脚本生成
    """

    # JS hook 模板
    HOOK_TEMPLATES = {
        "full": """
Java.perform(function() {{
    var {cls} = Java.use("{class_name}");
    {cls}.{method}.overload(...).implementation = function() {{
        console.log("[HOOK] {class_name}.{method} called");
        console.log("[ARGS] " + JSON.stringify(arguments));
        var result = this.{method}.apply(this, arguments);
        console.log("[RETURN] " + result);
        return result;
    }};
}});
""",
        "args": """
Java.perform(function() {{
    var {cls} = Java.use("{class_name}");
    {cls}.{method}.overload(...).implementation = function() {{
        console.log("[ARGS] " + JSON.stringify(arguments));
        return this.{method}.apply(this, arguments);
    }};
}});
""",
        "return": """
Java.perform(function() {{
    var {cls} = Java.use("{class_name}");
    {cls}.{method}.overload(...).implementation = function() {{
        var result = this.{method}.apply(this, arguments);
        console.log("[RETURN] " + result);
        return result;
    }};
}});
""",
    }

    def generate_hook(
        self, class_name: str, method_name: str, hook_type: str = "full"
    ) -> HookTemplate:
        """生成 hook 模板."""
        # 类名简化 (com.example.Foo → Foo)
        short_name = class_name.split(".")[-1]
        template = self.HOOK_TEMPLATES.get(hook_type, self.HOOK_TEMPLATES["full"])
        js_code = template.format(cls=short_name, class_name=class_name, method=method_name)

        return HookTemplate(
            target_class=class_name,
            target_method=method_name,
            hook_type=hook_type,
            js_template=js_code,
        )

    def generate_batch_hooks(self, targets: List[Dict[str, str]]) -> List[HookTemplate]:
        """批量生成 hooks."""
        hooks = []
        for target in targets:
            hook = self.generate_hook(
                target.get("class", ""),
                target.get("method", ""),
                target.get("type", "full"),
            )
            hooks.append(hook)
        return hooks

    @staticmethod
    def extract_targets_from_code(code: str) -> List[Dict[str, str]]:
        """从代码中提取 hook 目标 (启发式)."""
        targets = []
        # 匹配 Java 方法调用模式
        pattern = re.compile(r"(\w+(?:\.\w+)+)\.(\w+)\s*\(")
        for match in pattern.finditer(code):
            full_path = match.group(1)
            method = match.group(2)
            # 过滤常见非目标
            if method in ("println", "print", "log", "debug"):
                continue
            targets.append({"class": full_path, "method": method, "type": "full"})
        return targets[:20]  # 限制数量


__all__ = [
    "GadgetConfig",
    "HookTemplate",
    "GadgetInjector",
    "AutoHookGenerator",
]
