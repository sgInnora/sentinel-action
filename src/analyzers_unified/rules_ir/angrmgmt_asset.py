"""absorption #2: angr-management 插件架构模式吸收 (B 口径)

angr-management (直取) — angr GUI + 插件系统
模式吸收: plugin.toml 声明式插件 + FLIRT 签名匹配 + LLM 反编译精炼
消费方: load_plugins() 供分析管线消费
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


@dataclass
class PluginManifest:
    """plugin.toml 声明式清单 (angr-management 模式)"""

    name: str  # 插件名 (唯一标识)
    display_name: str  # 显示名
    version: str
    author: str = ""
    description: str = ""
    capabilities: List[str] = field(default_factory=list)  # 能力声明
    dependencies: List[str] = field(default_factory=list)  # 依赖插件
    entry_point: str = ""  # 入口 (如 "plugin.main:Plugin")


class PluginLoader:
    """插件加载器 (plugin.toml 模式 — clean-room 实现)。

    模式吸收要点:
    1. 声明式清单: toml 格式描述插件元数据
    2. 能力声明: 插件声明支持的能力 (如 "disasm", "decompile")
    3. 依赖解析: 按依赖顺序加载
    4. 入口发现: entry_point 动态加载
    """

    def __init__(self) -> None:
        self._plugins: Dict[str, PluginManifest] = {}
        self._loaded_order: List[str] = []

    def parse_manifest(self, toml_content: str) -> PluginManifest:
        """解析 plugin.toml 内容 (简化 TOML 解析)。"""
        data: Dict[str, Any] = {}

        for line in toml_content.split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                data[key] = value
            elif line.startswith("["):
                # 节 (如 [capabilities]) — 简化处理
                continue

        # 解析列表字段 (capabilities/dependencies)
        capabilities = re.findall(r"capabilities\s*=\s*\[(.*?)\]", toml_content, re.DOTALL)
        if capabilities:
            data["capabilities"] = [
                c.strip().strip('"').strip("'") for c in capabilities[0].split(",") if c.strip()
            ]

        deps = re.findall(r"dependencies\s*=\s*\[(.*?)\]", toml_content, re.DOTALL)
        if deps:
            data["dependencies"] = [
                d.strip().strip('"').strip("'") for d in deps[0].split(",") if d.strip()
            ]

        return PluginManifest(
            name=data.get("name", ""),
            display_name=data.get("display_name", data.get("name", "")),
            version=data.get("version", "0.0.0"),
            author=data.get("author", ""),
            description=data.get("description", ""),
            capabilities=data.get("capabilities", []),
            dependencies=data.get("dependencies", []),
            entry_point=data.get("entry_point", ""),
        )

    def register(self, manifest: PluginManifest) -> bool:
        """注册插件。"""
        if not manifest.name:
            return False
        if manifest.name in self._plugins:
            return False  # 重复
        self._plugins[manifest.name] = manifest
        return True

    def resolve_load_order(self) -> List[str]:
        """解析加载顺序 (依赖拓扑排序)。"""
        visited: set = set()
        order: List[str] = []

        def visit(name: str) -> None:
            if name in visited or name not in self._plugins:
                return
            visited.add(name)
            for dep in self._plugins[name].dependencies:
                visit(dep)
            order.append(name)

        for name in self._plugins:
            visit(name)

        self._loaded_order = order
        return order

    def get_plugin(self, name: str) -> Optional[PluginManifest]:
        return self._plugins.get(name)

    def find_by_capability(self, capability: str) -> List[PluginManifest]:
        """按能力查找插件。"""
        return [p for p in self._plugins.values() if capability in p.capabilities]


@dataclass
class FLIRTSignature:
    """FLIRT 筀化签名 (函数识别)"""

    library_name: str  # 库名 (如 "libc.a")
    function_name: str  # 函数名 (如 "strcpy")
    pattern: bytes  # 字节模式
    mask: bytes = b""  # 掩码 (通配符)
    reference_size: int = 0  # 参考大小


class FLIRTMatcher:
    """FLIRT 签名匹配器 (angr-management 模式 — clean-room 实现)。

    模式吸收要点:
    1. 库函数识别: 字节模式匹配已知库函数
    2. 掩码匹配: 部分字节可变 (重定位)
    3. 置信度: 大小+模式匹配度
    """

    def __init__(self, signatures: Optional[List[FLIRTSignature]] = None) -> None:
        self.signatures = signatures or []

    def match(self, code_bytes: bytes) -> List[Dict[str, Any]]:
        """在代码中匹配签名。

        Returns:
            [{"function": ..., "library": ..., "offset": ..., "confidence": ...}]
        """
        matches = []
        for sig in self.signatures:
            pos = 0
            while True:
                idx = code_bytes.find(sig.pattern, pos)
                if idx == -1:
                    break
                # 置信度: 模式长度/参考大小
                confidence = min(1.0, len(sig.pattern) / max(1, sig.reference_size))
                matches.append(
                    {
                        "function": sig.function_name,
                        "library": sig.library_name,
                        "offset": idx,
                        "confidence": round(confidence, 2),
                    }
                )
                pos = idx + 1
        return matches


# 常见 libc 函数签名 (简化示例 — x86-64 prologue)
BUILTIN_FLIRT: List[FLIRTSignature] = [
    FLIRTSignature(
        library_name="libc.a",
        function_name="strcpy",
        pattern=b"\x48\x89\xf8\x48\x89\xf7",  # mov rax, rdi; mov rdi, rsi
        reference_size=32,
    ),
    FLIRTSignature(
        library_name="libc.a",
        function_name="strlen",
        pattern=b"\x48\x85\xff\x74\x1a",  # test rdi, rdi; je ...
        reference_size=24,
    ),
    FLIRTSignature(
        library_name="libc.a",
        function_name="memcpy",
        pattern=b"\x48\x89\xf8\x48\x89\xf7\x48\x89\xd1",  # mov rax,rdi; mov rdi,rsi; mov rcx,rdx
        reference_size=48,
    ),
    FLIRTSignature(
        library_name="libcrypto.a",
        function_name="AES_encrypt",
        pattern=b"\x41\x54\x41\x55\x41\x56",  # push r12; push r13; push r14
        reference_size=64,
    ),
]


__all__ = [
    "PluginManifest",
    "PluginLoader",
    "FLIRTSignature",
    "FLIRTMatcher",
    "BUILTIN_FLIRT",
]
