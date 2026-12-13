"""absorption #7: iLEAPP 解析器插件架构模式吸收 (B 口径)

iLEAPP (abrignoni, MIT) — iOS 日志/事件/Plist 解析器
模式吸收: 解析器插件架构 (每个 artifact 一个插件, 自动发现+注册)
消费方: parse_artifacts() 供 iOS 取证管线消费
现有基础: formats/ios/ 已有 plistlib 消费 (ipa_analyzer.py L24)
"""

from __future__ import annotations

import plistlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union


@dataclass
class ArtifactParser:
    """iLEAPP 风格 artifact 解析器插件"""

    name: str  # artifact 名称 (如 "com.apple.security.plist")
    category: str  # 分类 (如 "security", "network", "usage")
    file_patterns: List[str]  # 匹配的文件 glob (如 ["**/com.apple.security.plist"])
    parser_func: Callable[[Path], Dict[str, Any]]  # 解析函数
    description: str = ""


class ArtifactParserRegistry:
    """解析器插件注册表 (iLEAPP 插件架构模式 — clean-room 实现)。

    模式吸收要点:
    1. 每 artifact 一插件: 每个 plist/日志文件类型独立插件
    2. 自动发现: discover() 扫描目录匹配文件模式
    3. 注册表: register() + get_parser() 查找
    4. 批量解析: parse_artifacts() 一键解析所有匹配文件
    """

    def __init__(self) -> None:
        self._parsers: Dict[str, ArtifactParser] = {}

    def register(self, parser: ArtifactParser) -> None:
        """注册解析器插件。"""
        if parser.name in self._parsers:
            raise ValueError(f"Parser already registered: {parser.name}")
        self._parsers[parser.name] = parser

    def get_parser(self, name: str) -> Optional[ArtifactParser]:
        return self._parsers.get(name)

    def list_parsers(self, category: Optional[str] = None) -> List[str]:
        """列出解析器 (可按分类过滤)。"""
        if category:
            return [n for n, p in self._parsers.items() if p.category == category]
        return list(self._parsers.keys())

    def discover(self, root: Path) -> Dict[str, List[Path]]:
        """发现匹配的 artifact 文件。

        Returns:
            {parser_name: [matched_files]}
        """
        matches: Dict[str, List[Path]] = {}
        for name, parser in self._parsers.items():
            found = []
            for pattern in parser.file_patterns:
                found.extend(root.glob(pattern))
            if found:
                matches[name] = found
        return matches

    def parse_artifacts(self, root: Path) -> Dict[str, Any]:
        """批量解析所有匹配的 artifact。

        Returns:
            {parser_name: {"files": [...], "results": [...]}}
        """
        discovered = self.discover(root)
        results: Dict[str, Any] = {}
        for parser_name, files in discovered.items():
            parser = self._parsers[parser_name]
            parsed = []
            for f in files:
                try:
                    parsed.append(parser.parser_func(f))
                except Exception as e:  # fail-soft per artifact
                    parsed.append({"error": str(e), "file": str(f)})
            results[parser_name] = {"files": [str(f) for f in files], "results": parsed}
        return results


# ----------------------------------------------------------------------
# 内置解析器 (常见 iOS artifact)
# ----------------------------------------------------------------------


def _parse_plist(path: Path) -> Dict[str, Any]:
    """解析 plist 文件。"""
    with open(path, "rb") as f:
        return plistlib.load(f)


def _parse_info_plist(path: Path) -> Dict[str, Any]:
    """解析 Info.plist (应用元数据)。"""
    data = _parse_plist(path)
    # 提取安全相关字段
    security_fields = {
        k: data.get(k)
        for k in [
            "NSAppTransportSecurity",
            "CFBundleDisplayName",
            "CFBundleIdentifier",
            "CFBundleVersion",
            "UIBackgroundModes",
            "com.apple.developer",
        ]
        if k in data
    }
    return {"type": "info_plist", "security": security_fields, "all_keys": list(data.keys())}


# 全局注册表
_registry: Optional[ArtifactParserRegistry] = None


def get_registry() -> ArtifactParserRegistry:
    """获取全局解析器注册表 (含内置解析器)。"""
    global _registry
    if _registry is None:
        _registry = ArtifactParserRegistry()
        # 注册内置解析器
        _registry.register(
            ArtifactParser(
                name="info_plist",
                category="metadata",
                file_patterns=["**/Info.plist", "**/*.app/Info.plist"],
                parser_func=_parse_info_plist,
                description="iOS app metadata + security config",
            )
        )
        _registry.register(
            ArtifactParser(
                name="generic_plist",
                category="settings",
                file_patterns=["**/*.plist"],
                parser_func=_parse_plist,
                description="Generic plist settings",
            )
        )
    return _registry


__all__ = [
    "ArtifactParser",
    "ArtifactParserRegistry",
    "get_registry",
]
