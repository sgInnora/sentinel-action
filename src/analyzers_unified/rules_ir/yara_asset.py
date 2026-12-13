"""absorption #41 + #23: YARA 干净室规则 vendor (B 口径)

vendor: assets/yara/android_packers.yar (10 条干净室规则 — APKiD 分类法思想,
特征自写: 7 厂商壳指纹 + 2 通用壳行为 + 1 混淆器)
依赖: yara-python>=4.5.0 (pyproject 已声明, static_analyzer/yara_engine.py 激活)
消费方: load() → yara.compile → match (扫描管线消费)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional


ASSET_PATH = Path(__file__).parent / "assets" / "yara" / "android_packers.yar"
SOURCE_NOTE = "clean-room (APKiD taxonomy-inspired, self-written signatures)"


def _ensure_yara() -> Any:
    import yara

    return yara


def load() -> Any:
    """编译 vendor 的 YARA 规则集。

    Returns:
        yara.Rules: 编译后的规则对象 (可直接 .match(data/file))
    """
    yara = _ensure_yara()
    return yara.compile(filepath=str(ASSET_PATH))


def scan_bytes(data: bytes) -> List[Dict[str, Any]]:
    """扫描二进制数据 (APK 内文件/DEX/SO)。

    Returns:
        List[{rule, tags, meta, strings}] — 命中的规则列表
    """
    rules = load()
    matches = rules.match(data=data)
    return [
        {
            "rule": m.rule,
            "tags": list(m.tags),
            "meta": dict(m.meta) if m.meta else {},
            "matched_strings": [str(s) for s in m.strings[:10]],
        }
        for m in matches
    ]


def scan_file(path: str) -> List[Dict[str, Any]]:
    """扫描文件 (externals=False 默认)。"""
    rules = load()
    matches = rules.match(filepath=path)
    return [
        {"rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta) if m.meta else {}}
        for m in matches
    ]


def get_rule_names() -> List[str]:
    """规则名清单 (registry 可观测性)。"""
    import re

    text = ASSET_PATH.read_text(encoding="utf-8")
    return re.findall(r"^rule (\w+)", text, re.MULTILINE)


__all__ = ["load", "scan_bytes", "scan_file", "get_rule_names", "ASSET_PATH", "SOURCE_NOTE"]
