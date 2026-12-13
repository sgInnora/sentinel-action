"""APKLeaks vendor 资产加载 — absorption_ledger #6 (首个 B 级吸收落地)

vendor 文件: assets/apkleaks_regexes.json (Apache-2.0, 53 keys → 58 RuleIR)
消费方: 本模块 load() 供 full_scan/密钥扫描消费 (N2 B 口径: vendor+加载器+测试+consumer)
"""

from __future__ import annotations

from pathlib import Path
from typing import List

from .schema import RuleIR, load_apkleaks_style, register_rules


ASSET_PATH = Path(__file__).parent / "assets" / "apkleaks_regexes.json"
SOURCE_URI = "https://github.com/dwisiswant0/apkleaks"


def load() -> List[RuleIR]:
    """加载 vendor 的 APKLeaks 正则规则并注册到内存注册表。

    Returns:
        List[RuleIR]: 58 条密钥/凭证检测规则 (engine=regex)
    """
    import json

    flat = json.loads(ASSET_PATH.read_text(encoding="utf-8"))
    rules = load_apkleaks_style(flat, source_uri=SOURCE_URI)
    register_rules(rules)
    return rules


__all__ = ["load", "ASSET_PATH", "SOURCE_URI"]
