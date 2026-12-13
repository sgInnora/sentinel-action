"""absorption #50: ATT&CK Mobile STIX 技术映射 vendor (B 口径)

vendor: assets/attack_mobile_mapping.json (125 技术 ID→name/platforms/tactics,
从 MITRE attack-stix-data mobile-attack bundle 精简, 27KB)
消费方: load() → RuleIR maps.attack 查询 + 覆盖图数据源
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional


ASSET_PATH = Path(__file__).parent / "assets" / "attack_mobile_mapping.json"
SOURCE_URI = "https://github.com/mitre-attack/attack-stix-data"


def load() -> Dict[str, Dict[str, Any]]:
    """加载 vendor 的 ATT&CK Mobile 技术映射。

    Returns:
        Dict[tech_id, {name, platforms, tactics, stix_id}] — 125 条
    """
    data = json.loads(ASSET_PATH.read_text(encoding="utf-8"))
    return data.get("techniques", {})


def lookup(tech_id: str) -> Optional[Dict[str, Any]]:
    """查询单个技术 ID (如 T1603)。"""
    return load().get(tech_id.upper())


def find_by_tactic(tactic: str) -> List[str]:
    """按战术查询技术 ID 列表 (覆盖图数据源)。"""
    return [tid for tid, info in load().items() if tactic in info.get("tactics", [])]


def to_rule_maps_attack(tech_ids: List[str]) -> List[str]:
    """规范化技术 ID 列表 (供 RuleIR.maps.attack 消费 — 大写去重)。"""
    return sorted({t.upper().strip() for t in tech_ids if t.strip()})


__all__ = ["load", "lookup", "find_by_tactic", "to_rule_maps_attack", "ASSET_PATH", "SOURCE_URI"]
