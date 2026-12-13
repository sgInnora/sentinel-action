"""absorption #49: MASTG 首批 20 测试用例 vendor (B 口径)

vendor: assets/mastg/mastg_first20.yaml (19 严格静态 + 1 边界, CC BY-SA 结构吸收)
消费方: load() → RuleIR (masvs 映射) + 检测模式查询
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path
from typing import Any, Dict, List, Optional

from .schema import RuleEngine, RuleIR, RuleMaps, RuleMatch, RuleSource, register_rules


ASSET_PATH = Path(__file__).parent / "assets" / "mastg" / "mastg_first20.yaml"
SOURCE_URI = "https://github.com/OWASP/mastg/tree/master/tests-beta/android"


def _load_yaml() -> Dict[str, Any]:
    import yaml

    return yaml.safe_load(ASSET_PATH.read_text(encoding="utf-8"))


def load() -> List[RuleIR]:
    """加载 MASTG 首批 20 测试用例为 RuleIR 列表并注册。

    Returns:
        List[RuleIR]: 20 条测试规则 (engine=regex, masvs 映射)
    """
    data = _load_yaml()
    rules: List[RuleIR] = []
    for t in data.get("tests", []):
        # 检测模式: patterns 合并为 regex body
        patterns = t.get("patterns", [])
        body = "|".join(patterns) if patterns else t.get("check", t["id"])
        masvs = t.get("masvs", "")
        rules.append(
            RuleIR(
                id=t["id"],
                name=t["id"],
                description=t.get("description", ""),
                match=RuleMatch(engine=RuleEngine.REGEX, body=body),
                maps=RuleMaps(masvs=[masvs] if masvs else []),
                severity="medium",
                confidence=0.8 if t.get("maturity") == "complete" else 0.5,
                tags=["mastg", t.get("category", "").lower(), t.get("maturity", "")],
                source=RuleSource(
                    format="mastg_yaml",
                    uri=SOURCE_URI,
                    license="CC BY-SA 4.0 (structure)",
                    imported_at=_now_iso(),
                    absorption_id="49",
                ),
            )
        )
    register_rules(rules)
    return rules


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(UTC).isoformat()


def get_by_category(category: str) -> List[Dict[str, Any]]:
    """按类别查询测试 (STORAGE/CRYPTO/NETWORK)。"""
    data = _load_yaml()
    return [t for t in data.get("tests", []) if t.get("category") == category.upper()]


def get_mature_tests() -> List[Dict[str, Any]]:
    """成熟度 complete 的测试 (优先落地项)。"""
    data = _load_yaml()
    return [t for t in data.get("tests", []) if t.get("maturity") == "complete"]


def get_test(test_id: str) -> Optional[Dict[str, Any]]:
    """查询单个测试。"""
    data = _load_yaml()
    for t in data.get("tests", []):
        if t["id"] == test_id:
            return t
    return None


__all__ = ["load", "get_by_category", "get_mature_tests", "get_test", "ASSET_PATH", "SOURCE_URI"]
