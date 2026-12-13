"""absorption #39: Nuclei 模板 vendor 资产加载 (B 口径)

vendor: assets/nuclei/*.yaml (MIT, 5 个 CVE 模板 — matcher DSL 语义样例)
消费方: load() → load_nuclei_style → register_rules
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .schema import RuleIR, register_rules


ASSET_DIR = Path(__file__).parent / "assets" / "nuclei"
SOURCE_URI = "https://github.com/projectdiscovery/nuclei-templates"


def _parse_yaml_minimal(text: str) -> Dict[str, Any]:
    """极简 YAML 解析 (仅 nuclei 模板的顶层结构 — 避免 PyYAML 强依赖)。

    提取 id/info(name/severity/description/tags)/matchers 的 JSON 等价物。
    完整 YAML 解析在 Wave2 接 PyYAML; 此处为 vendor 验证的最小路径。
    """
    # 用 PyYAML 若可用
    try:
        import yaml

        return yaml.safe_load(text) or {}
    except ImportError:
        import logging

        logging.getLogger(__name__).warning(
            "PyYAML unavailable — nuclei template parsing degraded to minimal "
            "extraction (id/severity/name only); install PyYAML for full semantics"
        )
    # 极简回退: 提取 id 与 severity
    result: Dict[str, Any] = {"id": "", "info": {}, "matchers": []}
    for line in text.splitlines():
        if line.startswith("id: "):
            result["id"] = line[4:].strip()
        elif line.startswith("  severity: ") and not result["info"].get("severity"):
            result["info"]["severity"] = line[12:].strip()
        elif line.startswith("  name: ") and not result["info"].get("name"):
            result["info"]["name"] = line[8:].strip()
    return result


def load() -> List[RuleIR]:
    """加载 vendor 的 Nuclei 模板并注册。

    Returns:
        List[RuleIR]: CVE 检测规则 (engine=nuclei, matcher DSL 语义)
    """
    from .schema import load_nuclei_style

    templates: List[Dict[str, Any]] = []
    for tpl_path in sorted(ASSET_DIR.glob("*.yaml")):
        templates.append(_parse_yaml_minimal(tpl_path.read_text(encoding="utf-8")))
    rules = load_nuclei_style(templates, source_uri=SOURCE_URI)
    register_rules(rules)
    return rules


__all__ = ["load", "ASSET_DIR", "SOURCE_URI"]
