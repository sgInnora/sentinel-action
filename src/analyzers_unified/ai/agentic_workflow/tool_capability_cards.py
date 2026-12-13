"""agentic_workflow.tool_capability_cards — 工具注册表语义化改造（TOP30 方案 13，P1）。

设计（能力卡 Capability Card）：
- 1014 工具从「名称+描述」升级为「能力卡」：
  - 基础元数据（name/description/module/parameters）
  - 适用场景（intents — 来自 INTENT_TOOL_MAP 静态预筛 + 飞轮经验动态数据）
  - 历史表现（per intent: success_rate / findings_rate / calls — 来自飞轮经验库）
- 用途：
  1. LLM 决策 prompt 注入（compact 格式，供工具选择）
  2. 工具检索/过滤（按意图/能力筛选）
  3. 飞轮数据消费闭环（经验数据 → 能力卡 → 更好的工具选择 → 更好的轨迹）

与现有层的关系：
- tool_registry.py: 工具注册与发现（name/description/schema）— 基础层
- flywheel/experience.py: 飞轮经验库（per intent per tool 成功率）— 数据层
- tool_capability_cards.py（本模块）: 能力卡聚合层 — 把两层融合成 per-tool 能力卡
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

from src.analyzers_unified.ai.agentic_workflow.tool_registry import get_tool_by_name


# 惰性导入避免循环依赖
_INTENT_TOOL_MAP: dict[str, list[str]] | None = None


def _get_intent_tool_map() -> dict[str, list[str]]:
    """惰性加载 INTENT_TOOL_MAP（避免循环导入）。"""
    global _INTENT_TOOL_MAP
    if _INTENT_TOOL_MAP is None:
        try:
            from src.analyzers_unified.ai.agentic_workflow.tools_autonomous import INTENT_TOOL_MAP

            _INTENT_TOOL_MAP = INTENT_TOOL_MAP
        except ImportError:
            _INTENT_TOOL_MAP = {}
    return _INTENT_TOOL_MAP


def _load_experience() -> dict | None:
    """惰性加载飞轮经验库。"""
    try:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.experience import load_experience

        return load_experience()
    except ImportError:
        return None


@dataclass
class CapabilityCard:
    """单个工具的能力卡（语义化元数据 + 历史表现）。"""

    name: str
    description: str = ""
    module: str = ""
    parameters: list[str] = field(default_factory=list)
    # 适用场景（静态预筛: INTENT_TOOL_MAP）
    applicable_intents: list[str] = field(default_factory=list)
    # 历史表现（飞轮经验: per intent）
    performance: dict[str, dict] = field(default_factory=dict)
    # 综合评分（历史表现聚合: 有数据的 intent 中最高 findings_rate × success_rate）
    overall_score: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)

    def to_compact(self) -> str:
        """紧凑格式（供 LLM 决策 prompt 注入）。"""
        parts = [f"{self.name}"]
        if self.description:
            desc = self.description[:100].replace("\n", " ")
            parts.append(f"desc: {desc}")
        if self.parameters:
            parts.append(f"params: {','.join(self.parameters[:5])}")
        if self.applicable_intents:
            parts.append(f"intents: {','.join(self.applicable_intents)}")
        if self.performance:
            perf_parts = []
            for intent, p in list(self.performance.items())[:3]:
                perf_parts.append(
                    f"{intent}(sr={p.get('rate', 0):.0%},"
                    f"fr={p.get('findings_rate', 0):.0%},"
                    f"n={p.get('ok', 0) + p.get('error', 0)})"
                )
            parts.append("perf: " + "; ".join(perf_parts))
        return " | ".join(parts)


def build_capability_card(tool_name: str) -> CapabilityCard | None:
    """构建单个工具的能力卡。

    融合三层：
    1. tool_registry 基础元数据（name/description/module/parameters）
    2. INTENT_TOOL_MAP 静态适用场景
    3. 飞轮经验库历史表现（per intent success_rate/findings_rate/calls）
    """
    tool = get_tool_by_name(tool_name)
    if tool is None:
        return None

    # 1. 基础元数据
    name = getattr(tool, "name", tool_name)
    description = (getattr(tool, "description", "") or "")[:200]
    module = getattr(tool, "__module__", "unknown")
    parameters: list[str] = []
    schema = getattr(tool, "args_schema", None)
    if schema:
        try:
            parameters = list(schema.model_fields.keys())
        except Exception:  # noqa: BLE001
            pass

    # 2. 静态适用场景
    intent_map = _get_intent_tool_map()
    applicable = [i for i, tools in intent_map.items() if tool_name in tools]

    # 3. 飞轮经验历史表现
    experience = _load_experience()
    performance: dict[str, dict] = {}
    if experience:
        rates = experience.get("tool_success_rates", {})
        for intent, tool_rates in rates.items():
            if tool_name in tool_rates:
                performance[intent] = tool_rates[tool_name]

    # 综合评分（有数据的 intent 中最高 findings_rate × success_rate）
    overall = 0.0
    for p in performance.values():
        score = p.get("findings_rate", 0.0) * p.get("rate", 0.0)
        overall = max(overall, score)

    return CapabilityCard(
        name=name,
        description=description,
        module=module,
        parameters=parameters,
        applicable_intents=applicable,
        performance=performance,
        overall_score=round(overall, 3),
    )


def build_capability_cards_batch(tool_names: list[str]) -> list[CapabilityCard]:
    """批量构建能力卡（跳过未注册的工具）。"""
    cards = []
    for name in tool_names:
        card = build_capability_card(name)
        if card is not None:
            cards.append(card)
    return cards


def inject_capability_cards(prompt: str, tool_names: list[str], max_cards: int = 12) -> str:
    """把能力卡注入 LLM 决策 prompt（compact 格式）。

    Args:
        prompt: 原始决策 prompt
        tool_names: 候选工具名列表
        max_cards: 最大注入卡数（防 prompt 膨胀）

    Returns:
        注入能力卡后的 prompt
    """
    cards = build_capability_cards_batch(tool_names[:max_cards])
    if not cards:
        return prompt
    lines = ["工具能力卡（语义化元数据 + 历史表现）:"]
    for card in cards:
        lines.append(f"  {card.to_compact()}")
    return prompt + "\n" + "\n".join(lines)


def filter_tools_by_capability(
    tool_names: list[str], intent: str, min_score: float = 0.0
) -> list[str]:
    """按能力卡筛选工具（适用场景 + 历史表现评分）。

    筛选逻辑：
    1. 能力卡 applicable_intents 包含该 intent → 保留
    2. 或 overall_score >= min_score（有历史表现数据）→ 保留
    3. 都不满足 → 过滤掉（但未注册的工具保留——可能是动态注册的）
    """
    result = []
    for name in tool_names:
        card = build_capability_card(name)
        if card is None:
            # 未注册 → 保留（可能是动态注册/测试工具）
            result.append(name)
            continue
        if intent in card.applicable_intents:
            result.append(name)
        elif card.overall_score >= min_score and card.performance:
            result.append(name)
    return result


def check_intent_tool_map_consistency() -> dict:
    """审计 INTENT_TOOL_MAP 与 runtime registry 的一致性。

    检测两类问题：
    1. dead_reference: INTENT_TOOL_MAP 引用了 registry 中不存在的工具
       （浪费决策槽位——预筛清单里的死条目）
    2. unclassified: registry 中存在但不在任何 intent 预筛清单里的工具
       （未被分类——可能漏覆盖）

    Returns:
        {"dead_references": {intent: [tool]}, "unclassified_count": int,
         "total_mapped": int, "total_registered": int}
    """
    from src.analyzers_unified.ai.agentic_workflow.tool_registry import get_tool_names

    intent_map = _get_intent_tool_map()
    registered = set(get_tool_names())

    dead_references: dict[str, list[str]] = {}
    mapped_tools: set[str] = set()
    for intent, tools in intent_map.items():
        dead = [t for t in tools if t not in registered]
        if dead:
            dead_references[intent] = dead
        mapped_tools.update(t for t in tools if t in registered)

    unclassified = registered - mapped_tools
    return {
        "dead_references": dead_references,
        "unclassified_count": len(unclassified),
        "unclassified_sample": sorted(unclassified)[:20],
        "total_mapped": len(mapped_tools),
        "total_registered": len(registered),
    }
