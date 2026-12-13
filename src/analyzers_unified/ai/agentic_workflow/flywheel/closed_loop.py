"""flywheel.closed_loop — 飞轮闭环回放验证（c168）。

验证经验注入层（c153）是否真正命中有效工具：
- effective tools：高质量轨迹中实际产出 confirmed findings 的工具（回放真值）
- experience top-5：经验库按成功率推荐的工具（注入 LLM 决策的内容）
- static pre-screen：INTENT_TOOL_MAP 静态预筛清单（无飞轮基线）

指标：hit_rate = |recommended ∩ effective| / |effective|（按意图聚合）。
经验层相对静态清单的提升 = 闭环健康度。
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from src.analyzers_unified.ai.agentic_workflow.flywheel.experience import load_experience
from src.analyzers_unified.ai.agentic_workflow.flywheel.export_training import _is_high_quality


def _effective_tools_by_intent(trajectories: list[dict]) -> dict[str, set]:
    """高质量轨迹中实际产出 confirmed findings 的工具（回放真值）。"""
    effective: dict[str, set] = defaultdict(set)
    for t in trajectories:
        if not _is_high_quality(t):
            continue
        intent = t.get("intent", "auto")
        for r in t.get("rounds", []):
            for tc in r.get("tool_calls", []):
                if tc.get("findings_count", 0) > 0:
                    effective[intent].add(tc.get("tool"))
    return dict(effective)


def _experience_top_tools(exp: dict, intent: str, k: int = 5) -> set:
    rates = exp.get("tool_success_rates", {}).get(intent, {})
    # c181: 排序主信号改为 findings_rate（产出 findings 的调用比例），
    # 次级 rate（执行成功率）—— 修复 rate 全 1.0 时退化为插入序的问题
    top = sorted(
        rates.items(),
        key=lambda x: (-x[1].get("findings_rate", 0.0), -x[1].get("rate", 0.0)),
    )[:k]
    return {t for t, _ in top}


def _static_prescreen(intent: str) -> set:
    from src.analyzers_unified.ai.agentic_workflow.tools_autonomous import INTENT_TOOL_MAP

    return set(INTENT_TOOL_MAP.get(intent, []))


def _hit_rate(recommended: set, effective: set) -> float | None:
    if not effective:
        return None
    if not recommended:
        return 0.0
    return len(recommended & effective) / len(effective)


def evaluate_closed_loop(trajectories: list[dict]) -> dict:
    """闭环回放评估：经验层 vs 静态预筛的 effective 工具命中率。"""
    exp = load_experience() or {}
    effective = _effective_tools_by_intent(trajectories)
    per_intent = {}
    exp_hits, static_hits, n = [], [], 0
    for intent, eff in sorted(effective.items()):
        exp_rate = _hit_rate(_experience_top_tools(exp, intent), eff)
        static_rate = _hit_rate(_static_prescreen(intent), eff)
        if exp_rate is None or static_rate is None:
            continue
        n += 1
        exp_hits.append(exp_rate)
        static_hits.append(static_rate)
        per_intent[intent] = {
            "effective_tools": sorted(eff),
            "experience_hit_rate": round(exp_rate, 3),
            "static_hit_rate": round(static_rate, 3),
        }

    def _avg(xs: Any) -> Any:
        return round(sum(xs) / len(xs), 3) if xs else None

    return {
        "n_intents_evaluated": n,
        "per_intent": per_intent,
        "experience_hit_rate_avg": _avg(exp_hits),
        "static_hit_rate_avg": _avg(static_hits),
        "flywheel_lift": (
            round(_avg(exp_hits) - _avg(static_hits), 3)
            if _avg(exp_hits) is not None and _avg(static_hits) is not None
            else None
        ),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="飞轮闭环回放验证")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    from src.analyzers_unified.ai.agentic_workflow.flywheel.experience import load_trajectories

    report = evaluate_closed_loop(load_trajectories())
    print(json.dumps(report, ensure_ascii=False, indent=1 if not args.json else None))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
