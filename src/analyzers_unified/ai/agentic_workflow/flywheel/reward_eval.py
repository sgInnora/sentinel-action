"""flywheel.reward_eval — reward 信号质量评估层（c162）。

对飞轮轨迹语料做 reward 信号质量评估（区分度/覆盖率/置信度分布），
输出可追踪的单一质量分（0-1），供 scorecard delta 与收敛判定。

维度（等权）：
- verification_confirmed_rate: confirmed 占比（reward 主信号强度）
- intent_coverage: 覆盖意图比例（6 类标准意图）
- tool_diversity: 每意图 distinct 工具列表数（探索充分性，对数饱和）
- dpo_contrast: DPO 对构建率（kept / attempted，区分度守卫后）
"""

from __future__ import annotations

import json
import math
from collections import Counter


STANDARD_INTENTS = [
    "secret_extraction",
    "malware_analysis",
    "vulnerability_inventory",
    "hardening_identification",
    "rce_chain",
    "supply_chain",
]


def evaluate_reward_quality(
    trajectories: list[dict], dpo_pairs: int = 0, dpo_identical_skipped: int = 0
) -> dict:
    """评估 reward 信号质量，返回分维度统计 + 总分。"""
    n = len(trajectories)
    if n == 0:
        return {"n_trajectories": 0, "score": 0.0, "dimensions": {}}

    # 1. 验证状态分布
    status = Counter()
    for t in trajectories:
        for f in t.get("final", {}).get("findings", []):
            status[(f.get("verification") or {}).get("status", "unknown")] += 1
    n_findings = sum(status.values())
    confirmed_rate = status.get("confirmed", 0) / n_findings if n_findings else 0.0

    # 2. 意图覆盖
    intents = Counter(t.get("intent", "auto") for t in trajectories)
    covered = sum(1 for i in STANDARD_INTENTS if intents.get(i))
    intent_coverage = covered / len(STANDARD_INTENTS)

    # 3. 工具选择多样性（每意图 distinct 列表，对数饱和归一）
    lists_by_intent: dict[str, set] = {}
    for t in trajectories:
        rounds = t.get("rounds") or []
        if rounds:
            key = tuple(rounds[0].get("decision", {}).get("tools", []))
            lists_by_intent.setdefault(t.get("intent", "auto"), set()).add(key)
    per_intent_div = [len(v) for v in lists_by_intent.values() if v]
    avg_div = sum(per_intent_div) / len(per_intent_div) if per_intent_div else 0.0
    # 1 种=0 分，8 种饱和=1 分
    tool_diversity = min(1.0, math.log1p(max(0.0, avg_div - 1)) / math.log(8))

    # 4. DPO 区分度（kept / attempted）
    attempted = dpo_pairs + dpo_identical_skipped
    dpo_contrast = dpo_pairs / attempted if attempted else 0.0

    dims = {
        "verification_confirmed_rate": round(confirmed_rate, 3),
        "intent_coverage": round(intent_coverage, 3),
        "tool_diversity": round(tool_diversity, 3),
        "dpo_contrast": round(dpo_contrast, 3),
    }
    score = round(sum(dims.values()) / len(dims), 3)
    return {
        "n_trajectories": n,
        "n_findings": n_findings,
        "verification_dist": dict(status),
        "intent_dist": dict(intents),
        "distinct_tool_lists_per_intent": {k: len(v) for k, v in lists_by_intent.items()},
        "dpo_pairs": dpo_pairs,
        "dpo_identical_skipped": dpo_identical_skipped,
        "dimensions": dims,
        "score": score,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="reward 信号质量评估")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)

    from src.analyzers_unified.ai.agentic_workflow.flywheel.experience import load_trajectories
    from src.analyzers_unified.ai.agentic_workflow.flywheel.export_training import build_dpo_pairs

    trajs = load_trajectories()
    stats: dict = {}
    pairs = build_dpo_pairs(trajs, stats=stats)
    report = evaluate_reward_quality(trajs, len(pairs), stats.get("identical_skipped", 0))
    print(json.dumps(report, ensure_ascii=False, indent=1 if not args.json else None))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
