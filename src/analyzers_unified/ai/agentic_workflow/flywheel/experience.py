"""flywheel.experience — RSI 数据飞轮经验库（方案 6，P0）。

设计（RSIAgent training-free 思路）：
- 不训练模型，通过「经验库 + 策略库 + 反馈循环」实现 RSI
- 从轨迹自动蒸馏：工具成功率 / intent 工具矩阵 / 成功模式 / 失败模式
- 经验注入 autonomous 链（LLM 决策 prompt + 规则 fallback）

经验库结构：
    .planning/flywheel/experience/
    ├── tool_success_rates.json      # 工具历史成功率（按 intent 分类）
    ├── intent_tool_matrix.json      # intent → 有效工具组合
    ├── success_patterns.json        # 高频成功模式
    ├── failure_patterns.json        # 高频失败模式
    └── sop_rules.json               # 显式 SOP 规则（注入系统提示词）
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any


# 经验库目录
EXPERIENCE_DIR = Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "experience"
TRAJECTORY_DIR = Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "trajectories"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def load_trajectories() -> list[dict]:
    """加载所有轨迹（JSONL）。"""
    trajectories = []
    if not TRAJECTORY_DIR.exists():
        return trajectories
    for f in sorted(TRAJECTORY_DIR.glob("*.jsonl")):
        for line in f.read_text(encoding="utf-8").strip().split("\n"):
            if not line:
                continue
            try:
                trajectories.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return trajectories


def extract_experience(trajectories: list[dict]) -> dict:
    """从轨迹自动蒸馏经验。

    返回：
        {
            "tool_success_rates": {intent: {tool: {ok, error, rate}}},
            "intent_tool_matrix": {intent: [有效工具组合]},
            "success_patterns": [...],
            "failure_patterns": [...],
            "sop_rules": [...],
        }
    """
    # 1. 工具成功率统计（按 intent 分类）
    # c181: 增加 findings 命中计数（findings_count>0 的调用次数）
    tool_stats: dict[str, dict[str, dict[str, int]]] = defaultdict(
        lambda: defaultdict(lambda: {"ok": 0, "error": 0, "not_found": 0, "findings": 0})
    )
    intent_tools: dict[str, list[list[str]]] = defaultdict(list)
    failure_reasons: dict[str, int] = defaultdict(int)

    for t in trajectories:
        intent = t.get("intent", "unknown")
        tools_in_round: list[str] = []
        for r in t.get("rounds", []):
            for tc in r.get("tool_calls", []):
                tool = tc.get("tool", "unknown")
                status = tc.get("status", "error")
                tools_in_round.append(tool)
                if status == "ok":
                    tool_stats[intent][tool]["ok"] += 1
                    if tc.get("findings_count", 0) > 0:
                        tool_stats[intent][tool]["findings"] += 1
                elif status == "not_found":
                    tool_stats[intent][tool]["not_found"] += 1
                    failure_reasons["not_found"] += 1
                else:
                    tool_stats[intent][tool]["error"] += 1
                    err = tc.get("error", "")
                    if "timeout" in err.lower():
                        failure_reasons["timeout"] += 1
                    elif "not found" in err.lower():
                        failure_reasons["not_found"] += 1
                    else:
                        failure_reasons["other"] += 1
        # 成功轨迹的工具组合
        if t.get("final", {}).get("total_findings", 0) > 0:
            intent_tools[intent].append(tools_in_round)

    # 计算成功率
    tool_success_rates = {}
    for intent, tools in tool_stats.items():
        tool_success_rates[intent] = {}
        for tool, stats in tools.items():
            total = stats["ok"] + stats["error"] + stats["not_found"]
            rate = stats["ok"] / total if total > 0 else 0.0
            # c181: findings 产出率（产出 findings 的调用比例）
            findings_rate = stats["findings"] / stats["ok"] if stats["ok"] > 0 else 0.0
            tool_success_rates[intent][tool] = {
                "ok": stats["ok"],
                "error": stats["error"],
                "not_found": stats["not_found"],
                "rate": round(rate, 3),
                "findings": stats["findings"],
                "findings_rate": round(findings_rate, 3),
            }

    # 2. intent → 有效工具组合（高频成功模式）
    intent_tool_matrix = {}
    for intent, combos in intent_tools.items():
        # 统计工具组合频率
        combo_counts: dict[str, int] = defaultdict(int)
        for combo in combos:
            key = ",".join(sorted(set(combo)))
            combo_counts[key] += 1
        # 取 top 3 高频组合
        top_combos = sorted(combo_counts.items(), key=lambda x: -x[1])[:3]
        intent_tool_matrix[intent] = [
            {"tools": combo.split(","), "count": count} for combo, count in top_combos
        ]

    # 3. 失败模式
    failure_patterns = [
        {"reason": reason, "count": count}
        for reason, count in sorted(failure_reasons.items(), key=lambda x: -x[1])
    ]

    # 4. SOP 规则（从经验蒸馏）
    sop_rules = _distill_sop_rules(tool_success_rates, intent_tool_matrix)

    return {
        "generated_at": _now_iso(),
        "trajectory_count": len(trajectories),
        "tool_success_rates": tool_success_rates,
        "intent_tool_matrix": intent_tool_matrix,
        "success_patterns": intent_tool_matrix,  # 同结构
        "failure_patterns": failure_patterns,
        "sop_rules": sop_rules,
    }


def _distill_sop_rules(tool_success_rates: dict, intent_tool_matrix: dict) -> list[dict]:
    """从经验蒸馏 SOP 规则。"""
    rules = []
    for intent, tools in tool_success_rates.items():
        # 高成功率工具（>80%）
        high_rate = [t for t, s in tools.items() if s["rate"] > 0.8 and s["ok"] >= 2]
        if high_rate:
            rules.append(
                {
                    "intent": intent,
                    "rule": f"分析 {intent} 时优先用高成功率工具: {', '.join(high_rate)}",
                    "confidence": round(
                        sum(tools[t]["rate"] for t in high_rate) / len(high_rate), 3
                    ),
                }
            )
        # 低成功率工具（<50%）
        low_rate = [t for t, s in tools.items() if s["rate"] < 0.5 and (s["ok"] + s["error"]) >= 2]
        if low_rate:
            rules.append(
                {
                    "intent": intent,
                    "rule": f"分析 {intent} 时避免低成功率工具: {', '.join(low_rate)}",
                    "confidence": 0.5,
                }
            )
    return rules


def save_experience(experience: dict) -> Path:
    """保存经验库到磁盘。"""
    EXPERIENCE_DIR.mkdir(parents=True, exist_ok=True)
    path = EXPERIENCE_DIR / "experience.json"
    path.write_text(json.dumps(experience, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def load_experience() -> dict | None:
    """加载经验库（供 autonomous 链注入）。"""
    path = EXPERIENCE_DIR / "experience.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def build_experience_prompt(intent: str) -> str:
    """构建经验注入 prompt（供 autonomous 链 LLM 决策使用）。"""
    exp = load_experience()
    if not exp:
        return ""
    lines = ["历史经验（来自飞轮轨迹蒸馏）:"]
    # 工具成功率
    rates = exp.get("tool_success_rates", {}).get(intent, {})
    if rates:
        top = sorted(rates.items(), key=lambda x: -x[1]["rate"])[:5]
        lines.append(
            f"  {intent} 工具成功率: " + ", ".join(f"{t}({s['rate']:.0%})" for t, s in top)
        )
    # SOP 规则
    for rule in exp.get("sop_rules", []):
        if rule.get("intent") == intent:
            lines.append(f"  规则: {rule['rule']}")
    return "\n".join(lines) if len(lines) > 1 else ""


def update_from_trajectory(trajectory: dict) -> None:
    """从单条轨迹增量更新经验库（实时飞轮）。"""
    exp = load_experience()
    if exp is None:
        exp = {
            "generated_at": _now_iso(),
            "trajectory_count": 0,
            "tool_success_rates": {},
            "intent_tool_matrix": {},
            "success_patterns": {},
            "failure_patterns": [],
            "sop_rules": [],
        }
    # 简化：重新蒸馏（轨迹量小时可接受）
    all_trajs = load_trajectories()
    if trajectory not in all_trajs:
        all_trajs.append(trajectory)
    exp = extract_experience(all_trajs)
    save_experience(exp)
