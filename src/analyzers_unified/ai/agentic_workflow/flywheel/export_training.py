"""flywheel.export_training — post-training 语料导出（阶段 2，B300×2 就绪）。

设计（NeoHorse-1 agentic post-training 思路）：
- 轨迹 → SFT 格式（messages：system/user/assistant）
- 轨迹 → DPO 格式（chosen/rejected 对：成功 vs 失败工具选择）
- 质量过滤：只导出高质量轨迹（confirmed findings + 高工具成功率）

SFT 样本（工具选择决策）：
    {"messages": [
        {"role": "system", "content": "你是安全分析编排决策器..."},
        {"role": "user", "content": "目标: app.apk 意图: secret_extraction 可用工具: [...]"},
        {"role": "assistant", "content": "{\"action\": \"select_tools\", \"tools\": [...]}"},
    ]}

DPO 对（同一意图下成功 vs 失败的工具选择）：
    {"prompt": [...], "chosen": [...], "rejected": [...]}
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any

from src.analyzers_unified.ai.agentic_workflow.flywheel.experience import load_trajectories
from src.analyzers_unified.ai.agentic_workflow.flywheel.verify import CONFIRMED


# 语料输出目录
EXPORT_DIR = Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "training_data"

SYSTEM_PROMPT = "你是全自动安全分析的编排决策器。根据目标与意图选择分析工具组合。"

# 质量过滤阈值
MIN_CONFIRMED_FINDINGS = 1  # 至少 1 个 confirmed finding
MIN_TOOL_SUCCESS_RATE = 0.5  # 工具成功率下界


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _trajectory_quality(t: dict) -> dict:
    """轨迹质量快照（confirmed findings 数 + 工具成功率）。"""
    final = t.get("final", {})
    findings = final.get("findings", [])
    confirmed = sum(1 for f in findings if (f.get("verification") or {}).get("status") == CONFIRMED)
    total_calls = 0
    ok_calls = 0
    for r in t.get("rounds", []):
        for tc in r.get("tool_calls", []):
            total_calls += 1
            if tc.get("status") == "ok":
                ok_calls += 1
    return {
        "confirmed_findings": confirmed,
        "total_findings": len(findings),
        "tool_success_rate": (ok_calls / total_calls) if total_calls else 0.0,
        "total_calls": total_calls,
    }


def _is_high_quality(t: dict) -> bool:
    """质量过滤：confirmed findings ≥1 且工具成功率 ≥0.5。"""
    q = _trajectory_quality(t)
    return (
        q["confirmed_findings"] >= MIN_CONFIRMED_FINDINGS
        and q["tool_success_rate"] >= MIN_TOOL_SUCCESS_RATE
    )


def trajectory_to_sft(t: dict) -> dict | None:
    """轨迹 → SFT 样本（第 0 轮工具选择决策）。

    只导出高质量轨迹的第 0 轮决策（意图→工具选择）。
    """
    if not _is_high_quality(t):
        return None
    rounds = t.get("rounds", [])
    if not rounds:
        return None
    r0 = rounds[0]
    decision = r0.get("decision", {})
    tools = decision.get("tools", [])
    if not tools:
        return None
    # 成功执行的工具（从 tool_calls 提取 ok 的）
    ok_tools = [tc.get("tool") for tc in r0.get("tool_calls", []) if tc.get("status") == "ok"]
    if not ok_tools:
        ok_tools = tools
    user_msg = (
        f"目标: {t.get('target', 'unknown')} 意图: {t.get('intent', 'auto')} "
        f"可用工具（预筛）: {json.dumps(tools)}"
    )
    assistant_msg = json.dumps(
        {
            "action": "select_tools",
            "tools": ok_tools,
            "reason": "historical high-quality selection",
        },
        ensure_ascii=False,
    )
    return {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
            {"role": "assistant", "content": assistant_msg},
        ],
        "metadata": {
            "trace_id": t.get("trace_id"),
            "intent": t.get("intent"),
            "quality": _trajectory_quality(t),
        },
    }


def _tool_selection(msg: dict) -> list:
    """从 assistant 消息提取工具选择列表（含顺序，区分度比较用）。"""
    try:
        return json.loads(msg["content"]).get("tools", [])
    except (json.JSONDecodeError, KeyError, TypeError):
        return []


def build_dpo_pairs(trajectories: list[dict], stats: dict | None = None) -> list[dict]:
    """构建 DPO 对：同一意图下高质量 vs 低质量轨迹的工具选择。

    区分度守卫（c158）：chosen 与 rejected 的工具选择完全相同时跳过
    （零区分度对会稀释 DPO 梯度信号）。传入 stats dict 可获取计数。
    """
    by_intent: dict[str, list[dict]] = {}
    for t in trajectories:
        by_intent.setdefault(t.get("intent", "auto"), []).append(t)
    pairs = []
    n_identical = 0
    for intent, trajs in by_intent.items():
        high = [t for t in trajs if _is_high_quality(t)]
        low = [t for t in trajs if not _is_high_quality(t)]
        for h in high:
            for lw in low[:3]:  # 每个高质量最多配 3 个低质量
                h_sft = trajectory_to_sft(h)
                lw_sft = trajectory_to_sft(lw) or _low_quality_sft(lw)
                if h_sft and lw_sft:
                    chosen_msg = h_sft["messages"][2]
                    rejected_msg = lw_sft["messages"][2]
                    if _tool_selection(chosen_msg) == _tool_selection(rejected_msg):
                        n_identical += 1  # 零区分度：跳过
                        continue
                    pairs.append(
                        {
                            "prompt": h_sft["messages"][:2],  # system + user
                            "chosen": chosen_msg,  # 高质量工具选择
                            "rejected": rejected_msg,  # 低质量工具选择
                            "metadata": {
                                "intent": intent,
                                "high_trace": h.get("trace_id"),
                                "low_trace": lw.get("trace_id"),
                                # 质量快照（区分度诊断信号，c158）
                                "high_quality": _trajectory_quality(h),
                                "low_quality": _trajectory_quality(lw),
                            },
                        }
                    )
    if stats is not None:
        stats["identical_skipped"] = n_identical
        stats["pairs_built"] = len(pairs)
    return pairs


def _low_quality_sft(t: dict) -> dict | None:
    """低质量轨迹的 SFT 形式（用于 DPO rejected）。"""
    rounds = t.get("rounds", [])
    if not rounds:
        return None
    tools = rounds[0].get("decision", {}).get("tools", [])
    if not tools:
        return None
    user_msg = (
        f"目标: {t.get('target', 'unknown')} 意图: {t.get('intent', 'auto')} "
        f"可用工具（预筛）: {json.dumps(tools)}"
    )
    return {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
            {
                "role": "assistant",
                "content": json.dumps(
                    {"action": "select_tools", "tools": tools}, ensure_ascii=False
                ),
            },
        ],
    }


def export_training_data(min_sft: int = 1, sanitize: bool = True) -> dict:
    """导出 post-training 语料（SFT + DPO，默认脱敏，方案 26）。

    Returns:
        {"sft_count": n, "dpo_count": m, "sft_path": ..., "dpo_path": ...,
         "total_trajectories": k, "high_quality": h}
    """
    trajectories = load_trajectories()
    # SFT
    sft_samples = [s for s in (trajectory_to_sft(t) for t in trajectories) if s]
    # DPO（含区分度统计）
    dpo_stats: dict = {}
    dpo_pairs = build_dpo_pairs(trajectories, stats=dpo_stats)
    # 脱敏（方案 26，c160）：只改 user 消息，决策信号不变
    n_sanitized = 0
    if sanitize:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.sanitize import (
            sanitize_dpo_pair,
            sanitize_sft_sample,
        )

        def _user_text(s: Any) -> Any:
            return next(
                (m.get("content") for m in s.get("messages", []) if m.get("role") == "user"), None
            )

        new_sft = [sanitize_sft_sample(s) for s in sft_samples]
        n_sanitized = sum(1 for a, b in zip(sft_samples, new_sft) if _user_text(a) != _user_text(b))
        sft_samples = new_sft
        dpo_pairs = [sanitize_dpo_pair(p) for p in dpo_pairs]

    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    sft_path = EXPORT_DIR / f"sft_{stamp}.jsonl"
    dpo_path = EXPORT_DIR / f"dpo_{stamp}.jsonl"
    with open(sft_path, "w", encoding="utf-8") as f:
        for s in sft_samples:
            f.write(json.dumps(s, ensure_ascii=False, default=str) + "\n")
    with open(dpo_path, "w", encoding="utf-8") as f:
        for p in dpo_pairs:
            f.write(json.dumps(p, ensure_ascii=False, default=str) + "\n")

    high_quality = sum(1 for t in trajectories if _is_high_quality(t))
    return {
        "sft_count": len(sft_samples),
        "dpo_count": len(dpo_pairs),
        "sft_path": str(sft_path),
        "dpo_path": str(dpo_path),
        "total_trajectories": len(trajectories),
        "high_quality": high_quality,
        "dpo_identical_skipped": dpo_stats.get("identical_skipped", 0),
        "sanitized_samples": n_sanitized,
        "exported_at": _now_iso(),
    }
