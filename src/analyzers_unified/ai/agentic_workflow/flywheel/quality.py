"""flywheel.quality — RSI 数据飞轮质量评估层（方案 8，P0）。

设计（OpenRSI 可执行可测量可复现方向）：
- 每次分析的质量信号（从轨迹自动计算）
- 固定基准集 + 回归检测（指标下降 >5% 告警）
- 质量信号写入轨迹元数据（reward 信号原料）

质量信号（7 个北极星指标）：
1. findings_count：发现数
2. evidence_completeness：有证据三元组的 finding 比例
3. tool_success_rate：工具调用成功率
4. duration_s：总耗时
5. memory_peak_mb：峰值内存
6. rounds_used：决策轮次
7. intent_match：结果是否匹配意图（findings>0 且 intent 相关）
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any


# 质量信号历史目录
QUALITY_DIR = Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "quality"

# 回归告警阈值（指标下降超过此比例）
REGRESSION_THRESHOLD = 0.05


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def compute_quality_signals(trajectory: dict) -> dict:
    """从轨迹计算质量信号（每次分析的质量快照）。

    Args:
        trajectory: TrajectoryRecorder.finish() 输出的完整轨迹

    Returns:
        {
            "trace_id": ...,
            "intent": ...,
            "findings_count": n,
            "evidence_completeness": ratio,
            "tool_success_rate": ratio,
            "duration_s": x,
            "memory_peak_mb": y,
            "rounds_used": n,
            "intent_match": bool,
            "computed_at": iso,
        }
    """
    final = trajectory.get("final", {})
    findings = final.get("findings", [])
    evidence_triples = final.get("evidence_triples", [])

    # 工具调用统计
    total_calls = 0
    ok_calls = 0
    for r in trajectory.get("rounds", []):
        for tc in r.get("tool_calls", []):
            total_calls += 1
            if tc.get("status") == "ok":
                ok_calls += 1

    # 证据完整性：有证据三元组的 finding 比例
    evidence_ratio = len(evidence_triples) / len(findings) if findings else 0.0

    # 意图匹配：有 findings 且 intent 相关（简化：findings>0 即匹配）
    intent_match = len(findings) > 0

    return {
        "trace_id": trajectory.get("trace_id"),
        "intent": trajectory.get("intent"),
        "target": trajectory.get("target"),
        "findings_count": len(findings),
        "evidence_completeness": round(evidence_ratio, 3),
        "tool_success_rate": round(ok_calls / total_calls, 3) if total_calls else 0.0,
        "tool_calls_total": total_calls,
        "tool_calls_ok": ok_calls,
        "duration_s": trajectory.get("total_duration_s", 0),
        "memory_peak_mb": trajectory.get("memory_peak_mb", 0),
        "rounds_used": final.get("rounds_used", 0),
        "intent_match": intent_match,
        "computed_at": _now_iso(),
    }


def record_quality(signals: dict) -> Path:
    """质量信号落盘（按日期 JSONL）。"""
    QUALITY_DIR.mkdir(parents=True, exist_ok=True)
    date_str = datetime.now(UTC).strftime("%Y-%m-%d")
    path = QUALITY_DIR / f"{date_str}.jsonl"
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(signals, ensure_ascii=False, default=str) + "\n")
    return path


def load_quality_history(intent: str | None = None) -> list[dict]:
    """加载质量信号历史（可按 intent 过滤）。"""
    history = []
    if not QUALITY_DIR.exists():
        return history
    for f in sorted(QUALITY_DIR.glob("*.jsonl")):
        for line in f.read_text(encoding="utf-8").strip().split("\n"):
            if not line:
                continue
            try:
                sig = json.loads(line)
                if intent is None or sig.get("intent") == intent:
                    history.append(sig)
            except json.JSONDecodeError:
                continue
    return history


def compute_baseline(intent: str | None = None) -> dict | None:
    """计算质量基线（历史均值）。

    Returns:
        {metric: mean} 或 None（无历史）
    """
    history = load_quality_history(intent)
    if not history:
        return None
    metrics = [
        "findings_count",
        "evidence_completeness",
        "tool_success_rate",
        "duration_s",
        "memory_peak_mb",
    ]
    baseline = {}
    for m in metrics:
        values = [h.get(m, 0) for h in history if h.get(m) is not None]
        baseline[m] = round(sum(values) / len(values), 3) if values else 0.0
    baseline["sample_count"] = len(history)
    return baseline


def detect_regression(signals: dict, intent: str | None = None) -> dict:
    """回归检测：当前信号 vs 历史基线。

    Returns:
        {"regressed": bool, "details": {metric: {current, baseline, delta}}}
    """
    baseline = compute_baseline(signals.get("intent") if intent is None else intent)
    if not baseline:
        return {"regressed": False, "details": {}, "reason": "no_baseline"}

    # 只对「越高越好」的指标做回归检测
    higher_better = ["findings_count", "evidence_completeness", "tool_success_rate"]
    details = {}
    regressed = False
    for m in higher_better:
        base = baseline.get(m, 0)
        curr = signals.get(m, 0)
        if base > 0:
            delta = (curr - base) / base
            details[m] = {"current": curr, "baseline": base, "delta_ratio": round(delta, 3)}
            if delta < -REGRESSION_THRESHOLD:
                regressed = True
    return {
        "regressed": regressed,
        "details": details,
        "baseline_sample_count": baseline.get("sample_count"),
    }


def evaluate_and_record(trajectory: dict) -> dict:
    """评估 + 记录（一站式：轨迹 → 质量信号 → 落盘 → 回归检测）。

    返回 {"signals": ..., "regression": ...}
    """
    signals = compute_quality_signals(trajectory)
    record_quality(signals)
    regression = detect_regression(signals)
    return {"signals": signals, "regression": regression}
