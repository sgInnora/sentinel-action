"""flywheel.observability — 全链路可观测性面板（TOP30 方案 27，P1）。

设计：
- 跨飞轮全层指标采集（trajectory / experience / target_profile /
  quality / reward / formal_verify / cwe_refinement / failure_diagnosis）
- 单一面板渲染（结构化 JSON + 文本摘要）
- CLI 入口: python -m src.analyzers_unified.ai.agentic_workflow.flywheel.observability

与现有层的关系：
- 各飞轮层模块: 数据生产方（本模块只读采集, 不写）
- observability.py（本模块）: 指标聚合 + 面板渲染层
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


# 飞轮数据根目录
FLYWHEEL_ROOT = Path(__file__).resolve().parents[5] / ".planning" / "flywheel"


def _safe_read_json(path: Path) -> Any:
    """安全读取 JSON 文件（失败返回 None）。"""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _collect_trajectory_metrics() -> dict:
    """轨迹层指标。"""
    traj_dir = FLYWHEEL_ROOT / "trajectories"
    total_trajectories = 0
    total_tool_calls = 0
    total_findings = 0
    total_errors = 0
    intents: dict[str, int] = {}

    if traj_dir.is_dir():
        for f in sorted(traj_dir.glob("*.jsonl")):
            try:
                for line in f.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    total_trajectories += 1
                    # 工具调用在 rounds[].tool_calls 里（非顶层）
                    for rnd in rec.get("rounds", []):
                        for tc in rnd.get("tool_calls", []):
                            total_tool_calls += 1
                            if tc.get("status") != "ok":
                                total_errors += 1
                    # findings 计数在 rounds[].cumulative_findings（末轮为全量）
                    rounds_list = rec.get("rounds", [])
                    if rounds_list:
                        total_findings += rounds_list[-1].get("cumulative_findings", 0) or 0
                    intent = rec.get("intent", "unknown")
                    intents[intent] = intents.get(intent, 0) + 1
            except Exception:  # noqa: BLE001
                continue

    return {
        "layer": "trajectory",
        "total_trajectories": total_trajectories,
        "total_tool_calls": total_tool_calls,
        "total_findings": total_findings,
        "total_tool_errors": total_errors,
        "tool_error_rate": (
            round(total_errors / total_tool_calls, 3) if total_tool_calls > 0 else 0.0
        ),
        "intents_distribution": intents,
    }


def _collect_experience_metrics() -> dict:
    """经验库层指标。"""
    exp_path = FLYWHEEL_ROOT / "experience" / "experience.json"
    data = _safe_read_json(exp_path) or {}
    return {
        "layer": "experience",
        "trajectory_count": data.get("trajectory_count", 0),
        "success_patterns": len(data.get("success_patterns", [])),
        "failure_patterns": len(data.get("failure_patterns", [])),
        "sop_rules": len(data.get("sop_rules", [])),
        "intents_covered": len(data.get("intent_tool_matrix", {})),
    }


def _collect_target_profile_metrics() -> dict:
    """目标画像层指标。"""
    profile_dir = FLYWHEEL_ROOT / "profiles"
    total_profiles = 0
    total_analyses = 0
    total_known_findings = 0
    if profile_dir.is_dir():
        for f in profile_dir.glob("*.json"):
            data = _safe_read_json(f)
            if not data:
                continue
            total_profiles += 1
            total_analyses += data.get("analysis_count", 0)
            total_known_findings += len(data.get("known_findings", []))
    return {
        "layer": "target_profile",
        "total_profiles": total_profiles,
        "total_analyses": total_analyses,
        "total_known_findings": total_known_findings,
    }


def _collect_quality_metrics() -> dict:
    """质量评估层指标。"""
    quality_dir = FLYWHEEL_ROOT / "quality"
    total_reports = 0
    avg_quality = 0.0
    if quality_dir.is_dir():
        scores = []
        for f in quality_dir.glob("*.json"):
            data = _safe_read_json(f)
            if not data:
                continue
            total_reports += 1
            score = data.get("overall_score")
            if isinstance(score, (int, float)):
                scores.append(float(score))
        if scores:
            avg_quality = round(sum(scores) / len(scores), 3)
    return {
        "layer": "quality",
        "total_reports": total_reports,
        "avg_quality_score": avg_quality,
    }


def _collect_formal_verify_metrics() -> dict:
    """形式化验证层指标（c218）。"""
    from src.analyzers_unified.ai.agentic_workflow.cwe_refinement import (
        get_confidence_registry_snapshot,
    )

    snapshot = get_confidence_registry_snapshot()
    confidences = [v.get("confidence", 0.5) for v in snapshot.values()]
    return {
        "layer": "cwe_refinement",
        "total_mappings": len(snapshot),
        "avg_confidence": (round(sum(confidences) / len(confidences), 3) if confidences else 0.0),
        "high_confidence_mappings": sum(1 for c in confidences if c >= 0.7),
    }


def collect_flywheel_metrics() -> dict:
    """采集飞轮全层指标。"""
    return {
        "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
        "layers": {
            "trajectory": _collect_trajectory_metrics(),
            "experience": _collect_experience_metrics(),
            "target_profile": _collect_target_profile_metrics(),
            "quality": _collect_quality_metrics(),
            "cwe_refinement": _collect_formal_verify_metrics(),
        },
    }


def render_dashboard(metrics: dict) -> str:
    """渲染可观测性面板（文本摘要）。"""
    lines = [
        "=" * 60,
        "飞轮全链路可观测性面板（Flywheel Observability Dashboard）",
        f"时间: {metrics.get('timestamp', 'unknown')}",
        "=" * 60,
    ]
    layers = metrics.get("layers", {})
    for name, m in layers.items():
        lines.append(f"\n[{name.upper()}]")
        for k, v in m.items():
            if k == "layer":
                continue
            if isinstance(v, dict):
                lines.append(f"  {k}:")
                for k2, v2 in v.items():
                    lines.append(f"    {k2}: {v2}")
            else:
                lines.append(f"  {k}: {v}")
    lines.append("\n" + "=" * 60)
    return "\n".join(lines)


def main() -> int:
    """CLI 入口。"""
    metrics = collect_flywheel_metrics()
    print(render_dashboard(metrics))
    # JSON 全量输出（供程序化消费）
    print("\n--- JSON ---")
    print(json.dumps(metrics, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
