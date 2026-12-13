"""flywheel.hitl_feedback — 人工反馈接口（HITL 快速通道，TOP30 方案 29，P1）。

设计：
- 分析师生对报告一键标注（确认/误报/漏报）
- 标注直接进飞轮 reward（confirmed → +, false_positive → -,
  missed → 缺口分析标记）
- 反馈持久化（JSONL append-only）
- 反馈统计（可观测性）

与现有层的关系：
- reward_eval.py（flywheel）: reward 评估（HITL 反馈作为补充信号源）
- hitl_feedback.py（本模块）: 人工反馈层
"""

from __future__ import annotations

import enum
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


# HITL 反馈数据目录
HITL_FEEDBACK_DIR = Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "hitl_feedback"


class FeedbackType(enum.StrEnum):
    """反馈类型。"""

    CONFIRMED = "confirmed"  # 确认（真阳性）
    FALSE_POSITIVE = "false_positive"  # 误报（假阳性）
    MISSED = "missed"  # 漏报（假阴性——应检出但未检出）


@dataclass
class HITLFeedback:
    """单条人工反馈。"""

    feedback_id: str
    finding_id: str
    feedback_type: str  # FeedbackType 值
    annotator: str = "analyst"  # 标注者
    comment: str = ""  # 备注
    timestamp: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def record_feedback(feedback: HITLFeedback) -> HITLFeedback:
    """记录人工反馈（JSONL append-only 持久化）。"""
    if not feedback.timestamp:
        feedback.timestamp = datetime.now(UTC).isoformat(timespec="seconds")

    HITL_FEEDBACK_DIR.mkdir(parents=True, exist_ok=True)
    path = HITL_FEEDBACK_DIR / "feedback.jsonl"
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(feedback.to_dict(), ensure_ascii=False) + "\n")
    return feedback


def load_feedbacks() -> list[HITLFeedback]:
    """加载全部反馈记录。"""
    path = HITL_FEEDBACK_DIR / "feedback.jsonl"
    if not path.exists():
        return []
    feedbacks = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            d = json.loads(line)
            feedbacks.append(
                HITLFeedback(
                    feedback_id=d.get("feedback_id", ""),
                    finding_id=d.get("finding_id", ""),
                    feedback_type=d.get("feedback_type", ""),
                    annotator=d.get("annotator", ""),
                    comment=d.get("comment", ""),
                    timestamp=d.get("timestamp", ""),
                )
            )
    except Exception:  # noqa: BLE001
        pass
    return feedbacks


def compute_feedback_reward(findings: list[dict]) -> dict:
    """根据人工反馈计算 reward 调整。

    规则:
    - confirmed: reward +1.0（真阳性确认）
    - false_positive: reward -1.0（误报惩罚）
    - missed: 不影响当前 findings 的 reward（漏报是缺口,
      由缺口分析流程处理, 不惩罚已有 findings）

    Args:
        findings: 当前 findings 列表（含 finding_id 字段）

    Returns:
        reward 调整 dict: total_adjustment / per_finding / stats
    """
    feedbacks = load_feedbacks()
    # 按 finding_id 索引反馈（取最新一条——同 finding 多次标注以最新为准）
    feedback_by_finding: dict[str, HITLFeedback] = {}
    for fb in feedbacks:
        feedback_by_finding[fb.finding_id] = fb

    total_adjustment = 0.0
    per_finding: list[dict] = []
    stats = {"confirmed": 0, "false_positive": 0, "missed": 0, "unannotated": 0}

    for f in findings:
        finding_id = str(f.get("finding_id", f.get("id", "")))
        fb = feedback_by_finding.get(finding_id)
        if fb is None:
            stats["unannotated"] += 1
            per_finding.append(
                {"finding_id": finding_id, "feedback_type": None, "reward_adjustment": 0.0}
            )
            continue

        if fb.feedback_type == FeedbackType.CONFIRMED.value:
            adjustment = 1.0
            stats["confirmed"] += 1
        elif fb.feedback_type == FeedbackType.FALSE_POSITIVE.value:
            adjustment = -1.0
            stats["false_positive"] += 1
        elif fb.feedback_type == FeedbackType.MISSED.value:
            adjustment = 0.0
            stats["missed"] += 1
        else:
            adjustment = 0.0

        total_adjustment += adjustment
        per_finding.append(
            {
                "finding_id": finding_id,
                "feedback_type": fb.feedback_type,
                "reward_adjustment": adjustment,
            }
        )

    return {
        "total_adjustment": round(total_adjustment, 3),
        "per_finding": per_finding,
        "stats": stats,
        "total_findings": len(findings),
        "total_feedbacks": len(feedbacks),
    }


def get_feedback_stats() -> dict:
    """反馈统计（可观测性）。"""
    feedbacks = load_feedbacks()
    stats = {
        "total_feedbacks": len(feedbacks),
        "confirmed": 0,
        "false_positive": 0,
        "missed": 0,
        "unique_annotators": len({fb.annotator for fb in feedbacks}),
        "unique_findings": len({fb.finding_id for fb in feedbacks}),
    }
    for fb in feedbacks:
        if fb.feedback_type == FeedbackType.CONFIRMED.value:
            stats["confirmed"] += 1
        elif fb.feedback_type == FeedbackType.FALSE_POSITIVE.value:
            stats["false_positive"] += 1
        elif fb.feedback_type == FeedbackType.MISSED.value:
            stats["missed"] += 1
    return stats


def get_missed_findings() -> list[HITLFeedback]:
    """获取漏报标记的反馈（供缺口分析流程用）。"""
    return [fb for fb in load_feedbacks() if fb.feedback_type == FeedbackType.MISSED.value]
