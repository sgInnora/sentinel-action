"""flywheel.ab_testing — A/B 测试基础设施（TOP30 方案 28，P1）。

设计：
- 模型/工具/策略更新走流量分割 A/B（control vs treatment）
- 确定性变体分配（hash-based, 同 subject 跨运行稳定）
- 双验证后全量（统计显著性检查 + 最小样本量门槛）
- 结果持久化（JSON 文件, append-only）

与现有层的关系：
- trajectory.py: 轨迹记录（A/B 变体标签可注入轨迹）
- ab_testing.py（本模块）: A/B 测试层
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


# A/B 测试数据目录
AB_TEST_DIR = Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "ab_tests"

# 最小样本量（每组, 低于此不判定）
MIN_SAMPLE_SIZE = 30


@dataclass
class ABTestConfig:
    """A/B 测试配置。"""

    test_name: str
    control_variant: str = "control"
    treatment_variant: str = "treatment"
    traffic_split_ratio: float = 0.5  # treatment 组流量占比 (0-1)
    enabled: bool = True
    description: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ABTestResult:
    """单次 A/B 测试结果记录。"""

    test_name: str
    variant: str
    subject_id: str
    metrics: dict[str, float] = field(default_factory=dict)
    timestamp: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def assign_variant(test_name: str, subject_id: str, config: ABTestConfig | None = None) -> str:
    """确定性变体分配（hash-based）。

    同一 subject_id 在同一 test 下始终分配到同一变体
    （跨运行稳定, 保证 A/B 分组一致性）。

    Args:
        test_name: 测试名
        subject_id: 主体 ID（如目标文件 hash / 分析请求 ID）
        config: 测试配置（None = 默认 50/50 分割）

    Returns:
        变体名（control / treatment）
    """
    if config and not config.enabled:
        return config.control_variant  # 测试禁用 → 全走 control

    ratio = config.traffic_split_ratio if config else 0.5
    # hash-based 确定性分配
    key = f"{test_name}:{subject_id}"
    h = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)
    return (
        (config.treatment_variant if config else "treatment")
        if (h % 10000) / 10000.0 < ratio
        else (config.control_variant if config else "control")
    )


def record_result(
    test_name: str, variant: str, subject_id: str, metrics: dict[str, float]
) -> ABTestResult:
    """记录单次 A/B 测试结果（持久化到 JSON 文件）。"""
    result = ABTestResult(
        test_name=test_name,
        variant=variant,
        subject_id=subject_id,
        metrics=metrics,
        timestamp=datetime.now(UTC).isoformat(timespec="seconds"),
    )

    AB_TEST_DIR.mkdir(parents=True, exist_ok=True)
    path = AB_TEST_DIR / f"{test_name}.jsonl"
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")
    return result


def load_results(test_name: str) -> list[ABTestResult]:
    """加载测试的全部结果记录。"""
    path = AB_TEST_DIR / f"{test_name}.jsonl"
    if not path.exists():
        return []
    results = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            d = json.loads(line)
            results.append(
                ABTestResult(
                    test_name=d.get("test_name", ""),
                    variant=d.get("variant", ""),
                    subject_id=d.get("subject_id", ""),
                    metrics=d.get("metrics", {}),
                    timestamp=d.get("timestamp", ""),
                )
            )
    except Exception:  # noqa: BLE001
        pass
    return results


def evaluate_test(
    test_name: str, metric_name: str = "reward", min_sample: int = MIN_SAMPLE_SIZE
) -> dict:
    """评估 A/B 测试结果（统计显著性检查, 简化版）。

    判定逻辑（简化, 非完整 t-test）:
    - 样本量不足（任一组 < min_sample）→ inconclusive
    - 均值比较: treatment 均值 > control 均值 → treatment_wins
              treatment 均值 < control 均值 → control_wins
              相等 → tie

    Args:
        test_name: 测试名
        metric_name: 评估指标名（默认 reward）
        min_sample: 最小样本量（每组）

    Returns:
        评估结果 dict: verdict / control_stats / treatment_stats /
        metric_name / min_sample
    """
    results = load_results(test_name)
    control = [r for r in results if r.variant == "control"]
    treatment = [r for r in results if r.variant == "treatment"]

    def _stats(group: list[ABTestResult]) -> dict:
        values = [r.metrics.get(metric_name, 0.0) for r in group]
        if not values:
            return {"count": 0, "mean": 0.0, "min": 0.0, "max": 0.0}
        return {
            "count": len(values),
            "mean": round(sum(values) / len(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
        }

    control_stats = _stats(control)
    treatment_stats = _stats(treatment)

    # 样本量门槛
    if control_stats["count"] < min_sample or treatment_stats["count"] < min_sample:
        verdict = "inconclusive"
    else:
        c_mean = control_stats["mean"]
        t_mean = treatment_stats["mean"]
        if t_mean > c_mean:
            verdict = "treatment_wins"
        elif t_mean < c_mean:
            verdict = "control_wins"
        else:
            verdict = "tie"

    return {
        "test_name": test_name,
        "verdict": verdict,
        "metric_name": metric_name,
        "min_sample": min_sample,
        "control_stats": control_stats,
        "treatment_stats": treatment_stats,
        "total_records": len(results),
    }


def list_active_tests() -> list[dict]:
    """列出有结果记录的全部测试（供可观测性用）。"""
    tests = []
    if AB_TEST_DIR.is_dir():
        for f in sorted(AB_TEST_DIR.glob("*.jsonl")):
            test_name = f.stem
            results = load_results(test_name)
            tests.append(
                {
                    "test_name": test_name,
                    "total_records": len(results),
                    "control_count": sum(1 for r in results if r.variant == "control"),
                    "treatment_count": sum(1 for r in results if r.variant == "treatment"),
                }
            )
    return tests
