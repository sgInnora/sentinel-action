"""flywheel.formal_verify — RSI 数据飞轮形式化验证防自欺层（方案 5，P0）。

设计（TOP30_ROI_PLAN 方案 5 + c150 反驳修正三态化）：
- 三态验证：confirmed / unknown / refuted
  - confirmed: 形式化断言验证通过（Z3 约束求解 / 逻辑一致性检查通过）
  - unknown: 无法形式化验证（无结构化元数据 / 非内存安全类）——不丢弃，只降权重
  - refuted: 验证失败（断言矛盾 / 跨 finding 逻辑冲突）
- 不作 reward 强制 gate（c150 反驳修正：硬 gate 会把复杂漏洞——逻辑漏洞/
  跨组件状态机/权限绕过——全部排出，飞轮只学简单漏洞）
- 验证类型：
  1. 内存安全断言（Z3）: finding 元数据含 buffer_size/access_index/
     access_size → 溢出条件可满足性检查（sat=confirmed / unsat=refuted）
  2. 逻辑一致性: severity-category 映射有效性 + 无矛盾标志
  3. 跨 finding 矛盾检测: 同一 location 的矛盾声明对
- reward weight 调制: confirmed ×1.0 / unknown ×0.7 / refuted ×0.3
  （软调制，非硬 gate——unknown 不丢弃）
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any


try:
    import z3

    Z3_AVAILABLE = True
except ImportError:  # pragma: no cover
    Z3_AVAILABLE = False

CONFIRMED = "confirmed"
UNKNOWN = "unknown"
REFUTED = "refuted"

# reward weight 调制表（软调制，非硬 gate）
REWARD_WEIGHT_MODULATION = {
    CONFIRMED: 1.0,
    UNKNOWN: 0.7,
    REFUTED: 0.3,
}

# 内存安全类 finding（可走 Z3 断言验证）
MEMORY_SAFETY_CATEGORIES = {
    "buffer_overflow",
    "out_of_bounds",
    "integer_overflow",
    "out_of_bounds_read",
    "out_of_bounds_write",
    "heap_overflow",
    "stack_overflow",
    "use_after_free",
    "double_free",
}

# severity 合法值
VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}

# severity-category 有效性映射（内存安全类不允许 info 级——逻辑矛盾）
_SEVERITY_CATEGORY_CONSTRAINTS = {
    # 内存安全类: 最低 medium（info 级内存安全声明 = 逻辑矛盾）
    cat: {"min": "medium"}
    for cat in MEMORY_SAFETY_CATEGORIES
}


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class FormalVerifyResult:
    """单个 finding 的形式化验证结果（三态）。"""

    status: str  # confirmed | unknown | refuted
    reason: str = ""
    verify_type: str = ""  # memory_safety_z3 | logical_consistency | cross_contradiction | none
    solver: str = ""  # z3 | logical
    solver_output: str = ""
    checked_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _verify_memory_safety_z3(finding: dict) -> FormalVerifyResult:
    """内存安全断言 Z3 验证。

    finding 元数据含 buffer_size/access_index/access_size 时，
    构造溢出条件约束并检查可满足性：
    - 溢出条件: access_index + access_size > buffer_size
    - sat → 断言自洽 → confirmed
    - unsat → 断言矛盾 → refuted（声称溢出但数值上不可能）
    """
    meta = finding.get("metadata") or {}
    buf = meta.get("buffer_size")
    idx = meta.get("access_index")
    size = meta.get("access_size", 1)
    if buf is None or idx is None:
        return FormalVerifyResult(
            status=UNKNOWN,
            reason="no structured size metadata (buffer_size/access_index)",
            verify_type="memory_safety_z3",
            solver="z3",
        )
    if not all(isinstance(v, (int, float)) for v in (buf, idx, size)):
        return FormalVerifyResult(
            status=UNKNOWN,
            reason="size metadata not numeric",
            verify_type="memory_safety_z3",
            solver="z3",
        )

    if not Z3_AVAILABLE:
        return FormalVerifyResult(
            status=UNKNOWN, reason="z3 not available", verify_type="memory_safety_z3", solver="z3"
        )

    # 构造约束: 溢出条件（finding 声称的漏洞存在性）
    # 非负约束 + 溢出条件
    buf_c = z3.Int("buf_size")
    idx_c = z3.Int("access_index")
    size_c = z3.Int("access_size")
    s = z3.Solver()
    s.add(buf_c >= 0, idx_c >= 0, size_c >= 0)
    s.add(buf_c == int(buf), idx_c == int(idx), size_c == int(size))
    s.add(idx_c + size_c > buf_c)  # 溢出条件

    result = s.check()
    if result == z3.sat:
        return FormalVerifyResult(
            status=CONFIRMED,
            reason=f"overflow condition satisfiable: idx({idx})+size({size}) > buf({buf})",
            verify_type="memory_safety_z3",
            solver="z3",
            solver_output=str(result),
        )
    if result == z3.unsat:
        return FormalVerifyResult(
            status=REFUTED,
            reason=f"overflow condition unsatisfiable (contradiction): "
            f"idx({idx})+size({size}) <= buf({buf})",
            verify_type="memory_safety_z3",
            solver="z3",
            solver_output=str(result),
        )
    return FormalVerifyResult(
        status=UNKNOWN,
        reason=f"z3 returned unknown: {result}",
        verify_type="memory_safety_z3",
        solver="z3",
        solver_output=str(result),
    )


def _verify_logical_consistency(finding: dict) -> FormalVerifyResult:
    """逻辑一致性验证。

    检查项：
    1. severity 合法性（在 VALID_SEVERITIES 内）
    2. severity-category 约束（内存安全类不允许 info 级——逻辑矛盾）
    3. 无矛盾标志（finding 无 self_contradictory 标记）
    """
    category = (finding.get("rule") or finding.get("category") or finding.get("type") or "").lower()
    severity = (finding.get("severity") or "").lower()

    # 1. severity 合法性
    if severity and severity not in VALID_SEVERITIES:
        return FormalVerifyResult(
            status=REFUTED,
            reason=f"invalid severity: {severity!r} not in {sorted(VALID_SEVERITIES)}",
            verify_type="logical_consistency",
            solver="logical",
        )

    # 2. severity-category 约束
    constraint = _SEVERITY_CATEGORY_CONSTRAINTS.get(category)
    if constraint and severity:
        min_sev = constraint["min"]
        order = ["info", "low", "medium", "high", "critical"]
        if order.index(severity) < order.index(min_sev):
            return FormalVerifyResult(
                status=REFUTED,
                reason=f"logical contradiction: memory-safety category "
                f"{category!r} cannot be {severity!r} severity "
                f"(min={min_sev})",
                verify_type="logical_consistency",
                solver="logical",
            )

    # 3. 无矛盾标志
    if finding.get("self_contradictory"):
        return FormalVerifyResult(
            status=REFUTED,
            reason="finding flagged self_contradictory",
            verify_type="logical_consistency",
            solver="logical",
        )

    # 全部通过 → confirmed（逻辑自洽）
    return FormalVerifyResult(
        status=CONFIRMED,
        reason=f"logical consistency passed (category={category!r}, severity={severity!r})",
        verify_type="logical_consistency",
        solver="logical",
    )


def _check_cross_finding_contradictions(findings: list[dict]) -> dict[int, FormalVerifyResult]:
    """跨 finding 矛盾检测。

    同一 location 的两个 finding 若声明矛盾属性
    （如 encrypted vs plaintext），标记双方 refuted。
    返回 {finding_index: FormalVerifyResult}（仅含矛盾的）。
    """
    # 矛盾属性对
    CONTRADICTORY_PROPS = {
        ("encrypted", "plaintext"),
        ("present", "absent"),
        ("enabled", "disabled"),
    }
    # 按 location 分组
    by_loc: dict[str, list[int]] = {}
    for i, f in enumerate(findings):
        loc = f.get("location") or f.get("file") or ""
        if loc:
            by_loc.setdefault(loc, []).append(i)

    contradictions: dict[int, FormalVerifyResult] = {}
    for loc, indices in by_loc.items():
        if len(indices) < 2:
            continue
        # 两两检查矛盾属性对
        for a in range(len(indices)):
            for b in range(a + 1, len(indices)):
                fa, fb = findings[indices[a]], findings[indices[b]]
                props_a = {str(fa.get("property", "")).lower()}
                props_b = {str(fb.get("property", "")).lower()}
                for p1, p2 in CONTRADICTORY_PROPS:
                    if (p1 in props_a and p2 in props_b) or (p2 in props_a and p1 in props_b):
                        reason = f"cross-finding contradiction at {loc!r}: {p1} vs {p2}"
                        contradictions[indices[a]] = FormalVerifyResult(
                            status=REFUTED,
                            reason=reason,
                            verify_type="cross_contradiction",
                            solver="logical",
                        )
                        contradictions[indices[b]] = FormalVerifyResult(
                            status=REFUTED,
                            reason=reason,
                            verify_type="cross_contradiction",
                            solver="logical",
                        )
    return contradictions


def verify_finding_formal(finding: dict) -> FormalVerifyResult:
    """单 finding 形式化验证（三态分派）。

    分派逻辑（组合验证）：
    1. 先逻辑一致性验证（severity 合法性 + severity-category 约束 + 矛盾标志）
       - refuted → 直接返回（逻辑矛盾，无需 Z3）
    2. 逻辑通过 + 内存安全类 + 有结构化 size 元数据 → Z3 断言验证
       - confirmed → confirmed（断言自洽）
       - refuted → refuted（断言矛盾）
       - unknown → unknown（无法形式化验证内存断言）
    3. 逻辑通过 + 非内存安全类 → confirmed（逻辑自洽）
    """
    # 第 1 层：逻辑一致性验证（所有 finding 都过）
    logical = _verify_logical_consistency(finding)
    if logical.status == REFUTED:
        return logical

    # 第 2 层：内存安全类 + 有结构化元数据 → Z3 断言验证
    category = (finding.get("rule") or finding.get("category") or finding.get("type") or "").lower()
    if category in MEMORY_SAFETY_CATEGORIES:
        z3_result = _verify_memory_safety_z3(finding)
        if z3_result.status == UNKNOWN:
            # Z3 无法验证（无元数据/z3 不可用）→ 保留逻辑层结论但降级为 unknown
            return FormalVerifyResult(
                status=UNKNOWN,
                reason=f"logical passed but memory assertion not verifiable: {z3_result.reason}",
                verify_type="memory_safety_z3",
                solver="z3",
            )
        return z3_result

    # 非内存安全类：逻辑通过 → confirmed
    return logical


def verify_findings_batch_formal(findings: list[dict]) -> list[dict]:
    """批量形式化验证（含跨 finding 矛盾检测）。

    返回带 verification 字段的 findings 副本
    （原 findings 不修改——纯函数语义）。
    """
    results: list[dict] = []
    for f in findings:
        r = verify_finding_formal(f)
        results.append(dict(f, verification=r.to_dict()))

    # 跨 finding 矛盾检测（覆盖单 finding 验证结果）
    contradictions = _check_cross_finding_contradictions(findings)
    for idx, r in contradictions.items():
        results[idx]["verification"] = r.to_dict()
    return results


def modulate_reward_weight(verification_status: str) -> float:
    """reward weight 调制（软调制，非硬 gate）。

    confirmed ×1.0 / unknown ×0.7 / refuted ×0.3
    （unknown 不丢弃——c150 反驳修正）
    """
    return REWARD_WEIGHT_MODULATION.get(verification_status, 0.7)


def formal_verify_stats(results: list[dict]) -> dict:
    """统计形式化验证结果分布。"""
    n = len(results)
    if n == 0:
        return {
            "n": 0,
            "confirmed": 0,
            "unknown": 0,
            "refuted": 0,
            "confirmed_rate": 0.0,
            "refuted_rate": 0.0,
        }
    counts = {"confirmed": 0, "unknown": 0, "refuted": 0}
    for r in results:
        status = (r.get("verification") or {}).get("status", "unknown")
        counts[status] = counts.get(status, 0) + 1
    return {
        "n": n,
        "confirmed": counts["confirmed"],
        "unknown": counts["unknown"],
        "refuted": counts["refuted"],
        "confirmed_rate": counts["confirmed"] / n,
        "refuted_rate": counts["refuted"] / n,
    }
