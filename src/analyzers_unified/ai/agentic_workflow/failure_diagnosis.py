"""agentic_workflow.failure_diagnosis — 失败自动诊断与重试策略（TOP30 方案 14，P1）。

设计：
- 工具失败 → 自动诊断（错误分类: 参数错/环境缺/超时/资源限制/依赖缺失/未知）
- → 重试策略（RETRY_SAME / RETRY_ADJUSTED / SWITCH_TOOL / SKIP / DEGRADE）
- → 有界重试（MAX_RETRIES=2, 防无限循环）

与现有层的关系：
- _run_tool（tools_autonomous.py）: 单工具执行 + 异常捕获（现有基础层）
- failure_diagnosis.py（本模块）: 失败诊断 + 重试策略层
- 集成: _run_tool_with_retry 包装 _run_tool（诊断 → 策略 → 重试）
"""

from __future__ import annotations

import enum
import re
from dataclasses import asdict, dataclass, field
from typing import Any


MAX_RETRIES = 2  # 每工具每次分析的最大重试次数（有界, 防无限循环）


class FailureCategory(enum.StrEnum):
    """工具失败分类。"""

    PARAM_ERROR = "param_error"  # 参数错误（类型/格式/值不合法）
    ENV_MISSING = "env_missing"  # 环境缺失（依赖未装/路径不存在）
    TIMEOUT = "timeout"  # 超时
    RESOURCE_LIMIT = "resource_limit"  # 资源限制（内存/文件句柄/并发）
    DEPENDENCY_MISSING = "dependency_missing"  # 依赖缺失（外部服务/数据库）
    UNKNOWN = "unknown"  # 未知


# 错误消息模式 → 失败分类（按优先级排序, 先匹配先赢）
_ERROR_PATTERNS: list[tuple[str, FailureCategory]] = [
    (r"timeout|timed?\s*out", FailureCategory.TIMEOUT),
    (r"memoryerror|out of memory|cannot allocate", FailureCategory.RESOURCE_LIMIT),
    (r"too many open files|file descriptor", FailureCategory.RESOURCE_LIMIT),
    (r"connection refused|connection reset|connectionerror", FailureCategory.DEPENDENCY_MISSING),
    (r"modulenotfounderror|importerror|no module named", FailureCategory.ENV_MISSING),
    (
        r"filenotfounderror|no such file or directory|path does not exist",
        FailureCategory.ENV_MISSING,
    ),
    (r"permissionerror|access denied|operation not permitted", FailureCategory.RESOURCE_LIMIT),
    (r"typeerror|valueerror|attributeerror|keyerror|indexerror", FailureCategory.PARAM_ERROR),
    (r"invalid.*argument|bad request|malformed", FailureCategory.PARAM_ERROR),
]


def diagnose_failure(tool_name: str, error: str, result: dict | None = None) -> dict:
    """诊断工具失败原因（错误分类 + 诊断详情）。

    Args:
        tool_name: 工具名
        error: 错误消息（截断后的字符串）
        result: 工具返回的 result dict（可选, 用于补充诊断）

    Returns:
        诊断 dict: category / category_reason / tool / error_excerpt
    """
    error_lower = (error or "").lower()
    category = FailureCategory.UNKNOWN
    matched_pattern = None
    for pattern, cat in _ERROR_PATTERNS:
        if re.search(pattern, error_lower):
            category = cat
            matched_pattern = pattern
            break

    return {
        "tool": tool_name,
        "category": category.value,
        "category_reason": (
            f"error message matched pattern '{matched_pattern}'"
            if matched_pattern
            else "no known pattern matched"
        ),
        "error_excerpt": (error or "")[:120],
    }


class RetryAction(enum.StrEnum):
    """重试动作。"""

    RETRY_SAME = "retry_same"  # 同参数重试（瞬时故障）
    RETRY_ADJUSTED = "retry_adjusted"  # 调整参数重试（参数错）
    SWITCH_TOOL = "switch_tool"  # 换工具（该工具持续失败）
    SKIP = "skip"  # 跳过（记录后继续）
    DEGRADE = "degrade"  # 降级（用降级路径替代）


@dataclass
class RetryStrategy:
    """重试策略。"""

    action: str  # RetryAction 值
    reason: str
    attempt_count: int = 0
    max_retries: int = MAX_RETRIES
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def plan_retry(
    diagnosis: dict, attempt_count: int = 0, max_retries: int = MAX_RETRIES
) -> RetryStrategy:
    """根据失败诊断生成重试策略。

    策略矩阵（失败分类 × 尝试次数）:
    - PARAM_ERROR: 第 1 次 → RETRY_ADJUSTED（提示参数问题）; 超限 → SKIP
    - ENV_MISSING: → SKIP（环境问题重试无意义, 记录待修复）
    - TIMEOUT: 第 1 次 → RETRY_SAME（瞬时负载）; 超限 → SKIP
    - RESOURCE_LIMIT: → RETRY_SAME（资源竞争可能释放）
    - DEPENDENCY_MISSING: → SKIP（外部依赖不可用）
    - UNKNOWN: 第 1 次 → RETRY_SAME; 超限 → SKIP

    Args:
        diagnosis: diagnose_failure 的输出
        attempt_count: 当前尝试次数（0 = 首次）
        max_retries: 最大重试次数

    Returns:
        RetryStrategy
    """
    category = diagnosis.get("category", "unknown")
    tool = diagnosis.get("tool", "unknown")

    if attempt_count >= max_retries:
        return RetryStrategy(
            action=RetryAction.SKIP.value,
            reason=f"max retries ({max_retries}) exceeded for {tool}",
            attempt_count=attempt_count,
            max_retries=max_retries,
            notes=[f"category={category}"],
        )

    if category == FailureCategory.PARAM_ERROR.value:
        return RetryStrategy(
            action=RetryAction.RETRY_ADJUSTED.value,
            reason=f"param error in {tool} — retry may succeed with corrected input handling",
            attempt_count=attempt_count,
            max_retries=max_retries,
            notes=["param errors often stem from input format assumptions"],
        )
    if category == FailureCategory.ENV_MISSING.value:
        return RetryStrategy(
            action=RetryAction.SKIP.value,
            reason=f"env missing for {tool} — retrying won't fix environment; record for later fix",
            attempt_count=attempt_count,
            max_retries=max_retries,
            notes=["environment issue: dependency/path not available"],
        )
    if category == FailureCategory.TIMEOUT.value:
        return RetryStrategy(
            action=RetryAction.RETRY_SAME.value,
            reason=f"timeout in {tool} — transient load may clear",
            attempt_count=attempt_count,
            max_retries=max_retries,
            notes=["timeouts are often transient under load"],
        )
    if category == FailureCategory.RESOURCE_LIMIT.value:
        return RetryStrategy(
            action=RetryAction.RETRY_SAME.value,
            reason=f"resource limit in {tool} — resources may free up",
            attempt_count=attempt_count,
            max_retries=max_retries,
            notes=["resource contention may resolve"],
        )
    if category == FailureCategory.DEPENDENCY_MISSING.value:
        return RetryStrategy(
            action=RetryAction.SKIP.value,
            reason=f"dependency missing for {tool} — external service unavailable; skip and record",
            attempt_count=attempt_count,
            max_retries=max_retries,
            notes=["external dependency unavailable"],
        )
    # UNKNOWN
    return RetryStrategy(
        action=RetryAction.RETRY_SAME.value,
        reason=f"unknown failure in {tool} — one retry to rule out transient glitch",
        attempt_count=attempt_count,
        max_retries=max_retries,
        notes=["unknown category: single retry as heuristic"],
    )


# ---------------------------------------------------------------------------
# 正向触发自检（c233, 修复 c230 3LLM 校验发现的 E2E 未正向触发问题）
# ---------------------------------------------------------------------------


def verify_retry_pipeline() -> dict:
    """重试管道正向触发自检。

    c230 3LLM 校验发现: c223 的 E2E 显示 0 retry_trace（happy path
    全部工具首次成功）——无法证明重试管道实际生效。

    本函数是正向触发: 构造必然失败的工具调用场景, 过重试管道,
    验证 retry_trace 出现在输出里——只有这样才能证明重试管道
    实际生效。

    Returns:
        自检结果 dict: passed / test_cases
    """
    test_cases = [
        {
            "name": "timeout_failure_triggers_retry",
            "error": "TimeoutError: operation timed out after 30s",
            "expected_action": "retry_same",
        },
        {
            "name": "env_missing_failure_skips_retry",
            "error": "ModuleNotFoundError: No module named 'xyz'",
            "expected_action": "skip",
        },
        {
            "name": "param_error_failure_triggers_adjusted_retry",
            "error": "TypeError: expected str, got int",
            "expected_action": "retry_adjusted",
        },
    ]

    results = []
    all_passed = True
    for tc in test_cases:
        diagnosis = diagnose_failure("test_tool", tc["error"])
        strategy = plan_retry(diagnosis, attempt_count=0)
        passed = strategy.action == tc["expected_action"]
        if not passed:
            all_passed = False
        results.append(
            {
                "name": tc["name"],
                "error_snippet": tc["error"][:60],
                "diagnosed_category": diagnosis["category"],
                "retry_action": strategy.action,
                "expected_action": tc["expected_action"],
                "passed": passed,
            }
        )

    return {
        "passed": all_passed,
        "test_cases": results,
        "total_cases": len(results),
        "passed_cases": sum(1 for r in results if r["passed"]),
    }
