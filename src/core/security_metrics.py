"""Rejection counters shared by the HTTP surface and the MCP path guard.

Why this exists: authentication and path-allowlist rejections are the two places where the platform
says "no" to a caller, and until now nothing counted them. A 401 storm, a client that forgot its API
key, or an agent probing `/etc/passwd` through MCP were all invisible in `/metrics` — they only
existed as log lines nobody aggregates. Counting them turns "no silent downgrade" into something
observable.

Label cardinality is deliberately bounded:

* ``route`` is the *route template* (``/api/v1/integrations/cases``), never the raw URL, so a
  scanner cannot mint unbounded label values.
* ``reason`` is normalised against a fixed vocabulary; anything unexpected lands in ``other`` so a
  new failure mode degrades into a visible bucket instead of an unbounded label.
"""

from __future__ import annotations

import time

from prometheus_client import Counter, Histogram


HTTP_REJECTIONS = Counter(
    "sentinel_http_rejections_total",
    "HTTP requests rejected with 401/403, by route template and status.",
    ["route", "status"],
)

PATH_REJECTIONS = Counter(
    "sentinel_path_rejections_total",
    "MCP input paths rejected by the allowlist guard, by normalised reason.",
    ["reason"],
)

#: Recognised rejection reasons. Everything else is folded into ``other``.
PATH_REJECTION_REASONS = frozenset(
    {
        "allowlist unset",
        "allowed root must be absolute",
        "empty path",
        "relative path",
        "symlink input",
        "outside allowed roots",
        "does not exist",
        "cannot open",
    }
)

_OTHER = "other"


def normalise_path_reason(reason: str) -> str:
    """Map a guard reason onto the bounded vocabulary.

    ``cannot open: Permission denied`` and friends carry OS text that would mint a label per errno;
    the prefix is kept, the detail is not.
    """
    if not reason:
        return _OTHER
    if reason in PATH_REJECTION_REASONS:
        return reason
    # Longest entry first so "allowed root must be absolute" wins over any shorter prefix.
    for entry in sorted(PATH_REJECTION_REASONS, key=len, reverse=True):
        if reason.startswith(entry):
            return entry
    head = reason.split(":", 1)[0].strip()
    if head in PATH_REJECTION_REASONS:
        return head
    return _OTHER


def record_http_rejection(route: str, status: int) -> None:
    """Count one rejected HTTP request."""
    HTTP_REJECTIONS.labels(route=route or "unmatched", status=str(int(status))).inc()


def record_path_rejection(reason: str) -> None:
    """Count one MCP path rejection."""
    PATH_REJECTIONS.labels(reason=normalise_path_reason(reason)).inc()


# --- MCP 工具调用 RED -------------------------------------------------------------
# 只数「被拒了多少次」不够：agent 调一次工具到底成功没有、慢了多久、错在哪一类，运营侧看不到。
# 三个标签刻意都取自固定词表（工具名来自注册表，状态/错误码来自 envelope），避免标签基数失控。
MCP_TOOL_CALLS = Counter(
    "sentinel_mcp_tool_calls_total",
    "MCP tool invocations by tool and outcome.",
    ["tool", "status"],
)
MCP_TOOL_ERRORS = Counter(
    "sentinel_mcp_tool_errors_total",
    "MCP tool failures by tool and stable error code.",
    ["tool", "code"],
)
MCP_TOOL_DURATION = Histogram(
    "sentinel_mcp_tool_duration_seconds",
    "Wall-clock time of one MCP tool call.",
    ["tool"],
    buckets=(0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 15.0, 60.0, 300.0),
)

MCP_CALL_STATUSES = ("ok", "error")

# 记录本身失败也要有痕迹：静默的 `pass` 会让「指标为什么一直是 0」变成不可查的问题。
MCP_METRIC_FAILURES = Counter(
    "sentinel_mcp_metric_failures_total",
    "Failed attempts to record an MCP tool metric sample.",
)


def record_mcp_call(tool: str, *, status: str, seconds: float, code: str = "") -> None:
    """One call, one sample. Never raises: metrics must not be able to break a tool call."""
    name = tool or "unknown"
    MCP_TOOL_CALLS.labels(
        tool=name, status=status if status in MCP_CALL_STATUSES else "error"
    ).inc()
    if status != "ok":
        MCP_TOOL_ERRORS.labels(tool=name, code=code or "INTERNAL_ERROR").inc()
    try:
        MCP_TOOL_DURATION.labels(tool=name).observe(max(float(seconds), 0.0))
    except (TypeError, ValueError):  # pragma: no cover - non-numeric clock
        MCP_METRIC_FAILURES.inc()
