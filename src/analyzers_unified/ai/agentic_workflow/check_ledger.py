"""Per-check execution ledger: which checks ran, and why the rest did not.

A scan that reports "1001 tools, 94% success" hides the difference between "the backend is not
installed on this host" and "the tool crashed on this input". The first is an environment fact the
reader can dismiss; the second is a defect. Aggregated counts cannot tell them apart, so this module
classifies each result and the report ships the classification next to the numbers.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any


LEDGER_NAME = "check_ledger.json"

# Substrings that mean "this check could not run here", not "this check ran and broke".
# Ordered by specificity so the first match wins.
_UNAVAILABLE_MARKERS = (
    "no such file or directory",
    "not found",
    "command not found",
    "no module named",
    "modulenotfounderror",
    "importerror",
    "not installed",
    "backend_unavailable",
    "backend unavailable",
    "operation not permitted",
    "permission denied",
    "read-only file system",
    "need gadget",
    "only debuggable apps are supported",
    "unable to communicate with remote",
)
_CRASH_MARKERS = (
    "traceback (most recent call last)",
    "keyerror",
    "attributeerror",
    "typeerror",
    "valueerror",
)
_TIMEOUT_MARKERS = ("timeout", "timed out", "deadline exceeded")


class CheckOutcome(StrEnum):
    """What actually happened to one check."""

    EXECUTED = "executed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    CRASHED = "crashed"
    TIMEOUT = "timeout"


def _haystack(status: str, error: str | None, skip_reason: str | None) -> str:
    return " ".join(part for part in (status or "", error or "", skip_reason or "")).lower()


def classify_status(
    status: str, error: str | None = None, skip_reason: str | None = None
) -> CheckOutcome:
    """Map a tool result onto one outcome.

    `skip_reason` always wins: a check that was deliberately not run did not crash, whatever its
    status field says.
    """
    status_low = (status or "").lower()
    if skip_reason:
        return CheckOutcome.SKIPPED
    if status_low in {"success", "succeeded", "ok", "completed"}:
        return CheckOutcome.EXECUTED
    text = _haystack(status, error, skip_reason)
    if any(marker in text for marker in _TIMEOUT_MARKERS):
        return CheckOutcome.TIMEOUT
    if any(marker in text for marker in _UNAVAILABLE_MARKERS):
        return CheckOutcome.UNAVAILABLE
    if any(marker in text for marker in _CRASH_MARKERS):
        return CheckOutcome.CRASHED
    if status_low in {"skipped"}:
        return CheckOutcome.SKIPPED
    # Unknown failure mode: treat as crashed rather than success — an unclassified error is not
    # evidence that the check worked.
    return CheckOutcome.CRASHED


def _reason(error: str | None, skip_reason: str | None, limit: int = 200) -> str:
    text = (error or skip_reason or "").strip().replace("\n", " ")
    return text[:limit]


def build_ledger(tool_results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Aggregate per-tool results into the ledger written next to the report."""
    counts: dict[str, int] = {outcome.value: 0 for outcome in CheckOutcome}
    details: dict[str, list[dict[str, str]]] = {outcome.value: [] for outcome in CheckOutcome}
    for name, result in sorted(tool_results.items()):
        outcome = classify_status(
            str(result.get("status", "")),
            result.get("error"),
            result.get("skip_reason"),
        )
        counts[outcome.value] += 1
        if outcome is not CheckOutcome.EXECUTED:
            details[outcome.value].append(
                {"tool": name, "reason": _reason(result.get("error"), result.get("skip_reason"))}
            )

    total = sum(counts.values())
    executed = counts[CheckOutcome.EXECUTED.value]
    return {
        "schema": "sentinel.check_ledger/v1",
        "checks_total": total,
        "counts": counts,
        # Coverage answers "how much of the plan actually ran", not "how many succeeded".
        "coverage_pct": round(executed / total * 100, 1) if total else 0.0,
        "attention_required": {
            "crashed": details[CheckOutcome.CRASHED.value],
            "timeout": details[CheckOutcome.TIMEOUT.value],
        },
        "not_run_here": {
            "unavailable": details[CheckOutcome.UNAVAILABLE.value],
            "skipped": details[CheckOutcome.SKIPPED.value],
        },
    }
