"""Coverage metrics for the check ledger (K30).

`check_ledger.json` records what each analyzer actually did, but nothing scrapes it: a scan where a
third of the checks crashed looks identical to a clean scan on a dashboard. These series make the
outcome mix observable, so "coverage dropped from 92% to 41%" becomes a graph instead of a surprise.

Text exposition is generated directly (same approach as ``metrics_exporter``) so this works whether or
not ``prometheus_client`` is installed.
"""

from __future__ import annotations

from typing import Any, Dict, List


METRIC_PREFIX = "sentinel_check"
OUTCOMES = ("executed", "skipped", "unavailable", "crashed", "timeout")


def series_name(outcome: str) -> str:
    return f"{METRIC_PREFIX}_outcome_total"


def export_ledger_metrics(ledger: Dict[str, Any] | None) -> str:
    """Render one scan's ledger as Prometheus text exposition.

    An empty ledger exports nothing rather than zeroes: zeroes would claim "zero crashes" for a scan
    that never produced a ledger at all.
    """
    if not ledger or not ledger.get("counts"):
        return ""
    counts = ledger.get("counts") or {}
    lines: List[str] = [
        f"# HELP {series_name('executed')} Analyzer outcomes from the last full scan.",
        f"# TYPE {series_name('executed')} gauge",
    ]
    for outcome in OUTCOMES:
        lines.append(f'{series_name(outcome)}{{outcome="{outcome}"}} {int(counts.get(outcome, 0))}')
    lines.append(f"# HELP {METRIC_PREFIX}_coverage_pct Share of checks that executed.")
    lines.append(f"# TYPE {METRIC_PREFIX}_coverage_pct gauge")
    lines.append(f"{METRIC_PREFIX}_coverage_pct {float(ledger.get('coverage_pct', 0.0))}")
    attention = ledger.get("attention_required") or {}
    crashed = len(attention.get("crashed") or [])
    timed_out = len(attention.get("timeout") or [])
    lines.append(f"# HELP {METRIC_PREFIX}_needs_attention Checks that crashed or timed out.")
    lines.append(f"# TYPE {METRIC_PREFIX}_needs_attention gauge")
    lines.append(f"{METRIC_PREFIX}_needs_attention {crashed + timed_out}")
    return "\n".join(lines) + "\n"
