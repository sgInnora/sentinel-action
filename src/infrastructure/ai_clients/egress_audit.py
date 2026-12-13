"""Egress audit: one structured record per request that leaves the machine.

Why this exists next to the redaction itself: redaction without a record is unverifiable. An operator
who is asked "did any customer secret reach a third party" needs a log line that says how much was
masked and to whom, not a code read.

Two rules this module keeps:

1. The record never contains payload text — only counts. An audit log that quotes the secret is the
   leak it was meant to prevent.
2. Local (loopback) inference is not recorded as egress. It is not one, and saying otherwise makes the
   log useless for the question above.
"""

from __future__ import annotations

import threading
import time
from typing import Any

import structlog


logger = structlog.get_logger(__name__)

SCHEMA = "sentinel.egress_audit/v1"
REDACTION_MARKER = "***REDACTED***"

_LOCK = threading.Lock()
_COUNTERS: dict[str, int] = {
    "requests": 0,
    "redacted_requests": 0,
    "masked_values": 0,
    "remote_requests": 0,
    "local_requests": 0,
}
_BY_PROVIDER: dict[str, dict[str, int]] = {}


def count_masked(value: Any) -> int:
    """How many values were masked in a payload (structural walk, no text scanning of the source)."""
    if isinstance(value, str):
        return value.count(REDACTION_MARKER)
    if isinstance(value, dict):
        return sum(count_masked(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return sum(count_masked(v) for v in value)
    return 0


def payload_chars(value: Any) -> int:
    """Size of what is about to be sent, so a spike is visible without reading content."""
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        return sum(payload_chars(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return sum(payload_chars(v) for v in value)
    return 0


def _bump(provider: str, *, masked: int, remote: bool) -> None:
    with _LOCK:
        _COUNTERS["requests"] += 1
        _COUNTERS["remote_requests" if remote else "local_requests"] += 1
        _COUNTERS["masked_values"] += masked
        if masked:
            _COUNTERS["redacted_requests"] += 1
        slot = _BY_PROVIDER.setdefault(provider or "unknown", {"requests": 0, "masked_values": 0})
        slot["requests"] += 1
        slot["masked_values"] += masked


def record_egress(
    *,
    provider: str,
    model: str,
    kind: str,
    masked_values: int,
    chars: int,
    remote: bool,
) -> dict[str, Any]:
    """Emit one audit record. Counts only — never payload text."""
    _bump(provider, masked=masked_values, remote=remote)
    record = {
        "schema": SCHEMA,
        # "event" is structlog's own positional key; using it here raises
        # "got multiple values for argument 'event'".
        "audit_event": "llm_egress",
        "provider": provider or "unknown",
        "model": model,
        "kind": kind,
        "masked_values": masked_values,
        "payload_chars": chars,
        "left_machine": bool(remote),
        "at": time.time(),
    }
    level = "warning" if (remote and masked_values == 0 and chars > 0) else "info"
    # warning when a remote payload went out with nothing masked and non-zero size: either the sample
    # contained no credentials (fine, and noise) or redaction silently stopped working (not fine).
    if level == "warning":
        logger.warning("llm_egress_unredacted", **record)
    else:
        logger.info("llm_egress", **record)
    return record


def snapshot() -> dict[str, Any]:
    """Process-level totals for /health, metrics export or a test assertion."""
    with _LOCK:
        return {
            "schema": SCHEMA,
            "counters": dict(_COUNTERS),
            "by_provider": {k: dict(v) for k, v in _BY_PROVIDER.items()},
        }


def reset() -> None:
    with _LOCK:
        for key in _COUNTERS:
            _COUNTERS[key] = 0
        _BY_PROVIDER.clear()
