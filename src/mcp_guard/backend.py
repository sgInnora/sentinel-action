"""Single source of truth for the backend-status vocabulary (G06).

The project rule is "every tool must mark backend_status (real/simulated/unavailable)".
Nothing enforced it: 158 files write the literal by hand and the survey found seven spellings
in use (`unavailable`, `real`, `static`, `simulated`, `persisted`, `error`, plus typos that
grep cannot see because they are built at runtime). A report that says "real" when the
backend was never reached is exactly the silent degradation the project forbids, so the
vocabulary lives here and `tests/unit/test_backend_status_contract.py` checks it.
"""

from __future__ import annotations

from enum import StrEnum


class BackendStatus(StrEnum):
    """Three-state backend contract.

    REAL: a real backend executed and produced the result.
    SIMULATED: a stub produced it; such results must never be counted as findings.
    UNAVAILABLE: the backend could not run; the result carries no verified data.
    """

    REAL = "real"
    SIMULATED = "simulated"
    UNAVAILABLE = "unavailable"


# Values that exist in the codebase today and are accepted as aliases of the three states.
# Kept explicit so the mapping is auditable rather than sprinkled through call sites.
LEGACY_ALIASES: dict[str, BackendStatus] = {
    "static": BackendStatus.REAL,  # static analysis did run; there is just no live backend
    "persisted": BackendStatus.REAL,  # result served from a stored run
    "error": BackendStatus.UNAVAILABLE,
}

ALLOWED_VALUES: frozenset[str] = frozenset({s.value for s in BackendStatus} | set(LEGACY_ALIASES))


def normalize(value: str | None) -> BackendStatus:
    """Map any accepted spelling to one of the three states.

    Unknown values raise instead of defaulting: defaulting to REAL is how a missing backend
    turns into a confident report.
    """
    if value is None or value == "":
        raise ValueError("backend_status must be set explicitly (real/simulated/unavailable)")
    text = str(value).strip().lower()
    if text in {s.value for s in BackendStatus}:
        return BackendStatus(text)
    if text in LEGACY_ALIASES:
        return LEGACY_ALIASES[text]
    raise ValueError(f"unknown backend_status: {value!r}; allowed: {sorted(ALLOWED_VALUES)}")


def is_verified(value: str | None) -> bool:
    """True only when a real backend produced the result."""
    return normalize(value) is BackendStatus.REAL
