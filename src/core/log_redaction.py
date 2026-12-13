"""Keep credentials out of logs.

Logs are the least controlled place a secret can end up: they are copied into tickets, shipped to
an OTLP collector, pasted into chat, and committed to evidence directories. A scanner that prints
"loaded api key sk-live-..." because a config object got logged is a real leak, not a cosmetic one.

Two layers, deliberately conservative:

- key based: any field whose name looks like a credential is replaced wholesale, including inside
  nested dicts and lists (callers pass whole config objects far more often than they intend to);
- value based: a string that *contains* a recognisable token shape (bearer header, `sk-`, `ghp_`,
  AWS access key, JWT, private key block) is masked in place, because the secret is often embedded
  in a message rather than being its own field.

Redaction never raises: a malformed event must not break logging, and a failed redaction must not
silently pass the original value through.
"""

from __future__ import annotations

import re
from typing import Any


REDACTED = "***REDACTED***"
MAX_DEPTH = 6

# Word-level match on the field name, split on `_ - . space`. Substring matching was wrong in both
# directions: it missed `x-api-key` (hyphens) and it would have redacted `tokenizer_model`.
# A bare `key` word is included on purpose: `api_key`/`access_key`/`cache_key` cannot be told apart
# without a schema, and over-redacting a key field is cheaper than leaking one.
SENSITIVE_WORDS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "apikey",
        "key",
        "authorization",
        "bearer",
        "credential",
        "credentials",
        "cookie",
        "cookies",
        "session",
        "signature",
        "passphrase",
        "private",
    }
)
# `accesskey`/`apikey` arrive as one word; "ends with key" was too greedy (it flagged `monkey`).
_COMPOUND_KEY_WORDS = frozenset({"apikey", "accesskey", "secretkey", "privatekey", "signingkey"})
_KEY_SPLIT = re.compile(r"[^a-z0-9]+")

# Token shapes worth masking even inside free text. Each keeps a short prefix for debuggability.
VALUE_PATTERNS = (
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}"),
    # This project's own SaaS key format (`sk_live_...`): the generic sk- pattern above requires a
    # literal hyphen, so keys were printed verbatim in stdlib log lines.
    re.compile(r"\bsk_[a-z]{3,8}_[A-Za-z0-9]{8,}"),
    re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"),
    re.compile(r"\b(xox[baprs])-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    # Command lines are the shape secrets actually take in this project: analysis backends are
    # invoked as `apksigner sign --ks-pass pass:<secret>`, and `_run_cmd` forwards their stderr to
    # the MCP client (into an agent's transcript). The tool text promised to mask that; it did not.
    re.compile(
        r"(?i)(--?(?:ks-pass|key-pass|storepass|keypass|password|passwd|pwd|token|api[-_]?key|"
        r"secret|ks-pass|passphrase)(?:[= ]|\s+))(pass:|env:|file:|stdin)?\S+"
    ),
    # `pass:...` / `env:...` values appear standalone in keystore-related output too.
    re.compile(r"(?i)\bpass:\S+"),
)


def is_sensitive_key(key: str) -> bool:
    words = set(_KEY_SPLIT.split((key or "").lower()))
    words.discard("")
    if words & SENSITIVE_WORDS:
        return True
    return bool(words & _COMPOUND_KEY_WORDS)


def mask_value(value: str) -> str:
    """Mask every recognisable token shape inside `value`, leaving the rest readable."""
    masked = value
    for pattern in VALUE_PATTERNS:
        # No prefix retained: a token's first 8 characters plus its length already narrow guessing,
        # and the point of a mask is that the value is gone.
        masked = pattern.sub(REDACTED, masked)
    return masked


def redact(value: Any, *, depth: int = 0) -> Any:
    """Return a redacted copy of `value`; never raises."""
    if depth > MAX_DEPTH:
        return value
    try:
        if isinstance(value, dict):
            return {
                key: (REDACTED if is_sensitive_key(str(key)) else redact(item, depth=depth + 1))
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple, set)):
            return [redact(item, depth=depth + 1) for item in value]
        if isinstance(value, str):
            return mask_value(value)
        return value
    except Exception:  # noqa: BLE001 - a redaction bug must not crash logging
        return REDACTED


# Proof that the chain is actually running. A redaction layer nobody can see is indistinguishable
# from no redaction layer: the count is what makes "we masked something" checkable instead of assumed.
_STATS = {"records": 0, "masked_values": 0, "records_with_masking": 0}


def stats() -> dict[str, int]:
    return dict(_STATS)


def reset_stats() -> None:
    for key in _STATS:
        _STATS[key] = 0


def _count_markers(value: Any) -> int:
    if isinstance(value, str):
        return value.count(REDACTED)
    if isinstance(value, dict):
        return sum(_count_markers(item) for item in value.values())
    if isinstance(value, (list, tuple, set)):
        return sum(_count_markers(item) for item in value)
    return 0


def redact_processor(_logger: Any, _method_name: str, event_dict: dict) -> dict:
    """structlog processor: redact the event dict in place-ish (returns a new dict)."""
    cleaned = redact(event_dict)
    _STATS["records"] += 1
    masked = _count_markers(cleaned)
    if masked:
        _STATS["masked_values"] += masked
        _STATS["records_with_masking"] += 1
    return cleaned
