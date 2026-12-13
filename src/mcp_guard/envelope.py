"""Structured result envelope + error codes for the Sentinel MCP tools.

Why this exists
---------------
Every APK tool returned a bare dict, and every backend failure raised a plain
RuntimeError/RuntimeError subclass whose text a client could not branch on. An agent
consuming these tools could not tell "this APK has no exported components" from
"apktool is not installed", and it had no way to know the payload came from the
analysed target (i.e. it is untrusted input, not instructions).

This module makes both explicit:
  * `SentinelToolError` carries a machine-readable `code` plus `detail`/`hint`;
  * `apply_envelope()` attaches a `_meta` block to every successful payload:
    provenance (untrusted_content), backend_status, coverage, limitations.

Schema version is part of the payload so a client can detect contract changes.
"""

from __future__ import annotations

import functools
import inspect
import os
import subprocess
import time
from datetime import UTC, datetime, timezone
from enum import StrEnum
from typing import Any

from src.mcp_guard.backend import ALLOWED_VALUES as BACKEND_STATUS_VALUES
from src.mcp_guard.backend import normalize as normalize_backend_status


TOOL_META_SCHEMA = "sentinel.mcp.tool/v1"
ENV_HINT = "SENTINEL_MCP_ALLOWED_ROOTS"

# A permissive schema that is nonetheless truthful: the only guaranteed key is `_meta`.
# `additionalProperties: true` is honest — the 15 tools return different payloads.
TOOL_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "_meta": {
            "type": "object",
            "required": ["schema", "provenance", "backend_status", "coverage"],
            "properties": {
                "schema": {"type": "string", "const": TOOL_META_SCHEMA},
                "provenance": {
                    "type": "object",
                    "required": ["untrusted_content", "source"],
                    "properties": {
                        "untrusted_content": {"type": "boolean", "const": True},
                        "source": {"type": "string", "const": "analysis_target"},
                    },
                },
                "backend_status": {"type": "string", "enum": sorted(BACKEND_STATUS_VALUES)},
                "coverage": {"type": "string", "enum": ["complete", "partial", "unknown"]},
                "limitations": {"type": "array", "items": {"type": "string"}},
                "target": {"type": "string"},
                "generated_at": {"type": "string"},
            },
        }
    },
    "required": ["_meta"],
    "additionalProperties": True,
}


class ToolErrorCode(StrEnum):
    """Stable error codes. A client may branch on these; the message text may change."""

    INVALID_INPUT = "INVALID_INPUT"
    PATH_NOT_ALLOWED = "PATH_NOT_ALLOWED"
    TARGET_NOT_FOUND = "TARGET_NOT_FOUND"
    BACKEND_UNAVAILABLE = "BACKEND_UNAVAILABLE"
    BACKEND_TIMEOUT = "BACKEND_TIMEOUT"
    BACKEND_FAILED = "BACKEND_FAILED"
    DECODE_FAILED = "DECODE_FAILED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class SentinelToolError(RuntimeError):
    """Base error for MCP tools: always carries a code, detail and an optional hint."""

    code: ToolErrorCode = ToolErrorCode.INTERNAL_ERROR

    def __init__(
        self, detail: str = "", *, hint: str = "", code: ToolErrorCode | None = None
    ) -> None:
        self.detail = str(detail)[:800]
        self.hint = hint
        if code is not None:
            self.code = code
        # The hint is part of the wire message on purpose: an agent reading a failure needs
        # the `did_you_mean` payload to recover without a second round trip.
        message = f"[{self.code}] {self.detail}"
        super().__init__(f"{message} | hint: {hint}" if hint else message)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"ok": False, "code": str(self.code), "detail": self.detail}
        if self.hint:
            payload["hint"] = self.hint
        return payload


class InvalidInputError(SentinelToolError):
    code = ToolErrorCode.INVALID_INPUT


class TargetNotFoundError(SentinelToolError):
    code = ToolErrorCode.TARGET_NOT_FOUND


class ToolBackendError(SentinelToolError):
    """Permissive base for "an external analysis backend failed".

    Every backend failure is one of the subclasses below, but callers (and older
    tests) that only know the generic name still catch it.
    """

    code = ToolErrorCode.BACKEND_FAILED


class BackendUnavailableError(ToolBackendError):
    code = ToolErrorCode.BACKEND_UNAVAILABLE


class BackendTimeoutError(ToolBackendError):
    code = ToolErrorCode.BACKEND_TIMEOUT


class BackendFailedError(ToolBackendError):
    code = ToolErrorCode.BACKEND_FAILED


class DecodeFailedError(SentinelToolError):
    code = ToolErrorCode.DECODE_FAILED


def tool_meta(
    *,
    target: str | None = None,
    backend_status: str = "real",
    coverage: str = "partial",
    limitations: list[str] | None = None,
) -> dict[str, Any]:
    """Build the `_meta` block. Coverage defaults to `partial`: one tool is one facet.

    `backend_status` is validated instead of trusted: an unrecognised spelling raises rather
    than shipping a payload that claims a backend ran when it did not.
    """
    normalized_status = str(normalize_backend_status(backend_status))
    if coverage not in {"complete", "partial", "unknown"}:
        raise ValueError(f"invalid coverage: {coverage!r}; allowed: complete/partial/unknown")
    meta: dict[str, Any] = {
        "schema": TOOL_META_SCHEMA,
        "provenance": {"untrusted_content": True, "source": "analysis_target"},
        "backend_status": normalized_status,
        "coverage": coverage,
        "limitations": list(limitations or []),
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    if target:
        meta["target"] = str(target)
    return meta


def normalize_failure(exc: BaseException) -> SentinelToolError:
    """Turn a foreign exception into a coded tool error.

    The contract in this module's docstring ("every backend failure carries a code a client can
    branch on") only covered errors a tool raised itself. Everything else escaped as a raw exception,
    so a client saw `PermissionError` / `FileNotFoundError` and a traceback instead of a code —
    exactly the ambiguity an agent cannot resolve. Mapping happens here, at the protocol boundary,
    rather than in each tool.
    """
    if isinstance(exc, SentinelToolError):
        return exc

    # Imported lazily: path_guard is also used outside the MCP process.
    from src.mcp_guard.path_guard import PathNotAllowed

    if isinstance(exc, PathNotAllowed):
        return SentinelToolError(
            f"path not allowed: {exc.path} ({exc.reason})",
            hint=f"set {ENV_HINT} to a directory containing the target",
            code=ToolErrorCode.PATH_NOT_ALLOWED,
        )
    if isinstance(exc, subprocess.TimeoutExpired):
        return BackendTimeoutError(
            f"backend timed out after {getattr(exc, 'timeout', '?')}s: {exc.cmd}",
            hint="retry with a smaller target or raise the timeout",
        )
    if isinstance(exc, FileNotFoundError):
        missing = exc.filename or str(exc)
        name = os.path.basename(str(missing))
        if os.sep in str(missing) or not name:
            return TargetNotFoundError(f"target not found: {missing}", hint="check apk_path")
        return BackendUnavailableError(
            f"backend not installed: {name}", hint=f"install {name} or run the tool elsewhere"
        )
    if isinstance(exc, PermissionError):
        return SentinelToolError(
            str(exc),
            hint="check filesystem permissions for this path",
            code=ToolErrorCode.PATH_NOT_ALLOWED,
        )
    return SentinelToolError(
        f"unexpected {type(exc).__name__}: {exc}",
        hint="this is a server-side failure; see the server log for the full traceback",
        code=ToolErrorCode.INTERNAL_ERROR,
    )


_METRIC_FAILURE_COUNT = 0


def _note_metric_failure() -> None:
    """Count a failure to record a metric.

    A silent `pass` here would make "why is this metric always zero" unanswerable, and the ratchet
    treats silent handlers as regressions — correctly. The counter is exposed so the failure is
    visible even when the metrics module itself is the thing that is broken.
    """
    global _METRIC_FAILURE_COUNT
    _METRIC_FAILURE_COUNT += 1


def _record_call(fn: Any, status: str, started: float, code: str = "") -> None:
    """Record one call's outcome and duration.

    Metrics live at the protocol boundary because that is the only place that sees *every* call —
    the alternative is instrumenting 19 tools by hand and missing the next one added.
    """
    try:
        from src.core.security_metrics import MCP_METRIC_FAILURES, record_mcp_call

        record_mcp_call(
            getattr(fn, "__name__", "unknown"),
            status=status,
            seconds=time.monotonic() - started,
            code=code,
        )
    except Exception:  # noqa: BLE001  # ratchet: broad-ok - an observability import must never break a tool call
        _note_metric_failure()


def _wrap(fn: Any) -> Any:
    """Attach `_meta` to dict results without changing the tool's declared signature."""

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        started = time.monotonic()
        try:
            result = fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001  # ratchet: broad-ok - converted to a coded error and re-raised, never swallowed
            coded = normalize_failure(exc)
            _record_call(fn, "error", started, getattr(coded, "code", ""))
            raise coded from exc
        _record_call(fn, "ok", started)
        if isinstance(result, dict) and "_meta" not in result:
            target = kwargs.get("apk_path") or (args[0] if args else None)
            meta = tool_meta(target=str(target) if isinstance(target, (str, bytes)) else None)
            result = {**result, "_meta": meta}
        return result

    try:
        wrapper.__signature__ = inspect.signature(fn)
    except (TypeError, ValueError):  # pragma: no cover - builtins
        pass
    return wrapper


def unwrap_tool(fn: Any) -> Any:
    """Peel one envelope layer so composite tools call the raw implementation."""
    return getattr(fn, "__wrapped__", fn)


def _iter_registered_tools(mcp: Any) -> Any:
    """兼容层转发：见 src/mcp_guard/compat.py。"""
    from src.mcp_guard.compat import iter_registered_tools

    return iter_registered_tools(mcp)


def apply_envelope(mcp: Any) -> int:
    """Wrap every registered tool so successful payloads carry `_meta`. Returns count."""
    wrapped = 0
    for _name, tool in _iter_registered_tools(mcp):
        fn = getattr(tool, "fn", None)
        if fn is None or getattr(fn, "_sentinel_enveloped", False):
            continue
        tool.fn = _wrap(fn)
        tool.fn._sentinel_enveloped = True  # type: ignore[attr-defined]
        wrapped += 1
    return wrapped
