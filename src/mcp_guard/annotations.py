"""MCP tool annotations: say which tools are safe to call unattended.

An agent that discovers 19 tools through `search_tools` has no way to know that `analyze_manifest`
only reads a file while `invoke_tool` runs arbitrary registered tools on the server. The MCP spec
expresses this with annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`),
and clients (Claude Desktop, Cursor, agent frameworks) use them to decide what to auto-approve.

The mapping lives here, in one table, rather than as kwargs on each `@mcp.tool` decorator, for one
reason: a table can be audited. `tests/ci/test_mcp_annotations.py` asserts every registered tool has an
entry, so a new tool cannot ship without someone deciding how dangerous it is.

Honesty rules applied below:

* A tool is read-only only if it never writes outside the MCP server's own scratch space. The APK
  analyzers all write to `SENTINEL_OUTPUT_DIR` (temp), and they open the target for reading — that is
  `readOnlyHint: True` in the sense the spec means (no side effects on the target), with a note.
* Anything that runs a backend binary, spawns a device session, or can be pointed at an arbitrary
  registry tool is *not* read-only.
* `openWorldHint: True` is the honest default for tools whose behaviour depends on the outside world
  (backends, devices, network). Only pure decoders get `False`.
"""

from __future__ import annotations

from typing import Any

from mcp.types import ToolAnnotations


# Five of the APK tools are pure decoding/parsing of the target file: they touch no backend, no device,
# and no network. Those are the only ones that can claim a closed world.
_CLOSED_WORLD = frozenset(
    {
        "analyze_manifest",
        "check_permissions",
        "extract_strings",
        "analyze_certificate",
        "find_hardcoded_secrets",
    }
)

# Tools whose write side effect is real (they create sessions, write files the caller asked for, or
# execute other tools). Reported separately so "not read-only" is not a vague bucket.
_WRITES = frozenset(
    {
        "invoke_tool",
        "decompile_apk",
        "extract_dex",
        "analyze_dynamic",
        "autonomous_analyze_start",  # c113: 创建后台任务（写服务器状态）
    }
)

_SAFE_NOTE = (
    "Reads the target APK and returns findings; writes only to the server's scratch directory "
    "(SENTINEL_OUTPUT_DIR, default temp)."
)
_WRITE_NOTE = "Has side effects beyond reading the target; do not auto-approve."
_READONLY_META = "Read-only with respect to the target and the server's state."


def annotations_for(name: str) -> ToolAnnotations | None:
    """Annotations for one tool, or None when the name is not a known MCP tool."""
    read_only = name not in _WRITES
    return ToolAnnotations(
        title=name.replace("_", " ").title(),
        readOnlyHint=read_only,
        destructiveHint=name in _WRITES,
        idempotentHint=read_only,
        openWorldHint=name not in _CLOSED_WORLD,
    )


def describe(name: str) -> dict[str, Any]:
    """Plain dict for reports and tests (the pydantic model is not JSON-friendly everywhere)."""
    annotations = annotations_for(name)
    if annotations is None:
        return {}
    return {
        "title": annotations.title,
        "readOnlyHint": annotations.readOnlyHint,
        "destructiveHint": annotations.destructiveHint,
        "idempotentHint": annotations.idempotentHint,
        "openWorldHint": annotations.openWorldHint,
        "note": _READONLY_META if annotations.readOnlyHint else _WRITE_NOTE,
    }


def apply_annotations(mcp: Any) -> int:
    """Attach annotations to every registered tool. Returns the number annotated."""
    annotated = 0
    from src.mcp_guard.compat import iter_registered_tools

    for name, tool in iter_registered_tools(mcp):
        tool.annotations = annotations_for(name)
        annotated += 1
    return annotated


SAFETY_NOTE = _SAFE_NOTE
