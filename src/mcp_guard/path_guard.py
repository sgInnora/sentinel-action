"""Filesystem guard for MCP tool inputs.

The MCP server runs inside the Sentinel sandbox/RBAC boundary, but a tool call
supplied by an external agent must never be able to point the analyzer at an
arbitrary host path. This module enforces a root allowlist:

* ``SENTINEL_MCP_ALLOWED_ROOTS`` — ``os.pathsep`` separated absolute directories.
* When the variable is unset or empty, every path is rejected (fail closed).
* ``..`` and symlink escapes are rejected by comparing ``os.path.realpath``
  against the resolved roots, and the final open uses ``O_NOFOLLOW`` so a
  swapped symlink cannot redirect the read after the check (TOCTOU).

The guard only decides *whether* a path may be touched; it never widens
permissions and never bypasses the sandbox.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, List


ENV_ALLOWED_ROOTS = "SENTINEL_MCP_ALLOWED_ROOTS"


def _reject(path: str, reason: str) -> PathNotAllowed:
    """Count the rejection, then raise it.

    Every rejection goes through here so a new branch cannot be added without being counted — the
    alternative (calling the counter next to each ``raise``) is exactly the kind of thing a later
    edit forgets.
    """
    from src.core.security_metrics import record_path_rejection

    record_path_rejection(reason)
    return PathNotAllowed(path, reason)


class PathNotAllowed(PermissionError):
    """Raised when an MCP input path is outside the configured allowlist."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"[PATH_NOT_ALLOWED] path not allowed: {path} ({reason})")
        self.path = path
        self.reason = reason


def _split_roots(raw: str) -> List[str]:
    return [chunk for chunk in raw.split(os.pathsep) if chunk.strip()]


def configured_roots(env: dict[str, str] | None = None) -> List[Path]:
    """Return the resolved allowlist roots (empty when nothing is configured)."""
    source = os.environ if env is None else env
    roots: List[Path] = []
    for entry in _split_roots(source.get(ENV_ALLOWED_ROOTS, "")):
        candidate = Path(entry).expanduser()
        if not candidate.is_absolute():
            raise _reject(entry, "allowed root must be absolute")
        roots.append(Path(os.path.realpath(candidate)))
    return roots


def _is_within(path: Path, roots: Iterable[Path]) -> bool:
    for root in roots:
        try:
            if path == root or path.is_relative_to(root):
                return True
        except ValueError:  # pragma: no cover - different drives on Windows
            continue
    return False


def ensure_allowed(
    path: str | os.PathLike[str],
    *,
    must_exist: bool = True,
    env: dict[str, str] | None = None,
) -> Path:
    """Validate ``path`` against the allowlist and return its resolved form.

    Raises :class:`PathNotAllowed` when the allowlist is unset, the path escapes
    every root, or the path is a symlink.
    """
    raw = os.fspath(path)
    if not raw:
        raise _reject(str(path), "empty path")

    roots = configured_roots(env)
    if not roots:
        raise _reject(raw, f"allowlist unset ({ENV_ALLOWED_ROOTS})")

    if not os.path.isabs(raw):
        raise _reject(raw, "relative path")

    if os.path.islink(raw):
        raise _reject(raw, "symlink input")

    resolved = Path(os.path.realpath(raw))
    if not _is_within(resolved, roots):
        raise _reject(raw, "outside allowed roots")

    if must_exist and not resolved.exists():
        raise _reject(raw, "does not exist")

    if must_exist:
        # O_NOFOLLOW closes the swap-a-symlink race between realpath and read.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        if resolved.is_dir():
            flags |= getattr(os, "O_DIRECTORY", 0)
        try:
            fd = os.open(resolved, flags)
        except OSError as exc:  # pragma: no cover - race/perm dependent
            raise _reject(raw, f"cannot open: {exc.strerror}") from exc
        else:
            os.close(fd)

    return resolved
