"""Sandboxed subprocess execution for HEAVY_TOOLS (C2 leak fix).

Problem (full_scan.py L44): ThreadPoolExecutor threads cannot be truly
cancelled by asyncio.wait_for — after timeout the OS thread keeps holding
a worker slot and burning CPU/IO for up to the full heavy-tool duration
(jadx 600s), starving subsequent tasks.

Fix (top1_cycle_20261031 C2, 3LLM P3+P4 converged):
  - HEAVY_TOOLS that block on their own spawned child processes run via
    Popen(start_new_session=True) — the child becomes its own process-group
    leader (setsid).
  - On timeout: os.killpg(child_pid, SIGKILL) kills the entire group
    (including grandchildren like jadx's java, unless they setsid themselves),
    then child.wait() reaps the zombie.
  - Pure-Python tools stay in the thread pool; a slot counter turns silent
    leaks into explicit failures (handled in full_scan integration).

POSIX-only (macOS/Linux). Windows raises NotImplementedError (R20_21 ruling).
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import Any


__all__ = ["run_tool_subprocess", "SubprocessResult"]


class SubprocessResult(dict):
    """Result of a sandboxed subprocess run (dict subclass for JSON compat)."""

    @property
    def killed(self) -> bool:
        return bool(self.get("killed", False))


def _posix_only() -> None:
    if os.name != "posix":
        raise NotImplementedError(
            "sandbox_process is POSIX-only (macOS/Linux); "
            "Windows requires Job Objects (R20_21 ruling: out of scope)"
        )


def run_tool_subprocess(
    tool_name: str,
    cmd: list[str],
    timeout: float,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run *cmd* in its own process group; kill the whole group on timeout.

    Args:
        tool_name: logical tool name (for logging/telemetry).
        cmd: argv list, e.g. ["jadx", "-d", out, apk].
        timeout: seconds; on expiry the group gets SIGKILL.
        env: optional env override (merged over os.environ).

    Returns:
        dict with keys: stdout, stderr, returncode, killed, duration_s,
        tool_name. On timeout: killed=True, returncode=-9.
    """
    _posix_only()
    start = time.monotonic()
    merged_env = dict(os.environ)
    if env:
        merged_env.update(env)

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,  # setsid: child becomes pgroup leader
        env=merged_env,
    )
    killed = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        returncode = proc.returncode
    except subprocess.TimeoutExpired:
        killed = True
        # Kill the entire process group (child + grandchildren that did
        # not setsid themselves, e.g. jadx's spawned java).
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # group already gone
        # Reap the zombie; second communicate collects remaining output.
        try:
            stdout, stderr = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover - pathological
            stdout, stderr = "", ""
        returncode = proc.returncode if proc.returncode is not None else -9

    duration = time.monotonic() - start
    return {
        "tool_name": tool_name,
        "stdout": stdout or "",
        "stderr": stderr or "",
        "returncode": returncode,
        "killed": killed,
        "duration_s": round(duration, 3),
    }
