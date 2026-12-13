#!/usr/bin/env python3
"""
Qiling Firmware/Binary Emulator (G12)
=====================================

Thin, testable wrapper over the Qiling Framework for emulating MIPS/ARM/x86
firmware and ELF binaries with syscall-level instrumentation. Boots a binary in
a sandboxed rootfs and captures file + network syscall activity.

Environment note: Qiling's ARM/ARM64/MIPS backends import `keystone`, whose pip
wheel ships a broken native lib on arm64 macOS. `_ensure_keystone()` self-heals
by symlinking a system-installed libkeystone (e.g. `brew install keystone`) into
the keystone package directory — no global env vars required.

Real version: the Qiling Framework's latest PyPI release is 1.4.6 (there is no
2.0); this module targets the real 1.4.x API.
"""

from __future__ import annotations

import logging
import os
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# Syscall classification for instrumentation
_FILE_SYSCALLS = {
    "open",
    "openat",
    "read",
    "write",
    "close",
    "lseek",
    "stat",
    "lstat",
    "fstat",
    "newfstatat",
    "unlink",
    "unlinkat",
    "access",
    "faccessat",
    "mkdir",
    "mkdirat",
    "rename",
    "readlink",
    "readlinkat",
}
_NETWORK_SYSCALLS = {
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "send",
    "recv",
    "sendmsg",
    "recvmsg",
    "setsockopt",
    "getsockopt",
    "getpeername",
    "getsockname",
}

_KEYSTONE_LIB_DIRS = ("/opt/homebrew/lib", "/usr/local/lib", "/usr/lib")


def _ensure_keystone() -> bool:
    """Make `import keystone` work, self-healing the native lib if needed.

    Returns True if keystone is importable (after a possible symlink fix).
    """
    try:
        import keystone  # noqa: F401

        return True
    except ImportError:
        pass

    # locate the keystone package dir + a system libkeystone dylib
    try:
        import keystone as _ks_pkg  # may still import the .py even if lib load failed

        pkg_dir = os.path.dirname(_ks_pkg.__file__)
    except Exception:
        import importlib.util

        spec = importlib.util.find_spec("keystone")
        if spec is None or not spec.submodule_search_locations:
            return False
        pkg_dir = spec.submodule_search_locations[0]

    for libname in ("libkeystone.dylib", "libkeystone.so", "libkeystone.so.0"):
        for d in _KEYSTONE_LIB_DIRS:
            candidate = os.path.join(d, libname)
            if os.path.exists(candidate):
                target = os.path.join(pkg_dir, libname)
                try:
                    if not os.path.exists(target):
                        os.symlink(candidate, target)
                    logger.info(f"linked system keystone lib: {candidate} -> {target}")
                except OSError as e:
                    logger.warning(f"keystone symlink failed: {e}")
                # retry
                import importlib
                import sys

                sys.modules.pop("keystone", None)
                sys.modules.pop("keystone.keystone", None)
                try:
                    importlib.import_module("keystone")
                    return True
                except ImportError:
                    continue
    return False


@dataclass
class SyscallEvent:
    """One captured syscall during emulation."""

    name: str
    category: str  # "file" | "network" | "other"
    args: List[str] = field(default_factory=list)
    data: Optional[bytes] = None  # buffer content for read/write

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "args": self.args,
            "data": self.data.decode("utf-8", "replace") if self.data else None,
        }


@dataclass
class EmulationResult:
    """Outcome of a Qiling emulation run."""

    binary_path: str
    booted: bool = False
    error: str = ""
    syscall_events: List[SyscallEvent] = field(default_factory=list)
    file_ops: List[SyscallEvent] = field(default_factory=list)
    network_ops: List[SyscallEvent] = field(default_factory=list)
    captured_output: List[Any] = field(default_factory=list)  # [(fd, bytes)] from write

    def to_dict(self) -> Dict[str, Any]:
        return {
            "binary_path": self.binary_path,
            "booted": self.booted,
            "error": self.error,
            "syscall_count": len(self.syscall_events),
            "file_ops": [e.to_dict() for e in self.file_ops],
            "network_ops": [e.to_dict() for e in self.network_ops],
            "captured_output": [
                {"fd": fd, "data": data.decode("utf-8", "replace")}
                for fd, data in self.captured_output
            ],
        }


class QilingEmulator:
    """Boot ELF/firmware under Qiling with file + network syscall capture."""

    def __init__(self, rootfs: Optional[str] = None, verbose: bool = False) -> None:
        self.rootfs = rootfs
        self.verbose = verbose

    @staticmethod
    def is_available() -> bool:
        """True if qiling + keystone can be loaded on this host."""
        if not _ensure_keystone():
            return False
        try:
            import qiling  # noqa: F401

            return True
        except ImportError:
            return False

    def run(
        self,
        binary_path: str,
        rootfs: Optional[str] = None,
        timeout: int = 0,
        argv: Optional[List[str]] = None,
    ) -> EmulationResult:
        """Emulate ``binary_path`` and capture its syscall activity.

        Args:
            binary_path: ELF/firmware image to boot.
            rootfs: sandbox root (a minimal/empty dir is fine for static ELFs).
            timeout: microseconds (0 = no limit).
            argv: extra process arguments.

        Returns:
            EmulationResult with booted flag + captured file/network syscalls.
        """
        if not os.path.isfile(binary_path):
            raise FileNotFoundError(f"binary not found: {binary_path}")
        if not _ensure_keystone():
            raise RuntimeError(
                "keystone native library unavailable — install it "
                "(e.g. `brew install keystone`) for ARM/MIPS emulation"
            )

        from qiling import Qiling
        from qiling.const import QL_VERBOSE

        rootfs = rootfs or self.rootfs or tempfile.mkdtemp(prefix="qiling_rootfs_")
        result = EmulationResult(binary_path=binary_path)

        try:
            ql = Qiling(
                [binary_path] + (argv or []),
                rootfs,
                verbose=QL_VERBOSE.DEFAULT if self.verbose else QL_VERBOSE.OFF,
            )
        except Exception as e:
            result.error = f"init failed: {e}"
            return result

        self._install_hooks(ql, result)

        try:
            ql.run(timeout=timeout)
            result.booted = True
        except Exception as e:
            # partial boot still counts if syscalls were observed
            result.error = str(e)
            result.booted = len(result.syscall_events) > 0

        return result

    def _install_hooks(self, ql: Any, result: EmulationResult) -> None:
        from qiling.const import QL_INTERCEPT

        def make_hook(name: str, category: str) -> Any:
            def hook(ql_: Any, *args: Any) -> None:
                ev = SyscallEvent(
                    name=name,
                    category=category,
                    args=[hex(a) if isinstance(a, int) else str(a) for a in args[:6]],
                )
                if name in ("write", "read") and len(args) >= 3:
                    try:
                        buf, count = args[1], args[2]
                        data = bytes(ql_.mem.read(buf, min(int(count), 256)))
                        ev.data = data
                        if name == "write":
                            result.captured_output.append((args[0], data))
                    except Exception:
                        pass
                result.syscall_events.append(ev)
                if category == "file":
                    result.file_ops.append(ev)
                elif category == "network":
                    result.network_ops.append(ev)

            return hook

        for sc in _FILE_SYSCALLS:
            try:
                ql.os.set_syscall(sc, make_hook(sc, "file"), QL_INTERCEPT.ENTER)
            except Exception:
                pass
        for sc in _NETWORK_SYSCALLS:
            try:
                ql.os.set_syscall(sc, make_hook(sc, "network"), QL_INTERCEPT.ENTER)
            except Exception:
                pass


__all__ = [
    "QilingEmulator",
    "EmulationResult",
    "SyscallEvent",
]
