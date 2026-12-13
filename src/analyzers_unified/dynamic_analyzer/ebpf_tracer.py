#!/usr/bin/env python3
"""
eBPF-based dynamic instrumentation (G31)
========================================

Kernel-side runtime monitoring via eBPF (bcc/libbpf) as a *stealthier*
alternative to ptrace/Frida-based instrumentation: it attaches to kernel
syscall tracepoints instead of attaching to (and pausing) the target process,
so it leaves no ``TracerPid`` and does not trip ptrace-based anti-debug checks.

Captures syscall / network-I/O / file-access events. Requires a Linux kernel
5.x+ (BTF recommended) and root; ``is_available()`` / ``kernel_supported()``
gate usage so the module imports cleanly on hosts without eBPF (e.g. macOS).
"""

from __future__ import annotations

import platform
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


# event category codes shared between the BPF program and userspace
CAT_FILE = 1
CAT_NETWORK = 2
CAT_SYSCALL = 3

_CATEGORY_NAME = {
    CAT_FILE: ("file", "openat"),
    CAT_NETWORK: ("network", "connect"),
    CAT_SYSCALL: ("syscall", "execve"),
}

# Real bcc BPF program: attach syscall tracepoints, emit events via perf buffer.
BPF_PROGRAM = r"""
struct event_t {
    u32 pid;
    u32 category;
    char comm[16];
};
BPF_PERF_OUTPUT(events);

static __always_inline int emit(void *ctx, u32 category) {
    struct event_t e = {};
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.category = category;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) { return emit(args, 1); }
TRACEPOINT_PROBE(syscalls, sys_enter_connect) { return emit(args, 2); }
TRACEPOINT_PROBE(syscalls, sys_enter_execve) { return emit(args, 3); }
"""


@dataclass
class TraceEvent:
    """One captured kernel event."""

    pid: int
    comm: str
    category: str  # file | network | syscall
    syscall: str

    def to_dict(self) -> Dict:
        return {
            "pid": self.pid,
            "comm": self.comm,
            "category": self.category,
            "syscall": self.syscall,
        }


@dataclass
class EBPFTraceResult:
    events: List[TraceEvent] = field(default_factory=list)
    duration: float = 0.0
    mechanism: str = "ebpf_tracepoint"  # NOT ptrace — the stealth property

    def categories(self) -> Set[str]:
        return {e.category for e in self.events}

    def by_category(self, category: str) -> List[TraceEvent]:
        return [e for e in self.events if e.category == category]

    def to_dict(self) -> Dict:
        return {
            "event_count": len(self.events),
            "duration": round(self.duration, 3),
            "mechanism": self.mechanism,
            "categories": sorted(self.categories()),
        }

    def folded_summary(self, max_per_call: int = 20) -> Dict:
        """重复调用折叠（C-M12, 对标 MobSF API monitor 重复调用折叠）。

        长行为 trace 中同一 (pid, comm, syscall) 可能重复数千次——
        折叠为 call_count + 前 max_per_call 条时间序样本, 防输出爆炸。
        """
        from collections import Counter

        counter: Counter = Counter()
        for e in self.events:
            counter[(e.pid, e.comm, e.category, e.syscall)] += 1
        folded = []
        for (pid, comm, category, syscall), count in counter.most_common():
            folded.append(
                {
                    "pid": pid,
                    "comm": comm,
                    "category": category,
                    "syscall": syscall,
                    "call_count": count,
                    "folded": count > 1,
                }
            )
            if len(folded) >= max_per_call:
                break
        return {
            "unique_calls": len(counter),
            "total_events": len(self.events),
            "top_calls": folded,
            # c72 语义评估: 截断时显式声明丢弃数（下游可判断完整性）
            "dropped_signatures": max(0, len(counter) - len(folded)),
        }


class eBPFTracer:
    """Stealthy kernel-side tracer using eBPF (bcc) — no ptrace, no injection."""

    # eBPF traces from kernel space; it never attaches/ptraces the target, so a
    # TracerPid-based anti-debug check sees nothing. This is an architectural
    # property, not a heuristic.
    USES_PTRACE = False

    def __init__(self) -> None:
        self._bpf = None

    @staticmethod
    def is_available() -> bool:
        """True if bcc (eBPF userspace) can be imported on this host."""
        try:
            import bcc  # noqa: F401

            return True
        except ImportError:
            return False

    @staticmethod
    def kernel_supported() -> bool:
        """True if running on a Linux kernel >= 5.x (eBPF tracepoint era)."""
        if platform.system() != "Linux":
            return False
        release = platform.release().split("-")[0]
        try:
            major = int(release.split(".")[0])
        except (ValueError, IndexError):
            return False
        return major >= 5

    def uses_ptrace(self) -> bool:
        """eBPF tracing never uses ptrace — the basis for its stealth."""
        return self.USES_PTRACE

    def trace(
        self,
        duration: float = 2.0,
        target_pids: Optional[Set[int]] = None,
        poll_interval_ms: int = 100,
    ) -> EBPFTraceResult:
        """Trace syscall/network/file events for ``duration`` seconds.

        Args:
            duration: how long to collect events (seconds).
            target_pids: if given, keep only events from these PIDs.
            poll_interval_ms: perf-buffer poll granularity.

        Returns:
            EBPFTraceResult with captured TraceEvents.

        Raises:
            RuntimeError: bcc unavailable or kernel unsupported.
        """
        if not self.is_available():
            raise RuntimeError("bcc (eBPF) unavailable — install python3-bpfcc on Linux")
        if not self.kernel_supported():
            raise RuntimeError(f"kernel {platform.release()} unsupported — eBPF needs Linux 5.x+")

        import time as _time

        from bcc import BPF

        result = EBPFTraceResult()
        self._bpf = BPF(text=BPF_PROGRAM)

        def _handle(cpu: Any, data: Any, size: Any) -> None:
            event = self._bpf["events"].event(data)
            if target_pids is not None and event.pid not in target_pids:
                return
            category, syscall = _CATEGORY_NAME.get(event.category, ("unknown", "?"))
            result.events.append(
                TraceEvent(
                    pid=event.pid,
                    comm=event.comm.decode("utf-8", "replace"),
                    category=category,
                    syscall=syscall,
                )
            )

        self._bpf["events"].open_perf_buffer(_handle)

        start = _time.time()
        while _time.time() - start < duration:
            self._bpf.perf_buffer_poll(timeout=poll_interval_ms)
        result.duration = _time.time() - start

        self._cleanup()
        return result

    def _cleanup(self) -> None:
        if self._bpf is not None:
            try:
                self._bpf.cleanup()
            except Exception:
                pass
            self._bpf = None


__all__ = ["eBPFTracer", "EBPFTraceResult", "TraceEvent", "BPF_PROGRAM"]
