"""进程饱和度：线程数、文件句柄、RSS 与线程上限的余量。

为什么单独一组指标：这一轮修掉的所有「跑完不退出」「全量跑到 99% 静默」问题，根因都是**进程
内部资源在积累**——无主线程、非 daemon 的清理线程、泄漏的日志流。它们在崩溃前唯一的征兆就是
线程数一直涨。CPU 和内存指标看不出来，因为一个卡在 `Lock.acquire()` 的线程既不耗 CPU 也不占
多少内存。

读数只在 scrape 时采集（`collect()`），不注册任何后台回调：一个观测资源的模块自己不应该再
制造线程。
"""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass, field

from prometheus_client import Gauge


logger = logging.getLogger(__name__)


PROCESS_THREADS = Gauge(
    "sentinel_process_threads",
    "Live OS threads in this process.",
)

PROCESS_THREAD_BUDGET = Gauge(
    "sentinel_process_thread_budget",
    "Thread ceiling the harness watchdog is willing to tolerate for this process.",
)

PROCESS_THREADS_NON_DAEMON = Gauge(
    "sentinel_process_threads_non_daemon",
    "Live threads that will be joined at interpreter exit (the ones that hang shutdown).",
)

PROCESS_FDS = Gauge(
    "sentinel_process_open_fds",
    "Open file descriptors, when the platform exposes them.",
)

PROCESS_RSS_BYTES = Gauge(
    "sentinel_process_rss_bytes",
    "Resident set size of this process.",
)

#: Reporting ceiling: past this many threads, a suite run is no longer explaining itself.
THREAD_BUDGET = 256


@dataclass
class ProcessSaturation:
    """Snapshot of the process's own resource usage."""

    threads: int = 0
    threads_non_daemon: int = 0
    open_fds: int | None = None
    rss_bytes: int | None = None
    budget: int = THREAD_BUDGET
    details: dict[str, object] = field(default_factory=dict)

    @property
    def thread_headroom(self) -> int:
        return self.budget - self.threads

    def to_dict(self) -> dict[str, object]:
        return {
            "threads": self.threads,
            "threads_non_daemon": self.threads_non_daemon,
            "open_fds": self.open_fds,
            "rss_bytes": self.rss_bytes,
            "budget": self.budget,
            "headroom": self.thread_headroom,
        }


def _count_threads() -> tuple[int, int]:
    threads = threading.enumerate()
    return len(threads), sum(1 for t in threads if not t.daemon)


def _count_fds() -> int | None:
    """Open descriptors for this process.

    `/proc/self/fd` on Linux; `psutil` where available. Returns ``None`` instead of a guess when
    neither works — a fabricated descriptor count is worse than a missing one.
    """
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError as exc:
        logger.debug("no /proc/self/fd on this platform: %s", exc)
    try:
        import psutil  # local import: optional dependency, must not break the scrape

        return psutil.Process().num_fds()
    except Exception as exc:  # noqa: BLE001  # ratchet: broad-ok - absence is reported as None, not invented
        logger.debug("psutil cannot report descriptor count: %s", exc)
        return None


def _rss_bytes() -> int | None:
    try:
        import psutil  # local import: see above

        return int(psutil.Process().memory_info().rss)
    except Exception as exc:  # noqa: BLE001  # ratchet: broad-ok - absence is reported as None, not invented
        logger.debug("psutil cannot report RSS, falling back to /proc/self/status: %s", exc)
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except OSError as exc:
        logger.debug("cannot read /proc/self/status for RSS: %s", exc)
        return None
    logger.debug("/proc/self/status has no VmRSS line")
    return None


def collect() -> ProcessSaturation:
    """Read the current numbers and push them into the gauges."""
    threads, non_daemon = _count_threads()
    fds = _count_fds()
    rss = _rss_bytes()

    PROCESS_THREADS.set(threads)
    PROCESS_THREADS_NON_DAEMON.set(non_daemon)
    PROCESS_THREAD_BUDGET.set(THREAD_BUDGET)
    if fds is not None:
        PROCESS_FDS.set(fds)
    if rss is not None:
        PROCESS_RSS_BYTES.set(rss)

    saturation = ProcessSaturation(
        threads=threads,
        threads_non_daemon=non_daemon,
        open_fds=fds,
        rss_bytes=rss,
        budget=THREAD_BUDGET,
    )
    if threads > THREAD_BUDGET:
        saturation.details["over_budget"] = threads - THREAD_BUDGET
    return saturation
