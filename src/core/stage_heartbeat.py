"""阶段心跳：让「还在跑」和「已经卡住」在指标里可区分。

为什么需要：一条全量扫描可以合法地跑几分钟，也可以在一个挂住的子进程上停十分钟，而两者对外
表现完全一样——没有输出。此前唯一的信号是「工具超时」这条日志，它只在超时**之后**出现，
于是「卡在第 2 阶段」这种状态既不可观测也无法告警。

这个模块只做观测，不做决策：阶段愿意跑多久是阶段自己的事，但每一步进展要留下时间戳，
外部（`/metrics`、日志、测试）才能算出「多久没有进展」。
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from prometheus_client import Counter, Gauge


HEARTBEAT_AGE = Gauge(
    "sentinel_stage_heartbeat_age_seconds",
    "Seconds since the last progress signal for a pipeline stage.",
    ["stage"],
)

STALLS = Counter(
    "sentinel_stage_stalls_total",
    "Times a stage went longer than its stall threshold without progress.",
    ["stage"],
)

BACKEND_INFLIGHT = Gauge(
    "sentinel_backend_inflight_seconds",
    "How long the named external backend call has been running (0 when idle).",
    ["backend"],
)

BACKEND_TIMEOUTS = Counter(
    "sentinel_backend_timeouts_total",
    "External backend calls that hit their timeout.",
    ["backend"],
)

#: Label values are stage names and command basenames — both come from code, not from input.
MAX_TRACKED_STAGES = 64


@dataclass
class _Entry:
    last: float
    beats: int = 0
    started: float = field(default=0.0)


class Heartbeat:
    """Thread-safe progress tracker keyed by stage name."""

    def __init__(self, clock: Any = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, _Entry] = {}

    def beat(self, stage: str) -> None:
        """Record progress for ``stage``."""
        if not stage:
            return
        now = self._clock()
        with self._lock:
            entry = self._entries.get(stage)
            if entry is None:
                if len(self._entries) >= MAX_TRACKED_STAGES:
                    # Bound cardinality: an unbounded stage name would leak memory and labels.
                    return
                self._entries[stage] = _Entry(last=now, beats=1, started=now)
            else:
                entry.last = now
                entry.beats += 1

    def finish(self, stage: str) -> None:
        """Forget a stage (it completed); its age metric is cleared by the collector."""
        with self._lock:
            self._entries.pop(stage, None)

    def age(self, stage: str) -> float | None:
        with self._lock:
            entry = self._entries.get(stage)
            return None if entry is None else max(0.0, self._clock() - entry.last)

    def beats(self, stage: str) -> int:
        with self._lock:
            entry = self._entries.get(stage)
            return 0 if entry is None else entry.beats

    def stalled(self, threshold_seconds: float) -> list[str]:
        """Stages that have not reported progress within ``threshold_seconds``."""
        now = self._clock()
        with self._lock:
            return sorted(
                name
                for name, entry in self._entries.items()
                if (now - entry.last) > threshold_seconds
            )

    def check(self, threshold_seconds: float) -> list[str]:
        """Mark and return stalled stages. Counting is the caller's signal, not a kill switch."""
        stalled = self.stalled(threshold_seconds)
        for stage in stalled:
            STALLS.labels(stage=stage).inc()
        return stalled

    def snapshot(self) -> dict[str, dict[str, float | int]]:
        now = self._clock()
        with self._lock:
            return {
                name: {"age": now - entry.last, "beats": entry.beats}
                for name, entry in self._entries.items()
            }

    def publish(self) -> None:
        """Push ages into the gauges so `/metrics` reflects the current state."""
        now = self._clock()
        with self._lock:
            items = list(self._entries.items())
        for name, entry in items:
            HEARTBEAT_AGE.labels(stage=name).set(max(0.0, now - entry.last))

    def reset(self) -> None:
        with self._lock:
            self._entries.clear()


class BackendTracker:
    """In-flight外部后端调用（aapt2/apktool/apksigner…）的起止时间。

    读数在 `publish()` 时按「现在 - 开始时间」计算，所以不需要后台线程：一次 scrape 就得到
    「这个后端已经被调用了多少秒」，而挂住的调用会持续增长。
    """

    def __init__(self, clock: Any = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._started: dict[str, float] = {}

    def start(self, backend: str) -> None:
        if not backend:
            return
        with self._lock:
            if len(self._started) >= MAX_TRACKED_STAGES:
                return
            self._started[backend] = self._clock()

    def done(self, backend: str) -> None:
        with self._lock:
            self._started.pop(backend, None)

    def active(self) -> dict[str, float]:
        now = self._clock()
        with self._lock:
            return {name: max(0.0, now - t) for name, t in self._started.items()}

    def publish(self) -> None:
        for name, seconds in self.active().items():
            BACKEND_INFLIGHT.labels(backend=name).set(seconds)

    def reset(self) -> None:
        with self._lock:
            self._started.clear()


#: Process-wide tracker used by the scanning pipeline and the MCP backend launcher.
PIPELINE = Heartbeat()
BACKENDS = BackendTracker()


def publish_all() -> None:
    """Refresh every gauge; called from the `/metrics` collector (scrape-time, no extra thread)."""
    PIPELINE.publish()
    BACKENDS.publish()
