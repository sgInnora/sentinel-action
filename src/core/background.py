"""Background workers with a hard cap, because "one thread per object" ends as a dead process.

Several subsystems start a poll thread from `__init__` (hot/cold migration, relation cleanup,
distributed autoscaling, feedback flush, Neo4j pool health). Each individual thread is harmless; the
failure mode is cumulative and shows up as an opaque crash in the full suite — the last run died with
`Bus error: 10` at exit=138 after accumulating 100+ live threads, 30 of them Neo4j health checks and
25 hot/cold workers.

This module gives those loops three properties the codebase was missing:

* **A cap.** `MAX_LIVE_WORKERS` bounds live workers per process; beyond it `start()` refuses and logs
  once per name. A cap that refuses is honest; an unbounded accumulator dies silently.
* **Interruptible sleep.** Workers wait on an `Event`, so `stop()` takes effect immediately instead of
  "up to one interval later".
* **Deterministic teardown.** `stop_all()` runs at interpreter exit (and from tests), so a worker never
  outlives the thing that owns it.

It is deliberately tiny: no queues, no scheduling, no async bridge. Anything more would be a framework
nobody asked for.
"""

from __future__ import annotations

import atexit
import threading
from collections.abc import Callable
from typing import Any


MAX_LIVE_WORKERS = 12

_LOCK = threading.Lock()
_LIVE: dict[str, BackgroundWorker] = {}
_REFUSED: set[str] = set()


def live_workers() -> dict[str, BackgroundWorker]:
    """Snapshot of live workers, keyed by name (for diagnostics and tests)."""
    with _LOCK:
        return dict(_LIVE)


def live_count() -> int:
    return len(live_workers())


def refused_names() -> set[str]:
    """Names whose start request was rejected by the cap."""
    with _LOCK:
        return set(_REFUSED)


def reset_refusals() -> None:
    with _LOCK:
        _REFUSED.clear()


class BackgroundWorker:
    """A named poll loop that can be stopped and cannot accumulate without bound."""

    def __init__(
        self,
        name: str,
        target: Callable[[threading.Event], Any],
        *,
        interval: float = 1.0,
        start: bool = True,
        max_live: int = MAX_LIVE_WORKERS,
    ) -> None:
        self.name = name
        self.interval = interval
        self.max_live = max_live
        self._target = target
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.started = False
        self.refused_reason = ""
        if start:
            self.start()

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> bool:
        if self._thread is not None and self._thread.is_alive():
            return True
        with _LOCK:
            if self.name in _LIVE:
                # Idempotent: one live worker per name.
                self._thread = _LIVE[self.name]._thread
                self.started = self._thread is not None and self._thread.is_alive()
                return self.started
            if len(_LIVE) >= self.max_live:
                self.refused_reason = (
                    f"refused to start {self.name!r}: {len(_LIVE)} background workers already live "
                    f"(cap {self.max_live})"
                )
                _REFUSED.add(self.name)
                return False
            self._stop = threading.Event()
            self._thread = threading.Thread(target=self._run, name=f"bg-{self.name}", daemon=True)
            _LIVE[self.name] = self
            self._thread.start()
        self.started = True
        return True

    def _run(self) -> None:
        try:
            self._target(self._stop)
        finally:
            with _LOCK:
                if _LIVE.get(self.name) is self:
                    _LIVE.pop(self.name, None)

    def wait(self, seconds: float | None = None) -> bool:
        """Sleep, returning True if a stop was requested (workers should then exit)."""
        return self._stop.wait(self.interval if seconds is None else seconds)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None
        self.started = False
        with _LOCK:
            if _LIVE.get(self.name) is self:
                _LIVE.pop(self.name, None)


def stop_all(timeout: float = 5.0) -> None:
    for worker in list(live_workers().values()):
        worker.stop(timeout=timeout)


atexit.register(stop_all)
