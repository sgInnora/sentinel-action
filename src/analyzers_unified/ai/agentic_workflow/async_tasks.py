"""async_tasks — 异步任务管理器（MCP 2025-11-25 异步任务模式，c113）。

模式：tools/call 返回 taskId（~ms 级）→ 客户端轮询 tasks/get（状态 +
进度事件）→ 终态（succeeded/failed）后取结果。

设计（面向 LLM 消费者）：
- 进度事件机器可读：{round, phase, tools_done, findings_count}
- 任务状态：pending → running → succeeded | failed
- 后台线程执行 sentinel_autonomous_analyze（LLM 决策循环）
- 结果保留内存（进程生命周期）；持久化由调用方决定
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


_MAX_TASKS = 128
_RETENTION_S = 3600


@dataclass
class AsyncTask:
    task_id: str
    target: str
    intent: str
    depth: int
    status: str = "pending"  # pending | running | succeeded | failed
    events: list[dict] = field(default_factory=list)
    result: Any = None
    error: str | None = None
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None


class AsyncTaskManager:
    """线程安全的异步任务管理器（单进程内存实现）。"""

    def __init__(self) -> None:
        self._tasks: dict[str, AsyncTask] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def start(
        self,
        target: str,
        intent: str = "auto",
        depth: int = 1,
        runner: Callable[[str, str, int], str] | None = None,
    ) -> str:
        """提交任务，立即返回 taskId。"""
        task_id = f"task_{uuid.uuid4().hex[:12]}"
        task = AsyncTask(
            task_id=task_id, target=target, intent=intent, depth=max(1, min(int(depth), 3))
        )
        with self._lock:
            # 淘汰过期任务（保留窗口外）
            now = time.time()
            expired = [
                k
                for k, t in self._tasks.items()
                if t.finished_at and now - t.finished_at > _RETENTION_S
            ]
            for k in expired:
                del self._tasks[k]
            if len(self._tasks) >= _MAX_TASKS:
                raise RuntimeError("task queue full")
            self._tasks[task_id] = task

        def _run() -> None:
            task.status = "running"
            self._emit(task, "started", tools_done=0, findings_count=0)
            try:
                if runner is None:
                    from src.analyzers_unified.ai.agentic_workflow.tools_autonomous import (
                        sentinel_autonomous_analyze,
                    )

                    raw = sentinel_autonomous_analyze.invoke(
                        {"target": target, "intent": intent, "depth": task.depth}
                    )
                    data = json.loads(raw) if isinstance(raw, str) else raw
                else:
                    data = json.loads(runner(target, intent, task.depth))
                task.result = data
                task.status = "succeeded"
                self._emit(
                    task,
                    "completed",
                    tools_done=len(data.get("tools_executed") or []),
                    findings_count=data.get("total_findings") or 0,
                )
            except Exception as exc:  # noqa: BLE001 - 失败必须进终态而非悬挂
                task.error = str(exc)[:500]
                task.status = "failed"
                self._emit(task, "failed", error=task.error)
            finally:
                task.finished_at = time.time()

        threading.Thread(target=_run, daemon=True, name=f"async-task-{task_id}").start()
        return task_id

    def get(self, task_id: str) -> dict:
        """tasks/get：状态 + 进度事件（终态附结果）。"""
        with self._lock:
            task = self._tasks.get(task_id)
        if task is None:
            return {"task_id": task_id, "status": "unknown"}
        out: dict[str, Any] = {
            "task_id": task_id,
            "status": task.status,
            "target": task.target,
            "intent": task.intent,
            "events": task.events,
            "created_at": task.created_at,
        }
        if task.status in ("succeeded", "failed"):
            out["finished_at"] = task.finished_at
            if task.status == "succeeded":
                out["result"] = task.result
            else:
                out["error"] = task.error
        return out

    def _emit(self, task: AsyncTask, phase: str, **extra: Any) -> None:
        task.events.append({"ts": time.time(), "round": len(task.events), "phase": phase, **extra})


# 进程级单例（MCP server 与测试共用）
MANAGER = AsyncTaskManager()


def task_status_file(task_id: str, directory: str = "/tmp/sentinel_async_tasks") -> Path:
    """可选持久化路径（调试用）。"""
    return Path(directory) / f"{task_id}.json"
