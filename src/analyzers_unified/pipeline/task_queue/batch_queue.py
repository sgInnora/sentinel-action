"""
批量分析任务队列
=============

支持大规模批量APK/二进制分析的分布式任务队列。

功能:
- 任务队列管理
- 并行处理
- 优先级调度
- 进度追踪
- 失败重试
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class QueueFullError(Exception):
    """【c674 新增】队列满异常（背压机制）。"""

    def __init__(self, message: str):
        super().__init__(message)
        self.error_type = "queue_full"


class TaskStatus(Enum):
    """任务状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TaskPriority(Enum):
    """任务优先级"""

    LOW = 1
    NORMAL = 5
    HIGH = 10
    CRITICAL = 20


@dataclass
class AnalysisTask:
    """分析任务"""

    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    file_path: str = ""
    task_type: str = "apk"  # apk, elf, pe, macho
    priority: TaskPriority = TaskPriority.NORMAL
    status: TaskStatus = TaskStatus.PENDING
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[Dict] = None
    error: Optional[str] = None
    retries: int = 0
    max_retries: int = 3
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class QueueStats:
    """队列统计"""

    total: int = 0
    pending: int = 0
    running: int = 0
    completed: int = 0
    failed: int = 0
    avg_duration: float = 0.0


class TaskQueue:
    """任务队列（c674 优化： 队列深度限制 + 背压 + 动态 worker 扩缩容）"""

    def __init__(
        self,
        max_workers: int = 4,
        max_queue_depth: int = 1000,
        min_workers: int = 1,
        max_workers_limit: int = 16,
    ):
        """初始化任务队列。

        Args:
            max_workers: 初始 worker 数量
            max_queue_depth: 队列深度上限（背压——超过则拒绝新任务）
            min_workers: 动态扩缩容的最小 worker 数
            max_workers_limit: 动态扩缩容的最大 worker 数上限
        """
        self.max_workers = max_workers
        # 【c674 新增】队列深度限制 + 背压机制
        self.max_queue_depth = max_queue_depth
        # 【c674 新增】动态 worker 扩缩容配置
        self.min_workers = min_workers
        self.max_workers_limit = max_workers_limit
        self.pending_queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        self.running_tasks: Dict[str, AnalysisTask] = {}
        self.completed_tasks: Dict[str, AnalysisTask] = {}
        self.failed_tasks: Dict[str, AnalysisTask] = {}
        self.workers: List[asyncio.Task] = []
        self._running = False
        self._results: Dict[str, Any] = {}
        # 【c674 新增】背压统计
        self._rejected_count = 0
        # 【c674 新增】动态扩缩容统计
        self._scale_up_count = 0
        self._scale_down_count = 0

    async def start(self):
        """启动队列"""
        self._running = True
        for i in range(self.max_workers):
            worker = asyncio.create_task(self._worker(i))
            self.workers.append(worker)

    async def stop(self):
        """停止队列"""
        self._running = False
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)

    async def add_task(self, task: AnalysisTask) -> str:
        """添加任务（【c674 新增】背压——队列满时拒绝）"""
        # 【c674 新增】队列深度限制 + 背压机制
        if self.pending_queue.qsize() >= self.max_queue_depth:
            self._rejected_count += 1
            raise QueueFullError(
                f"队列已满（depth={self.pending_queue.qsize()} >= "
                f"max_queue_depth={self.max_queue_depth}）——"
                f"拒绝新任务（task_id={task.id}）——"
                f"累计拒绝: {self._rejected_count}"
            )
        priority = -task.priority.value  # 负数实现最大堆
        await self.pending_queue.put((priority, task.id, task))
        # 【c674 新增】动态扩容检查（队列深度超过阈值时扩容 worker）
        self._check_scale_up()
        return task.id

    async def add_batch(self, tasks: List[AnalysisTask]) -> List[str]:
        """批量添加任务（【c674 新增】背压——队列满时拒绝整批）"""
        ids = []
        for task in tasks:
            task_id = await self.add_task(task)
            ids.append(task_id)
        return ids

    def _check_scale_up(self):
        """【c674 新增】动态扩容检查——队列深度超过阈值时扩容 worker。"""
        if not self._running:
            return
        queue_depth = self.pending_queue.qsize()
        current_workers = len(self.workers)
        # 扩容条件: 队列深度 > 当前 worker 数 × 2 且未达上限
        if queue_depth > current_workers * 2 and current_workers < self.max_workers_limit:
            new_worker_count = min(current_workers + 1, self.max_workers_limit)
            for i in range(current_workers, new_worker_count):
                worker = asyncio.create_task(self._worker(i))
                self.workers.append(worker)
            self._scale_up_count += 1

    def _check_scale_down(self):
        """【c674 新增】动态缩容检查——队列空闲时缩容 worker。"""
        if not self._running:
            return
        queue_depth = self.pending_queue.qsize()
        current_workers = len(self.workers)
        # 缩容条件: 队列深度 == 0 且当前 worker 数 > 最小值
        if queue_depth == 0 and current_workers > self.min_workers:
            # 取消最后一个 worker
            last_worker = self.workers.pop()
            last_worker.cancel()
            self._scale_down_count += 1

    async def _worker(self, worker_id: int):
        """工作协程"""
        while self._running:
            try:
                _, task_id, task = await asyncio.wait_for(self.pending_queue.get(), timeout=1.0)

                task.status = TaskStatus.RUNNING
                task.started_at = time.time()
                self.running_tasks[task_id] = task

                try:
                    result = await self._process_task(task)
                    task.status = TaskStatus.COMPLETED
                    task.result = result
                    self.completed_tasks[task_id] = task

                except Exception as e:
                    task.error = str(e)
                    task.retries += 1

                    if task.retries < task.max_retries:
                        task.status = TaskStatus.PENDING
                        await self.pending_queue.put((-task.priority.value, task.id, task))
                    else:
                        task.status = TaskStatus.FAILED
                        self.failed_tasks[task_id] = task

                finally:
                    task.completed_at = time.time()
                    if task_id in self.running_tasks:
                        del self.running_tasks[task_id]
                    # 【c674 新增】动态缩容检查（任务完成后检查）
                    self._check_scale_down()

            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as e:
                print(f"Worker {worker_id} error: {e}")

    async def _process_task(self, task: AnalysisTask) -> Dict:
        """处理任务"""
        # 模拟处理
        await asyncio.sleep(0.5)  # 实际处理时间

        return {
            "task_id": task.id,
            "type": task.task_type,
            "status": "analyzed",
            "findings": [],
            "risk_score": 5.0,
        }

    def get_stats(self) -> QueueStats:
        """获取统计"""
        stats = QueueStats()
        stats.pending = self.pending_queue.qsize()
        stats.running = len(self.running_tasks)
        stats.completed = len(self.completed_tasks)
        stats.failed = len(self.failed_tasks)
        stats.total = stats.pending + stats.running + stats.completed + stats.failed

        # 计算平均执行时间
        completed_list = list(self.completed_tasks.values())
        if completed_list:
            durations = [
                t.completed_at - t.started_at
                for t in completed_list
                if t.started_at and t.completed_at
            ]
            if durations:
                stats.avg_duration = sum(durations) / len(durations)

        return stats

    def get_backpressure_stats(self) -> Dict[str, Any]:
        """【c674 新增】获取背压与动态扩缩容统计。"""
        return {
            "max_queue_depth": self.max_queue_depth,
            "current_queue_depth": self.pending_queue.qsize(),
            "rejected_count": self._rejected_count,
            "current_workers": len(self.workers),
            "min_workers": self.min_workers,
            "max_workers_limit": self.max_workers_limit,
            "scale_up_count": self._scale_up_count,
            "scale_down_count": self._scale_down_count,
        }

    def get_task(self, task_id: str) -> Optional[AnalysisTask]:
        """获取任务"""
        return (
            self.running_tasks.get(task_id)
            or self.completed_tasks.get(task_id)
            or self.failed_tasks.get(task_id)
        )

    def get_progress(self) -> float:
        """获取进度"""
        stats = self.get_stats()
        if stats.total == 0:
            return 0.0
        return (stats.completed + stats.failed) / stats.total


async def create_batch_analysis(
    file_paths: List[str],
    task_type: str = "apk",
    priority: TaskPriority = TaskPriority.NORMAL,
    max_workers: int = 4,
) -> TaskQueue:
    """创建批量分析队列"""
    queue = TaskQueue(max_workers=max_workers)
    await queue.start()

    tasks = [
        AnalysisTask(file_path=fp, task_type=task_type, priority=priority) for fp in file_paths
    ]

    await queue.add_batch(tasks)
    return queue


# 全局队列实例
_global_queue: Optional[TaskQueue] = None


async def get_queue() -> TaskQueue:
    """获取全局队列"""
    global _global_queue
    if _global_queue is None:
        _global_queue = TaskQueue()
        await _global_queue.start()
    return _global_queue


async def submit_task(
    file_path: str, task_type: str = "apk", priority: TaskPriority = TaskPriority.NORMAL
) -> str:
    """提交任务"""
    queue = await get_queue()
    task = AnalysisTask(file_path=file_path, task_type=task_type, priority=priority)
    return await queue.add_task(task)


def get_task_status(task_id: str) -> Optional[Dict]:
    """获取任务状态"""
    if _global_queue is None:
        return None

    task = _global_queue.get_task(task_id)
    if task is None:
        return None

    return {
        "id": task.id,
        "status": task.status.value,
        "file_path": task.file_path,
        "created_at": task.created_at,
        "started_at": task.started_at,
        "completed_at": task.completed_at,
        "result": task.result,
        "error": task.error,
        "retries": task.retries,
    }
