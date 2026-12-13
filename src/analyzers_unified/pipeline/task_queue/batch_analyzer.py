"""
批量分析任务队列
=============

支持大规模APK/二进制批量分析的分布式任务队列。

功能:
- 任务分发与调度
- 进度跟踪
- 结果聚合
- 失败重试
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class TaskStatus(Enum):
    """任务状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    RETRYING = "retrying"


class TaskPriority(Enum):
    """任务优先级"""

    LOW = 1
    NORMAL = 5
    HIGH = 10
    CRITICAL = 20


@dataclass
class Task:
    """分析任务"""

    id: str
    task_type: str  # "apk", "elf", "pe", "macho"
    file_path: str
    priority: TaskPriority = TaskPriority.NORMAL
    status: TaskStatus = TaskStatus.PENDING
    created_at: datetime = field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result: Any = None
    error: Optional[str] = None
    retry_count: int = 0
    max_retries: int = 3
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BatchResult:
    """批量分析结果"""

    total: int = 0
    completed: int = 0
    failed: int = 0
    in_progress: int = 0
    results: List[Task] = field(default_factory=list)
    duration_seconds: float = 0.0


class TaskQueue:
    """任务队列"""

    def __init__(self, max_concurrent: int = 5) -> None:
        self.max_concurrent = max_concurrent
        self.tasks: Dict[str, Task] = {}
        self.pending_queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        self.running_tasks: Dict[str, asyncio.Task] = {}
        self.results: Dict[str, Any] = {}
        self._processor: Optional[Callable] = None

    def set_processor(self, processor: Callable[[Task], Any]) -> None:
        """设置任务处理器"""
        self._processor = processor

    async def add_task(
        self,
        task_type: str,
        file_path: str,
        priority: TaskPriority = TaskPriority.NORMAL,
        metadata: Dict = None,
    ) -> str:
        """添加任务"""
        task_id = str(uuid.uuid4())
        task = Task(
            id=task_id,
            task_type=task_type,
            file_path=file_path,
            priority=priority,
            metadata=metadata or {},
        )

        self.tasks[task_id] = task
        await self.pending_queue.put((priority.value * -1, task))

        return task_id

    async def add_batch(
        self, files: List[Dict[str, str]], priority: TaskPriority = TaskPriority.NORMAL
    ) -> List[str]:
        """批量添加任务"""
        task_ids = []

        for f in files:
            task_id = await self.add_task(
                task_type=f.get("type", "apk"),
                file_path=f.get("path", ""),
                priority=priority,
                metadata=f.get("metadata", {}),
            )
            task_ids.append(task_id)

        return task_ids

    async def start(self) -> None:
        """启动队列处理"""
        while True:
            # 等待有可用槽位
            while len(self.running_tasks) >= self.max_concurrent:
                await asyncio.sleep(0.5)

            # 获取下一个任务
            try:
                _, task = await asyncio.wait_for(self.pending_queue.get(), timeout=1.0)
            except TimeoutError:
                # 检查是否所有任务完成
                if not self.running_tasks and self.pending_queue.empty():
                    break
                continue

            # 创建异步任务
            async_task = asyncio.create_task(self._process_task(task))
            self.running_tasks[task.id] = async_task

    async def _process_task(self, task: Task) -> None:
        """处理单个任务"""
        task.status = TaskStatus.RUNNING
        task.started_at = datetime.now()

        try:
            if self._processor:
                result = await self._processor(task)
                task.result = result
                task.status = TaskStatus.COMPLETED
            else:
                task.status = TaskStatus.COMPLETED

        except Exception as e:
            task.error = str(e)
            task.retry_count += 1

            if task.retry_count < task.max_retries:
                task.status = TaskStatus.RETRYING
                # 重新加入队列
                await self.pending_queue.put((task.priority.value * -1, task))
            else:
                task.status = TaskStatus.FAILED

        finally:
            task.completed_at = datetime.now()
            if task.id in self.running_tasks:
                del self.running_tasks[task.id]
            self.results[task.id] = task

    async def get_result(self, task_id: str) -> Optional[Task]:
        """获取任务结果"""
        return self.tasks.get(task_id)

    async def get_batch_result(self, task_ids: List[str]) -> BatchResult:
        """获取批量结果"""
        result = BatchResult(total=len(task_ids))

        for tid in task_ids:
            task = self.tasks.get(tid)
            if task:
                result.results.append(task)

                if task.status == TaskStatus.COMPLETED:
                    result.completed += 1
                elif task.status == TaskStatus.FAILED:
                    result.failed += 1
                elif task.status in (TaskStatus.RUNNING, TaskStatus.RETRYING):
                    result.in_progress += 1

        return result

    async def wait_completion(self, task_ids: List[str], timeout: int = 3600) -> BatchResult:
        """等待任务完成"""
        start_time = asyncio.get_running_loop().time()

        while True:
            batch_result = await self.get_batch_result(task_ids)

            if batch_result.completed + batch_result.failed >= len(task_ids):
                batch_result.duration_seconds = asyncio.get_running_loop().time() - start_time
                return batch_result

            if asyncio.get_running_loop().time() - start_time > timeout:
                return batch_result

            await asyncio.sleep(1)


class BatchAnalyzer:
    """批量分析器"""

    def __init__(self, max_concurrent: int = 5) -> None:
        self.queue = TaskQueue(max_concurrent)

    async def analyze_apk_batch(self, apk_paths: List[str]) -> BatchResult:
        """批量分析APK"""
        task_ids = []

        for path in apk_paths:
            tid = await self.queue.add_task(
                task_type="apk", file_path=path, priority=TaskPriority.NORMAL
            )
            task_ids.append(tid)

        # 启动处理
        asyncio.create_task(self.queue.start())

        # 等待完成
        return await self.queue.wait_completion(task_ids)

    async def analyze_mixed_batch(self, files: List[Dict[str, str]]) -> BatchResult:
        """混合批量分析"""
        task_ids = await self.queue.add_batch(files)
        asyncio.create_task(self.queue.start())
        return await self.queue.wait_completion(task_ids)


async def quick_scan(files: List[str]) -> BatchResult:
    """快速批量扫描"""
    analyzer = BatchAnalyzer(max_concurrent=10)

    files_dict = [{"type": "apk", "path": f} for f in files]
    return await analyzer.analyze_mixed_batch(files_dict)
