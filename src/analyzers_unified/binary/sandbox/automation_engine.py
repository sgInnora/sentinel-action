"""
Sandbox Automation Engine - 沙箱自动化引擎
======================================

此模块提供批量处理和自动化调度能力：
1. 任务队列管理
2. 优先级调度
3. 并发控制
4. 结果聚合
5. 统计分析
"""

import asyncio
import hashlib
import logging
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum, auto
from queue import Empty, PriorityQueue
from threading import Lock
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类
# ============================================================================


class TaskPriority(Enum):
    """任务优先级"""

    CRITICAL = 1  # 最高
    HIGH = 2
    NORMAL = 3
    LOW = 4
    BATCH = 5  # 最低


class TaskStatus(Enum):
    """任务状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class AnalysisTask:
    """分析任务"""

    task_id: str
    file_path: str
    priority: TaskPriority = TaskPriority.NORMAL
    options: Dict[str, Any] = field(default_factory=dict)
    submitted_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    status: TaskStatus = TaskStatus.PENDING
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


@dataclass
class BatchConfig:
    """批处理配置"""

    max_concurrent: int = 3
    max_retries: int = 2
    timeout_per_task: int = 600  # 10分钟
    collect_stats: bool = True


# ============================================================================
# 任务队列
# ============================================================================


class TaskQueue:
    """优先级任务队列"""

    def __init__(self) -> None:
        self._queue = PriorityQueue()
        self._tasks: Dict[str, AnalysisTask] = {}
        self._lock = Lock()

    def add_task(self, task: AnalysisTask) -> str:
        """添加任务"""
        with self._lock:
            self._tasks[task.task_id] = task
            # 优先级队列：(priority, submitted_at, task_id)
            self._queue.put((task.priority.value, task.submitted_at, task.task_id))
            logger.info(f"Added task {task.task_id} with priority {task.priority.name}")
        return task.task_id

    def get_next_task(self) -> Optional[AnalysisTask]:
        """获取下一个任务"""
        try:
            _, _, task_id = self._queue.get_nowait()
            with self._lock:
                if task_id in self._tasks:
                    task = self._tasks[task_id]
                    if task.status == TaskStatus.PENDING:
                        return task
        except Empty:
            pass
        return None

    def get_task(self, task_id: str) -> Optional[AnalysisTask]:
        """获取任务"""
        return self._tasks.get(task_id)

    def update_task(self, task: AnalysisTask) -> None:
        """更新任务"""
        with self._lock:
            self._tasks[task.task_id] = task

    def get_pending_count(self) -> int:
        """获取待处理任务数"""
        return sum(1 for t in self._tasks.values() if t.status == TaskStatus.PENDING)

    def get_all_tasks(self) -> List[AnalysisTask]:
        """获取所有任务"""
        return list(self._tasks.values())


# ============================================================================
# 自动化引擎
# ============================================================================


class SandboxAutomationEngine:
    """
    沙箱自动化引擎

    提供批量分析和调度能力。
    """

    def __init__(self, config: Optional[BatchConfig] = None) -> None:
        self.config = config or BatchConfig()
        self.queue = TaskQueue()
        self.executor = ThreadPoolExecutor(max_workers=self.config.max_concurrent)
        self._running = False
        self._stats = {
            "total_submitted": 0,
            "total_completed": 0,
            "total_failed": 0,
            "total_runtime": 0,
        }

    def submit_file(
        self,
        file_path: str,
        priority: TaskPriority = TaskPriority.NORMAL,
        options: Optional[Dict[str, Any]] = None,
    ) -> str:
        """提交文件进行分析

        Args:
            file_path: 文件路径
            priority: 优先级
            options: 分析选项

        Returns:
            task_id
        """
        task_id = self._generate_task_id(file_path)

        task = AnalysisTask(
            task_id=task_id,
            file_path=file_path,
            priority=priority,
            options=options or {},
        )

        self.queue.add_task(task)
        self._stats["total_submitted"] += 1

        return task_id

    def submit_batch(
        self,
        file_paths: List[str],
        priority: TaskPriority = TaskPriority.BATCH,
        options: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """批量提交文件

        Args:
            file_paths: 文件路径列表
            priority: 优先级
            options: 共享的分析选项

        Returns:
            task_id 列表
        """
        task_ids = []
        for path in file_paths:
            task_id = self.submit_file(path, priority, options)
            task_ids.append(task_id)

        logger.info(f"Batch submitted {len(task_ids)} files")
        return task_ids

    def _generate_task_id(self, file_path: str) -> str:
        """生成任务ID"""
        timestamp = str(time.time())
        return hashlib.sha256(f"{file_path}{timestamp}".encode()).hexdigest()[:16]

    def process_with_callback(
        self,
        analyzer: Callable,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> Dict[str, Any]:
        """
        使用回调函数处理队列中的任务

        Args:
            analyzer: 分析函数，签名为 (file_path, options) -> result
            progress_callback: 进度回调 (completed, total, status)

        Returns:
            批处理结果
        """
        results = []
        total = self.queue.get_pending_count()
        completed = 0

        while True:
            task = self.queue.get_next_task()
            if task is None:
                break

            # 更新状态
            task.status = TaskStatus.RUNNING
            task.started_at = time.time()
            self.queue.update_task(task)

            try:
                # 执行分析
                result = analyzer(task.file_path, task.options)
                task.result = result
                task.status = TaskStatus.COMPLETED
                completed += 1
                self._stats["total_completed"] += 1

            except Exception as e:
                task.error = str(e)
                task.status = TaskStatus.FAILED
                self._stats["total_failed"] += 1
                logger.error(f"Task {task.task_id} failed: {e}")

            finally:
                task.completed_at = time.time()
                self.queue.update_task(task)

                if progress_callback:
                    progress_callback(completed, total, task.status.value)

        return {
            "total": total,
            "completed": completed,
            "failed": self._stats["total_failed"],
            "results": results,
        }

    def wait_for_completion(
        self,
        timeout: Optional[int] = None,
        check_interval: int = 5,
    ) -> List[Dict[str, Any]]:
        """等待所有任务完成"""
        start_time = time.time()
        results = []

        while True:
            pending = self.queue.get_pending_count()
            if pending == 0:
                break

            if timeout and (time.time() - start_time) > timeout:
                logger.warning(f"Timeout waiting for completion, {pending} tasks remaining")
                break

            # 收集已完成的结果
            for task in self.queue.get_all_tasks():
                if task.status == TaskStatus.COMPLETED and task not in results:
                    results.append(
                        {
                            "task_id": task.task_id,
                            "file_path": task.file_path,
                            "result": task.result,
                            "duration": (
                                task.completed_at - task.started_at
                                if task.completed_at and task.started_at
                                else 0
                            ),
                        }
                    )

            time.sleep(check_interval)

        return results

    def get_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """获取任务状态"""
        task = self.queue.get_task(task_id)
        if not task:
            return None

        return {
            "task_id": task.task_id,
            "file_path": task.file_path,
            "status": task.status.value,
            "priority": task.priority.name,
            "submitted_at": task.submitted_at,
            "started_at": task.started_at,
            "completed_at": task.completed_at,
            "error": task.error,
        }

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        total_tasks = len(self.queue.get_all_tasks())
        completed = sum(1 for t in self.queue.get_all_tasks() if t.status == TaskStatus.COMPLETED)
        failed = sum(1 for t in self.queue.get_all_tasks() if t.status == TaskStatus.FAILED)
        running = sum(1 for t in self.queue.get_all_tasks() if t.status == TaskStatus.RUNNING)
        pending = sum(1 for t in self.queue.get_all_tasks() if t.status == TaskStatus.PENDING)

        return {
            "total_tasks": total_tasks,
            "completed": completed,
            "failed": failed,
            "running": running,
            "pending": pending,
            "success_rate": (completed / total_tasks * 100) if total_tasks > 0 else 0,
        }

    def cancel_task(self, task_id: str) -> bool:
        """取消任务"""
        task = self.queue.get_task(task_id)
        if task and task.status == TaskStatus.PENDING:
            task.status = TaskStatus.CANCELLED
            self.queue.update_task(task)
            return True
        return False

    def shutdown(self) -> None:
        """关闭引擎"""
        self.executor.shutdown(wait=True)


# ============================================================================
# 便捷函数
# ============================================================================


def create_automation_engine(
    max_concurrent: int = 3,
) -> SandboxAutomationEngine:
    """创建自动化引擎"""
    config = BatchConfig(max_concurrent=max_concurrent)
    return SandboxAutomationEngine(config)
