"""
Analysis Task Scheduler for Innora-Sentinel

FSM-based scheduler for managing analysis tasks with:
- Priority queue
- Resource management
- Circuit breaker
"""

import asyncio
import heapq
import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Type

from src.infrastructure.resilience.circuit_breaker import CircuitBreaker


logger = logging.getLogger(__name__)


class TaskPriority(Enum):
    """Task priority levels"""

    CRITICAL = 0
    HIGH = 1
    NORMAL = 2
    LOW = 3


class TaskStatus(Enum):
    """Task status"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class Task:
    """Analysis task"""

    task_id: str
    task_type: str
    payload: Dict[str, Any]
    priority: TaskPriority = TaskPriority.NORMAL
    status: TaskStatus = TaskStatus.PENDING
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[Any] = None
    error: Optional[str] = None
    retry_count: int = 0
    max_retries: int = 3

    def __lt__(self, other: Any) -> Any:
        """Comparison for priority queue"""
        if self.priority != other.priority:
            return self.priority.value < other.priority.value
        return self.created_at < other.created_at


# CircuitBreaker: 使用统一实现 from src.infrastructure.resilience.circuit_breaker


class ResourceMonitor:
    """Monitor system resources"""

    def __init__(self) -> None:
        self.max_concurrent = 5
        self.current_running = 0
        self._lock = asyncio.Lock()

    async def acquire(self, timeout: float = 30.0) -> bool:
        """Acquire resource slot"""
        start = time.time()
        while time.time() - start < timeout:
            async with self._lock:
                if self.current_running < self.max_concurrent:
                    self.current_running += 1
                    return True
            await asyncio.sleep(0.1)
        return False

    async def release(self) -> None:
        """Release resource slot"""
        async with self._lock:
            self.current_running = max(0, self.current_running - 1)

    def is_available(self) -> bool:
        """Check if resources are available"""
        return self.current_running < self.max_concurrent


class AnalysisScheduler:
    """
    FSM-based Analysis Task Scheduler

    Features:
    - Priority queue
    - Resource management
    - Circuit breaker
    - Async execution
    - Retry logic
    """

    def __init__(self, max_concurrent: int = 5, max_retries: int = 3) -> None:
        self.max_retries = max_retries
        self.task_queue: List[Task] = []
        self.pending_tasks: Dict[str, Task] = {}
        self.running_tasks: Dict[str, Task] = {}
        self.completed_tasks: Dict[str, Task] = {}

        self.resource_monitor = ResourceMonitor(max_concurrent=max_concurrent)
        self.circuit_breaker = CircuitBreaker()

        self._running = False
        self._workers: List[asyncio.Task] = []
        self._lock = asyncio.Lock()

        # Task handlers
        self.handlers: Dict[str, Callable] = {}

        # Stats
        self.stats = {"submitted": 0, "completed": 0, "failed": 0, "cancelled": 0}

    def register_handler(self, task_type: str, handler: Callable) -> None:
        """Register task handler"""
        self.handlers[task_type] = handler

    async def submit_task(
        self,
        task_type: str,
        payload: Dict[str, Any],
        priority: TaskPriority = TaskPriority.NORMAL,
        max_retries: Optional[int] = None,
    ) -> str:
        """
        Submit a task for execution

        Args:
            task_type: Type of task
            payload: Task payload
            priority: Task priority
            max_retries: Max retry attempts

        Returns:
            task_id
        """
        task_id = str(uuid.uuid4())

        task = Task(
            task_type=task_type,
            payload=payload,
            priority=priority,
            max_retries=max_retries or self.max_retries,
        )

        async with self._lock:
            heapq.heappush(self.task_queue, task)
            self.pending_tasks[task_id] = task

        self.stats["submitted"] += 1
        logger.info(f"Task submitted: {task_id} ({task_type})")

        return task_id

    async def start(self, num_workers: int = 4) -> None:
        """Start the scheduler"""
        if self._running:
            return

        self._running = True
        self._workers = [asyncio.create_task(self._worker(i)) for i in range(num_workers)]
        logger.info(f"Scheduler started with {num_workers} workers")

    async def stop(self) -> None:
        """Stop the scheduler"""
        self._running = False

        for worker in self._workers:
            worker.cancel()

        await asyncio.gather(*self._workers, return_exceptions=True)
        logger.info("Scheduler stopped")

    async def _worker(self, worker_id: int) -> None:
        """Worker coroutine"""
        logger.debug(f"Worker {worker_id} started")

        while self._running:
            task = None

            # Check circuit breaker
            if not self.circuit_breaker.can_execute():
                await asyncio.sleep(1)
                continue

            # Try to acquire resource
            if not await self.resource_monitor.acquire(timeout=1.0):
                continue

            # Get next task
            async with self._lock:
                while self.task_queue:
                    candidate = heapq.heappop(self.task_queue)
                    if candidate.task_id in self.pending_tasks:
                        task = candidate
                        break

            if task is None:
                await self.resource_monitor.release()
                await asyncio.sleep(0.1)
                continue

            # Execute task
            await self._execute_task(task)

            await self.resource_monitor.release()

        logger.debug(f"Worker {worker_id} stopped")

    async def _execute_task(self, task: Task) -> None:
        """Execute a task"""
        task.status = TaskStatus.RUNNING
        task.started_at = time.time()

        async with self._lock:
            self.running_tasks[task.task_id] = task
            if task.task_id in self.pending_tasks:
                del self.pending_tasks[task.task_id]

        logger.info(f"Executing task: {task.task_id}")

        try:
            # Get handler
            handler = self.handlers.get(task.task_type)
            if not handler:
                raise ValueError(f"No handler for task type: {task.task_type}")

            # Execute
            if asyncio.iscoroutinefunction(handler):
                result = await handler(task.payload)
            else:
                result = handler(task.payload)

            # Success
            task.status = TaskStatus.COMPLETED
            task.completed_at = time.time()
            task.result = result

            self.circuit_breaker.record_success()
            self.stats["completed"] += 1

            logger.info(f"Task completed: {task.task_id}")

        except Exception as e:
            logger.error(f"Task failed: {task.task_id} - {e}")

            task.retry_count += 1

            if task.retry_count < task.max_retries:
                # Retry
                task.status = TaskStatus.PENDING
                async with self._lock:
                    heapq.heappush(self.task_queue, task)
                    self.pending_tasks[task.task_id] = task
                    if task.task_id in self.running_tasks:
                        del self.running_tasks[task.task_id]
            else:
                # Failed
                task.status = TaskStatus.FAILED
                task.error = str(e)
                task.completed_at = time.time()

                self.circuit_breaker.record_failure()
                self.stats["failed"] += 1

        finally:
            async with self._lock:
                if task.task_id in self.running_tasks:
                    del self.running_tasks[task.task_id]
                self.completed_tasks[task.task_id] = task

    async def get_task_status(self, task_id: str) -> Optional[TaskStatus]:
        """Get task status"""
        async with self._lock:
            if task_id in self.pending_tasks:
                return self.pending_tasks[task_id].status
            if task_id in self.running_tasks:
                return self.running_tasks[task_id].status
            if task_id in self.completed_tasks:
                return self.completed_tasks[task_id].status
        return None

    async def get_task_result(self, task_id: str) -> Optional[Any]:
        """Get task result"""
        async with self._lock:
            if task_id in self.completed_tasks:
                return self.completed_tasks[task_id].result
        return None

    def get_stats(self) -> Dict[str, Any]:
        """Get scheduler statistics"""
        return {
            "pending": len(self.pending_tasks),
            "running": len(self.running_tasks),
            "completed": len(self.completed_tasks),
            "stats": self.stats,
            "resources": {
                "max": self.resource_monitor.max_concurrent,
                "current": self.resource_monitor.current_running,
            },
            "circuit_breaker": {
                "state": self.circuit_breaker.state.value,
                "failures": self.circuit_breaker.failure_count,
            },
        }


# Example handler
async def example_analysis(payload: Dict) -> Dict:
    """Example analysis handler"""
    await asyncio.sleep(1)
    return {"status": "analyzed", "data": payload}


# Usage example
async def main() -> None:
    scheduler = AnalysisScheduler(max_concurrent=5)

    # Register handlers
    scheduler.register_handler("binary_analysis", example_analysis)
    scheduler.register_handler("apk_analysis", example_analysis)

    # Start scheduler
    await scheduler.start(num_workers=4)

    # Submit tasks
    for i in range(10):
        await scheduler.submit_task(
            task_type="binary_analysis",
            payload={"file": f"sample_{i}.bin"},
            priority=TaskPriority.NORMAL,
        )

    # Wait and check stats
    await asyncio.sleep(5)
    print(scheduler.get_stats())

    # Stop
    await scheduler.stop()


if __name__ == "__main__":
    asyncio.run(main())
