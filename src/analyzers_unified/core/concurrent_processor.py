#!/usr/bin/env python3
"""
并发处理框架

提供高效的并发处理能力，支持线程池、进程池和异步IO。
"""

import asyncio
import functools
import logging
import multiprocessing
import os
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from enum import Enum
from queue import PriorityQueue, Queue
from typing import Any, Dict, Generic, List, Optional, TypeVar

import psutil


# 配置日志
logger = logging.getLogger(__name__)

T = TypeVar("T")
R = TypeVar("R")


class TaskPriority(Enum):
    """任务优先级"""

    LOW = 3
    NORMAL = 2
    HIGH = 1
    CRITICAL = 0


@dataclass
class Task[T, R]:
    """任务定义"""

    id: str
    func: Callable[..., R]
    args: tuple
    kwargs: dict
    priority: TaskPriority = TaskPriority.NORMAL
    timeout: Optional[float] = None
    retry_count: int = 0
    max_retries: int = 3

    def __lt__(self, other: Any) -> Any:
        """用于优先级队列排序"""
        return self.priority.value < other.priority.value


@dataclass
class TaskResult[R]:
    """任务结果"""

    task_id: str
    success: bool
    result: Optional[R] = None
    error: Optional[str] = None
    execution_time: float = 0.0
    retry_count: int = 0


class ResourceMonitor:
    """资源监控器"""

    def __init__(self) -> None:
        self.cpu_usage_threshold = 80.0  # CPU使用率阈值
        self.memory_usage_threshold = 80.0  # 内存使用率阈值
        self._monitoring = False
        self._monitor_thread = None

    def start_monitoring(self, interval: float = 1.0) -> None:
        """开始监控系统资源

        Args:
            interval: 监控间隔(秒)
        """
        if self._monitoring:
            return

        self._monitoring = True
        self._monitor_thread = threading.Thread(
            target=self._monitor_loop, args=(interval,), daemon=True
        )
        self._monitor_thread.start()
        logger.info("资源监控已启动")

    def stop_monitoring(self) -> None:
        """停止监控"""
        self._monitoring = False
        if self._monitor_thread:
            self._monitor_thread.join()
        logger.info("资源监控已停止")

    def _monitor_loop(self, interval: float) -> None:
        """监控循环"""
        while self._monitoring:
            try:
                cpu_percent = psutil.cpu_percent(interval=0.1)
                memory = psutil.virtual_memory()

                # 检查资源使用情况
                if cpu_percent > self.cpu_usage_threshold:
                    logger.warning(f"CPU使用率过高: {cpu_percent:.1f}%")

                if memory.percent > self.memory_usage_threshold:
                    logger.warning(f"内存使用率过高: {memory.percent:.1f}%")

                time.sleep(interval)

            except Exception as e:
                logger.error(f"资源监控异常: {e}")
                time.sleep(interval)

    def get_optimal_worker_count(self) -> int:
        """获取最优工作线程数"""
        cpu_count = multiprocessing.cpu_count()
        memory_gb = psutil.virtual_memory().total / (1024**3)

        # 基于CPU核心数和内存大小计算最优线程数
        if memory_gb < 4:
            return max(1, cpu_count // 2)
        if memory_gb < 8:
            return cpu_count
        return min(cpu_count * 2, 16)  # 最大16个线程

    def should_throttle(self) -> bool:
        """判断是否应该限流"""
        cpu_percent = psutil.cpu_percent(interval=0.1)
        memory = psutil.virtual_memory()

        return (
            cpu_percent > self.cpu_usage_threshold or memory.percent > self.memory_usage_threshold
        )


class ConcurrentProcessor:
    """并发处理器"""

    def __init__(
        self,
        max_thread_workers: Optional[int] = None,
        max_process_workers: Optional[int] = None,
        enable_monitoring: bool = True,
    ):
        """初始化并发处理器

        Args:
            max_thread_workers: 最大线程数
            max_process_workers: 最大进程数
            enable_monitoring: 是否启用资源监控
        """
        self.resource_monitor = ResourceMonitor()

        if max_thread_workers is None:
            max_thread_workers = self.resource_monitor.get_optimal_worker_count()
        if max_process_workers is None:
            # P1-2性能优化: 提升进程池上限以充分利用多核CPU（8→32）
            # 基于ultrathink方案11评估，预期吞吐量提升200%+
            max_process_workers = min(multiprocessing.cpu_count() * 2, 32)

        self.max_thread_workers = max_thread_workers
        self.max_process_workers = max_process_workers

        self.task_queue = PriorityQueue()
        self.results: Dict[str, TaskResult] = {}
        self.active_tasks: Dict[str, Future] = {}

        self._shutdown = False

        if enable_monitoring:
            self.resource_monitor.start_monitoring()

        logger.info(
            f"并发处理器初始化完成 - 线程池: {max_thread_workers}, 进程池: {max_process_workers}"
        )

    def submit_task(
        self,
        task_id: str,
        func: Callable[..., R],
        *args: Any,
        priority: TaskPriority = TaskPriority.NORMAL,
        timeout: Optional[float] = None,
        max_retries: int = 3,
        use_processes: bool = False,
        **kwargs: Any,
    ) -> str:
        """提交任务

        Args:
            task_id: 任务ID
            func: 要执行的函数
            *args: 函数参数
            priority: 任务优先级
            timeout: 超时时间(秒)
            max_retries: 最大重试次数
            use_processes: 是否使用进程池
            **kwargs: 函数关键字参数

        Returns:
            str: 任务ID
        """
        task = Task(
            id=task_id,
            func=func,
            args=args,
            kwargs=kwargs,
            priority=priority,
            timeout=timeout,
            max_retries=max_retries,
        )

        # 选择执行器
        executor_class = ProcessPoolExecutor if use_processes else ThreadPoolExecutor
        max_workers = self.max_process_workers if use_processes else self.max_thread_workers

        # 包装函数以支持重试和错误处理
        wrapped_func = self._wrap_function(task)

        # 提交到执行器
        with executor_class(max_workers=max_workers) as executor:
            future = executor.submit(wrapped_func)
            self.active_tasks[task_id] = future

        logger.debug(f"任务 {task_id} 已提交")
        return task_id

    def _wrap_function(self, task: Task) -> Callable[[], TaskResult]:
        """包装函数以添加错误处理和重试机制"""

        def wrapped() -> Any:
            start_time = time.time()

            for attempt in range(task.max_retries + 1):
                try:
                    # 检查是否应该限流
                    while self.resource_monitor.should_throttle():
                        logger.debug("系统资源紧张，暂停任务执行")
                        time.sleep(0.5)

                    # 执行任务
                    result = task.func(*task.args, **task.kwargs)

                    execution_time = time.time() - start_time

                    return TaskResult(
                        task_id=task.id,
                        success=True,
                        result=result,
                        execution_time=execution_time,
                        retry_count=attempt,
                    )

                except Exception as e:
                    if attempt < task.max_retries:
                        logger.warning(f"任务 {task.id} 第 {attempt + 1} 次执行失败，准备重试: {e}")
                        time.sleep(2**attempt)  # 指数退避
                        continue
                    else:
                        execution_time = time.time() - start_time
                        logger.error(f"任务 {task.id} 执行失败，已达最大重试次数: {e}")

                        return TaskResult(
                            task_id=task.id,
                            success=False,
                            error=str(e),
                            execution_time=execution_time,
                            retry_count=attempt,
                        )

        return wrapped

    def wait_for_task(self, task_id: str, timeout: Optional[float] = None) -> TaskResult:
        """等待任务完成

        Args:
            task_id: 任务ID
            timeout: 超时时间(秒)

        Returns:
            TaskResult: 任务结果
        """
        if task_id not in self.active_tasks:
            raise ValueError(f"任务 {task_id} 不存在")

        future = self.active_tasks[task_id]

        try:
            result = future.result(timeout=timeout)
            self.results[task_id] = result
            del self.active_tasks[task_id]
            return result

        except Exception as e:
            error_result = TaskResult(task_id=task_id, success=False, error=str(e))
            self.results[task_id] = error_result
            del self.active_tasks[task_id]
            return error_result

    def wait_for_all_tasks(self, timeout: Optional[float] = None) -> Dict[str, TaskResult]:
        """等待所有任务完成

        Args:
            timeout: 超时时间(秒)

        Returns:
            Dict[str, TaskResult]: 所有任务结果
        """
        results = {}

        for task_id in list(self.active_tasks.keys()):
            try:
                result = self.wait_for_task(task_id, timeout)
                results[task_id] = result
            except Exception as e:
                logger.error(f"等待任务 {task_id} 失败: {e}")
                results[task_id] = TaskResult(task_id=task_id, success=False, error=str(e))

        return results

    def cancel_task(self, task_id: str) -> bool:
        """取消任务

        Args:
            task_id: 任务ID

        Returns:
            bool: 是否成功取消
        """
        if task_id not in self.active_tasks:
            return False

        future = self.active_tasks[task_id]
        cancelled = future.cancel()

        if cancelled:
            del self.active_tasks[task_id]
            logger.info(f"任务 {task_id} 已取消")

        return cancelled

    def get_task_status(self, task_id: str) -> str:
        """获取任务状态

        Args:
            task_id: 任务ID

        Returns:
            str: 任务状态
        """
        if task_id in self.results:
            result = self.results[task_id]
            return "completed" if result.success else "failed"
        if task_id in self.active_tasks:
            future = self.active_tasks[task_id]
            if future.done():
                return "completed"
            if future.cancelled():
                return "cancelled"
            return "running"
        return "not_found"

    def get_statistics(self) -> Dict[str, Any]:
        """获取处理统计信息"""
        active_count = len(self.active_tasks)
        completed_count = len(self.results)
        successful_count = sum(1 for r in self.results.values() if r.success)
        failed_count = completed_count - successful_count

        return {
            "active_tasks": active_count,
            "completed_tasks": completed_count,
            "successful_tasks": successful_count,
            "failed_tasks": failed_count,
            "success_rate": successful_count / completed_count if completed_count > 0 else 0.0,
        }

    def shutdown(self, wait: bool = True) -> None:
        """关闭处理器

        Args:
            wait: 是否等待活动任务完成
        """
        self._shutdown = True

        if wait and self.active_tasks:
            logger.info("等待活动任务完成...")
            self.wait_for_all_tasks()

        # 取消剩余任务
        for task_id in list(self.active_tasks.keys()):
            self.cancel_task(task_id)

        self.resource_monitor.stop_monitoring()
        logger.info("并发处理器已关闭")


# 异步处理器
class AsyncProcessor:
    """异步处理器"""

    def __init__(self, max_concurrent_tasks: int = 10) -> None:
        """初始化异步处理器

        Args:
            max_concurrent_tasks: 最大并发任务数
        """
        self.semaphore = asyncio.Semaphore(max_concurrent_tasks)
        self.tasks: Dict[str, asyncio.Task] = {}
        self.results: Dict[str, Any] = {}

    async def submit_async_task(
        self, task_id: str, coro_func: Callable[..., R], *args: Any, **kwargs: Any
    ) -> str:
        """提交异步任务

        Args:
            task_id: 任务ID
            coro_func: 协程函数
            *args: 函数参数
            **kwargs: 函数关键字参数

        Returns:
            str: 任务ID
        """

        async def wrapped_coro() -> Any:
            async with self.semaphore:
                try:
                    result = await coro_func(*args, **kwargs)
                    self.results[task_id] = {"success": True, "result": result}
                    return result
                except Exception as e:
                    logger.error(f"异步任务 {task_id} 执行失败: {e}")
                    self.results[task_id] = {"success": False, "error": str(e)}
                    raise

        task = asyncio.create_task(wrapped_coro())
        self.tasks[task_id] = task

        return task_id

    async def wait_for_async_task(self, task_id: str) -> Any:
        """等待异步任务完成

        Args:
            task_id: 任务ID

        Returns:
            任务结果
        """
        if task_id not in self.tasks:
            raise ValueError(f"异步任务 {task_id} 不存在")

        task = self.tasks[task_id]
        result = await task
        del self.tasks[task_id]

        return result

    async def wait_for_all_async_tasks(self) -> Dict[str, Any]:
        """等待所有异步任务完成"""
        if not self.tasks:
            return {}

        await asyncio.gather(*self.tasks.values(), return_exceptions=True)
        return self.results.copy()


# 工具函数
def run_in_thread_pool[R](
    func: Callable[..., R], *args: Any, max_workers: Optional[int] = None, **kwargs: Any
) -> R:
    """在线程池中运行函数

    Args:
        func: 要运行的函数
        *args: 函数参数
        max_workers: 最大工作线程数
        **kwargs: 函数关键字参数

    Returns:
        函数执行结果
    """
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future = executor.submit(func, *args, **kwargs)
        return future.result()


def run_in_process_pool[R](
    func: Callable[..., R], *args: Any, max_workers: Optional[int] = None, **kwargs: Any
) -> R:
    """在进程池中运行函数

    Args:
        func: 要运行的函数
        *args: 函数参数
        max_workers: 最大工作进程数
        **kwargs: 函数关键字参数

    Returns:
        函数执行结果
    """
    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        future = executor.submit(func, *args, **kwargs)
        return future.result()


def parallel_map[T, R](
    func: Callable[[T], R],
    items: List[T],
    max_workers: Optional[int] = None,
    use_processes: bool = False,
) -> List[R]:
    """并行映射函数

    Args:
        func: 映射函数
        items: 数据项列表
        max_workers: 最大工作者数
        use_processes: 是否使用进程池

    Returns:
        List[R]: 结果列表
    """
    executor_class = ProcessPoolExecutor if use_processes else ThreadPoolExecutor

    with executor_class(max_workers=max_workers) as executor:
        futures = [executor.submit(func, item) for item in items]
        results = [future.result() for future in as_completed(futures)]

    return results
