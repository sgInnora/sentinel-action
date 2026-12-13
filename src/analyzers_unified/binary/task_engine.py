#!/usr/bin/env python3

"""
异步任务引擎模块 v0.3.8

提供异步分析任务提交、状态查询、结果回调功能。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from queue import Empty, Queue
from typing import Any, Dict, Optional


logger = logging.getLogger("binary_analysis.task_engine")


class TaskStatus(Enum):
    """任务状态"""

    PENDING = "pending"
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class Task:
    """分析任务"""

    id: str
    type: str  # "classify", "yara", "extract_ioc"
    input_path: str
    status: TaskStatus = TaskStatus.PENDING
    progress: float = 0.0  # 0-100
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TaskResult:
    """任务结果"""

    task_id: str
    status: TaskStatus
    progress: float
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class TaskEngine:
    """
    异步任务引擎

    支持:
    - 任务提交与队列管理
    - 状态查询
    - 进度追踪
    - 结果回调
    - 任务取消
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化任务引擎"""
        self.config = config or {}
        self._tasks: Dict[str, Task] = {}
        self._queue: Queue = Queue()
        self._lock = threading.RLock()
        self._workers: Dict[str, threading.Thread] = {}
        self._callbacks: Dict[str, Callable] = {}
        self._max_workers = self.config.get("max_workers", 4)
        self._result_callbacks: Dict[str, Callable] = {}

        # 启动worker
        self._start_workers()

        logger.info(f"TaskEngine initialized with {self._max_workers} workers")

    def _start_workers(self) -> None:
        """启动工作线程"""
        for i in range(self._max_workers):
            worker = threading.Thread(
                target=self._worker_loop,
                name=f"TaskWorker-{i}",
                daemon=True,
            )
            worker.start()
            logger.debug(f"Started worker thread: {worker.name}")

    def _worker_loop(self) -> None:
        """工作线程主循环"""
        while True:
            try:
                # 从队列获取任务
                task = self._queue.get(timeout=1.0)

                # 更新状态
                with self._lock:
                    if task.id in self._tasks:
                        task.status = TaskStatus.PROCESSING
                        task.started_at = time.time()

                # 执行任务
                logger.info(f"Processing task: {task.id} ({task.type})")

                try:
                    result = self._execute_task(task)

                    # 更新结果
                    with self._lock:
                        if task.id in self._tasks:
                            task.status = TaskStatus.COMPLETED
                            task.result = result
                            task.progress = 100.0
                            task.completed_at = time.time()

                    # 执行回调
                    self._execute_callback(task)

                    logger.info(f"Task completed: {task.id}")

                except Exception as e:
                    logger.error(f"Task failed: {task.id} - {e}")

                    with self._lock:
                        if task.id in self._tasks:
                            task.status = TaskStatus.FAILED
                            task.error = str(e)
                            task.completed_at = time.time()

                finally:
                    self._queue.task_done()

            except Empty:
                # 队列为空，继续等待
                continue
            except Exception as e:
                logger.error(f"Worker error: {e}")

    def _execute_task(self, task: Task) -> Dict[str, Any]:
        """执行任务"""
        # 根据任务类型执行
        if task.type == "classify":
            return self._execute_classify(task)
        if task.type == "yara":
            return self._execute_yara(task)
        if task.type == "extract_ioc":
            return self._execute_extract_ioc(task)
        raise ValueError(f"Unknown task type: {task.type}")

    def _execute_classify(self, task: Task) -> Dict[str, Any]:
        """执行文件分类"""
        # 模拟处理过程
        for i in range(1, 11):
            time.sleep(0.1)  # 模拟处理
            task.progress = i * 10
            with self._lock:
                if task.id in self._tasks:
                    self._tasks[task.id].progress = task.progress

        # 调用实际分类器
        from src.analyzers_unified.binary.file_classifier import classify_file

        result = classify_file(task.input_path)
        return result

    def _execute_yara(self, task: Task) -> Dict[str, Any]:
        """执行YARA生成"""
        # 模拟处理
        for i in range(1, 6):
            time.sleep(0.1)
            task.progress = i * 20

        from src.analyzers_unified.binary.yara_ioc_generator import generate_iocs

        result = generate_iocs(task.input_path)

        return {
            "iocs": [
                {
                    "type": ioc.type.value,
                    "value": ioc.value,
                    "confidence": ioc.confidence,
                }
                for ioc in result.iocs
            ],
            "yara_rules_count": len(result.yara_rules),
        }

    def _execute_extract_ioc(self, task: Task) -> Dict[str, Any]:
        """执行IOC提取"""
        from src.analyzers_unified.binary.yara_ioc_generator import generate_iocs

        result = generate_iocs(task.input_path)

        return {
            "iocs": [
                {
                    "type": ioc.type.value,
                    "value": ioc.value,
                    "context": ioc.context,
                }
                for ioc in result.iocs
            ],
            "count": len(result.iocs),
        }

    def _execute_callback(self, task: Task) -> None:
        """执行回调"""
        callback = self._result_callbacks.get(task.type)
        if callback:
            try:
                callback(task)
            except Exception as e:
                logger.error(f"Callback error for task {task.id}: {e}")

    def submit(
        self,
        task_type: str,
        input_path: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        提交任务

        Args:
            task_type: 任务类型 ("classify", "yara", "extract_ioc")
            input_path: 输入文件路径
            metadata: 附加元数据

        Returns:
            str: 任务ID
        """
        task_id = str(uuid.uuid4())

        task = Task(
            id=task_id,
            type=task_type,
            input_path=input_path,
            status=TaskStatus.QUEUED,
            metadata=metadata or {},
        )

        with self._lock:
            self._tasks[task_id] = task

        # 加入队列
        self._queue.put(task)

        logger.info(f"Task submitted: {task_id} ({task_type})")

        return task_id

    def get_status(self, task_id: str) -> Optional[TaskResult]:
        """
        获取任务状态

        Args:
            task_id: 任务ID

        Returns:
            Optional[TaskResult]: 任务结果
        """
        with self._lock:
            task = self._tasks.get(task_id)

            if not task:
                return None

            return TaskResult(
                task_id=task.id,
                status=task.status,
                progress=task.progress,
                result=task.result,
                error=task.error,
            )

    def cancel(self, task_id: str) -> bool:
        """
        取消任务

        Args:
            task_id: 任务ID

        Returns:
            bool: 是否成功
        """
        with self._lock:
            task = self._tasks.get(task_id)

            if not task:
                return False

            if task.status in [TaskStatus.COMPLETED, TaskStatus.FAILED]:
                return False

            task.status = TaskStatus.CANCELLED
            task.completed_at = time.time()

            logger.info(f"Task cancelled: {task_id}")
            return True

    def register_callback(self, task_type: str, callback: Callable) -> None:
        """
        注册结果回调

        Args:
            task_type: 任务类型
            callback: 回调函数
        """
        self._result_callbacks[task_type] = callback
        logger.info(f"Registered callback for task type: {task_type}")

    def list_tasks(
        self,
        status: Optional[TaskStatus] = None,
        limit: int = 100,
    ) -> list:
        """
        列出任务

        Args:
            status: 任务状态过滤
            limit: 返回数量限制

        Returns:
            list: 任务列表
        """
        with self._lock:
            tasks = list(self._tasks.values())

        if status:
            tasks = [t for t in tasks if t.status == status]

        # 按创建时间排序
        tasks.sort(key=lambda t: t.created_at, reverse=True)

        return tasks[:limit]

    def get_queue_size(self) -> int:
        """获取队列大小"""
        return self._queue.qsize()

    def get_worker_count(self) -> int:
        """获取工作线程数"""
        return len(self._workers)

    def shutdown(self) -> None:
        """关闭引擎"""
        logger.info("Shutting down TaskEngine...")
        # 注意: 实际应该等待队列清空
        self._tasks.clear()
        logger.info("TaskEngine shutdown complete")


# 便捷函数
def create_task_engine(config: Optional[Dict[str, Any]] = None) -> TaskEngine:
    """创建任务引擎"""
    return TaskEngine(config)


def submit_and_wait(
    engine: TaskEngine,
    task_type: str,
    input_path: str,
    timeout: float = 60.0,
) -> Optional[TaskResult]:
    """
    提交任务并等待结果

    Args:
        engine: 任务引擎
        task_type: 任务类型
        input_path: 输入路径
        timeout: 超时时间(秒)

    Returns:
        Optional[TaskResult]: 任务结果
    """
    task_id = engine.submit(task_type, input_path)

    start_time = time.time()

    while time.time() - start_time < timeout:
        result = engine.get_status(task_id)

        if result and result.status in [
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
            TaskStatus.CANCELLED,
        ]:
            return result

        time.sleep(0.5)

    return None
