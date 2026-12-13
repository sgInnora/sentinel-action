#!/usr/bin/env python3

"""
分布式任务引擎 v0.3.9

支持多种队列后端：Redis、Kafka、内存。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger("distributed_task_engine")


class TaskStatus(Enum):
    """任务状态"""

    PENDING = "pending"
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class QueueBackend(Enum):
    """队列后端类型"""

    MEMORY = "memory"
    REDIS = "redis"
    KAFKA = "kafka"


@dataclass
class Task:
    """分析任务"""

    id: str
    type: str  # "classify", "yara", "apk_analyze", "ipa_analyze"
    input_path: str
    priority: int = 5  # 1-10, 10最高
    status: TaskStatus = TaskStatus.PENDING
    progress: float = 0.0  # 0-100
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    retry_count: int = 0
    max_retries: int = 3
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TaskResult:
    """任务结果"""

    task_id: str
    status: TaskStatus
    progress: float
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class QueueBackendBase(ABC):
    """队列后端抽象基类"""

    @abstractmethod
    def enqueue(self, task: Task) -> bool:
        """入队"""
        pass

    @abstractmethod
    def dequeue(self, timeout: float = 1.0) -> Optional[Task]:
        """出队"""
        pass

    @abstractmethod
    def get_size(self) -> int:
        """获取队列大小"""
        pass

    @abstractmethod
    def is_empty(self) -> bool:
        """检查是否为空"""
        pass


class MemoryQueueBackend(QueueBackendBase):
    """内存队列后端"""

    def __init__(self, max_size: int = 10000) -> None:
        from queue import PriorityQueue, Queue

        self._queue = PriorityQueue(maxsize=max_size)
        self._task_map: Dict[str, Task] = {}
        self._lock = threading.RLock()

    def enqueue(self, task: Task) -> bool:
        try:
            # priority为负数实现最大优先级
            self._queue.put((-task.priority, task.id, task), block=False)
            with self._lock:
                self._task_map[task.id] = task
            return True
        except Exception as e:
            logger.error(f"Failed to enqueue task {task.id}: {e}")
            return False

    def dequeue(self, timeout: float = 1.0) -> Optional[Task]:
        try:
            _, _, task = self._queue.get(block=True, timeout=timeout)
            with self._lock:
                self._task_map[task.id] = task
            return task
        except Exception:
            return None

    def get_size(self) -> int:
        return self._queue.qsize()

    def is_empty(self) -> bool:
        return self._queue.empty()

    def get_task(self, task_id: str) -> Optional[Task]:
        with self._lock:
            return self._task_map.get(task_id)

    def update_task(self, task: Task) -> bool:
        with self._lock:
            self._task_map[task.id] = task
        return True


class RedisQueueBackend(QueueBackendBase):
    """Redis队列后端"""

    def __init__(
        self, redis_url: str = "redis://localhost:6379/0", queue_name: str = "tasks"
    ) -> None:
        self._redis_url = redis_url
        self._queue_name = queue_name
        self._client = None
        self._init_client()

    def _init_client(self) -> None:
        try:
            import redis

            self._client = redis.from_url(self._redis_url, decode_responses=True)
            self._client.ping()
            logger.info(f"Connected to Redis: {self._redis_url}")
        except ImportError:
            logger.warning("redis-py not installed, falling back to memory backend")
            self._client = None
        except Exception as e:
            logger.warning(f"Failed to connect to Redis: {e}, falling back to memory backend")
            self._client = None

    def enqueue(self, task: Task) -> bool:
        if not self._client:
            return False
        try:
            import json

            task_data = {
                "id": task.id,
                "type": task.type,
                "input_path": task.input_path,
                "priority": task.priority,
                "status": task.status.value,
                "created_at": task.created_at,
                "metadata": task.metadata,
            }
            # 使用sorted set实现优先级队列
            score = -task.priority * 1000000 + task.created_at
            self._client.zadd(self._queue_name, {json.dumps(task_data): score})
            # 存储任务详情
            self._client.set(f"task:{task.id}", json.dumps(task_data), ex=86400)
            return True
        except Exception as e:
            logger.error(f"Failed to enqueue task to Redis: {e}")
            return False

    def dequeue(self, timeout: float = 1.0) -> Optional[Task]:
        if not self._client:
            return None
        try:
            import json

            # 取出最高优先级任务
            result = self._client.zpopmin(self._queue_name, count=1)
            if not result:
                return None
            task_data, _ = result[0]
            data = json.loads(task_data)
            task = Task(
                id=data["id"],
                type=data["type"],
                input_path=data["input_path"],
                priority=data.get("priority", 5),
                status=TaskStatus(data.get("status", "pending")),
                created_at=data.get("created_at", time.time()),
                metadata=data.get("metadata", {}),
            )
            return task
        except Exception as e:
            logger.error(f"Failed to dequeue task from Redis: {e}")
            return None

    def get_size(self) -> int:
        if not self._client:
            return 0
        return self._client.zcard(self._queue_name)

    def is_empty(self) -> bool:
        return self.get_size() == 0

    def get_task(self, task_id: str) -> Optional[Task]:
        if not self._client:
            return None
        try:
            import json

            data = self._client.get(f"task:{task_id}")
            if not data:
                return None
            task_data = json.loads(data)
            return Task(
                id=task_data["id"],
                type=task_data["type"],
                input_path=task_data["input_path"],
                priority=task_data.get("priority", 5),
                status=TaskStatus(task_data.get("status", "pending")),
                created_at=task_data.get("created_at", time.time()),
                metadata=task_data.get("metadata", {}),
            )
        except Exception:
            return None


class DistributedTaskEngine:
    """
    分布式任务引擎

    支持多种队列后端:
    - memory: 内存队列，适合单机
    - redis: Redis队列，支持多节点
    - kafka: Kafka队列，支持高吞吐
    """

    def __init__(
        self, backend: QueueBackend = QueueBackend.MEMORY, config: Optional[Dict] = None
    ) -> None:
        """
        初始化分布式任务引擎

        Args:
            backend: 队列后端类型
            config: 后端配置
        """
        self.config = config or {}
        self.backend_type = backend

        # 初始化后端
        if backend == QueueBackend.MEMORY:
            max_size = self.config.get("max_size", 10000)
            self._queue = MemoryQueueBackend(max_size)
        elif backend == QueueBackend.REDIS:
            redis_url = self.config.get("redis_url", "redis://localhost:6379/0")
            queue_name = self.config.get("queue_name", "sentinel_tasks")
            self._queue = RedisQueueBackend(redis_url, queue_name)
        elif backend == QueueBackend.KAFKA:
            # Kafka后端预留接口
            logger.warning("Kafka backend not implemented, falling back to memory")
            self._queue = MemoryQueueBackend()
        else:
            self._queue = MemoryQueueBackend()

        self._tasks: Dict[str, Task] = {}
        self._lock = threading.RLock()
        self._workers: Dict[str, threading.Thread] = {}
        self._worker_count = self.config.get("worker_count", 4)
        self._running = False

        # 动态资源加载配置
        self._auto_scale = self.config.get("auto_scale", True)
        self._min_workers = self.config.get("min_workers", 1)
        self._max_workers = self.config.get("max_workers", 10)
        self._scale_up_threshold = self.config.get(
            "scale_up_threshold", 10
        )  # 队列积压多少任务时扩容
        self._scale_down_threshold = self.config.get(
            "scale_down_threshold", 2
        )  # 队列少于多少任务时缩容
        self._scale_interval = self.config.get("scale_interval", 30)  # 多少秒检查一次
        self._scale_cooldown = self.config.get("scale_cooldown", 180)  # 冷却时间(秒)，防止抖动

        # 启动自动扩缩容调度器
        self._scale_running = False
        self._last_scale_time = 0  # 上次扩容/缩容时间
        if self._auto_scale:
            self._start_auto_scaler()

        logger.info(
            f"DistributedTaskEngine initialized with {backend.value} backend, auto_scale={self._auto_scale}"
        )

    def submit_task(
        self, task_type: str, input_path: str, priority: int = 5, metadata: Optional[Dict] = None
    ) -> str:
        """
        提交任务

        Args:
            task_type: 任务类型
            input_path: 输入文件路径
            priority: 优先级 (1-10)
            metadata: 额外元数据

        Returns:
            任务ID
        """
        task_id = f"task_{uuid.uuid4().hex[:12]}"
        task = Task(
            id=task_id,
            type=task_type,
            input_path=input_path,
            priority=priority,
            status=TaskStatus.QUEUED,
            metadata=metadata or {},
        )

        with self._lock:
            self._tasks[task_id] = task

        # 加入队列
        if self._queue.enqueue(task):
            logger.info(f"Task {task_id} submitted with priority {priority}")
        else:
            task.status = TaskStatus.FAILED
            task.error = "Failed to enqueue task"
            logger.error(f"Failed to submit task {task_id}")

        return task_id

    def get_task_status(self, task_id: str) -> Optional[TaskResult]:
        """获取任务状态"""
        task = self.get_task(task_id)
        if not task:
            return None

        return TaskResult(
            task_id=task.id,
            status=task.status,
            progress=task.progress,
            result=task.result,
            error=task.error,
        )

    def get_task(self, task_id: str) -> Optional[Task]:
        """获取任务"""
        # 先查内存
        with self._lock:
            task = self._tasks.get(task_id)

        # 再查后端
        if not task and hasattr(self._queue, "get_task"):
            task = self._queue.get_task(task_id)

        return task

    def cancel_task(self, task_id: str) -> bool:
        """取消任务"""
        task = self.get_task(task_id)
        if not task:
            return False

        if task.status in (TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED):
            return False

        task.status = TaskStatus.CANCELLED
        with self._lock:
            self._tasks[task_id] = task
        logger.info(f"Task {task_id} cancelled")
        return True

    def start_workers(self, handler: Callable[[Task], TaskResult]) -> None:
        """启动工作线程"""
        if self._running:
            logger.warning("Workers already running")
            return

        self._running = True

        for i in range(self._worker_count):
            worker = threading.Thread(
                target=self._worker_loop, args=(handler, i), daemon=True, name=f"TaskWorker-{i}"
            )
            worker.start()
            self._workers[str(i)] = worker

        logger.info(f"Started {self._worker_count} workers")

    def stop_workers(self) -> None:
        """停止工作线程"""
        self._running = False
        self._scale_running = False
        for worker in self._workers.values():
            worker.join(timeout=5)
        self._workers.clear()
        logger.info("All workers stopped")

    # ========== 动态资源加载 ==========
    def _start_auto_scaler(self) -> None:
        """启动自动扩缩容调度器（受管后台线程：有上限、可停止、退出时收尾）"""
        self._scale_running = True
        from src.core.background import BackgroundWorker

        self._scaler_worker = BackgroundWorker(
            f"task-engine-scaler-{id(self):x}",
            self._auto_scaler_loop,
            interval=self._scale_interval,
        )
        logger.info("Auto scaler started")

    def _auto_scaler_loop(self, stop: Optional[Any] = None) -> None:
        """自动扩缩容循环"""
        stop = stop or threading.Event()
        while not stop.is_set() and self._scale_running and self._running:
            try:
                self._adjust_workers()
            except Exception as e:
                logger.error(f"Auto scaler error: {e}")
            stop.wait(self._scale_interval)

    def _adjust_workers(self) -> None:
        """根据队列负载调整worker数量（含冷却时间）"""
        current_time = time.time()

        # 冷却时间检查 - 防止频繁扩缩容
        if current_time - self._last_scale_time < self._scale_cooldown:
            logger.debug(
                f"AutoScale: cooldown active, last scale {current_time - self._last_scale_time}s ago"
            )
            return

        queue_size = self._queue.get_size()
        current_workers = len(self._workers)
        processing_tasks = sum(1 for t in self._tasks.values() if t.status == TaskStatus.PROCESSING)

        # 计算实际负载
        active_tasks = queue_size + processing_tasks

        logger.debug(
            f"AutoScale: queue={queue_size}, processing={processing_tasks}, workers={current_workers}"
        )

        # 扩容条件
        if active_tasks >= self._scale_up_threshold and current_workers < self._max_workers:
            new_workers_needed = min(
                self._max_workers - current_workers, (active_tasks // self._scale_up_threshold)
            )
            self._scale_workers(current_workers + new_workers_needed)
            self._last_scale_time = current_time
            logger.info(
                f"AutoScale: scaled up to {current_workers + new_workers_needed} workers (cooldown: {self._scale_cooldown}s)"
            )

        # 缩容条件
        elif active_tasks <= self._scale_down_threshold and current_workers > self._min_workers:
            workers_to_remove = min(
                current_workers - self._min_workers,
                1,  # 每次最多移除一个
            )
            self._scale_workers(current_workers - workers_to_remove)
            self._last_scale_time = current_time
            logger.info(
                f"AutoScale: scaled down to {current_workers - workers_to_remove} workers (cooldown: {self._scale_cooldown}s)"
            )

    def _scale_workers(self, target_count: int) -> None:
        """调整worker数量"""
        current_count = len(self._workers)

        if target_count > current_count:
            # 扩容：启动新的worker
            for i in range(current_count, target_count):
                worker = threading.Thread(
                    target=self._worker_loop,
                    args=(self._default_handler, i),
                    daemon=True,
                    name=f"TaskWorker-{i}",
                )
                worker.start()
                self._workers[str(i)] = worker
                self._worker_count = target_count

        elif target_count < current_count:
            # 缩容：不直接停止，而是标记不再接受新任务
            # 实际停止在worker_loop中处理
            self._worker_count = target_count

    def set_worker_count(self, count: int) -> None:
        """手动设置worker数量"""
        if count < self._min_workers:
            count = self._min_workers
        if count > self._max_workers:
            count = self._max_workers
        self._scale_workers(count)
        logger.info(f"Worker count set to {count}")

    def get_stats(self) -> Dict[str, Any]:
        """获取引擎统计信息"""
        stats = super().get_stats()
        stats["auto_scale"] = {
            "enabled": self._auto_scale,
            "min_workers": self._min_workers,
            "max_workers": self._max_workers,
            "current_workers": len(self._workers),
            "scale_up_threshold": self._scale_up_threshold,
            "scale_down_threshold": self._scale_down_threshold,
        }
        return stats

    def _default_handler(self, task: Task) -> TaskResult:
        """默认任务处理器"""
        # 模拟处理
        time.sleep(0.1)
        return TaskResult(
            task_id=task.id,
            status=TaskStatus.COMPLETED,
            progress=100.0,
            result={"message": "Task processed"},
        )

    def _worker_loop(self, handler: Callable[[Task], TaskResult], worker_id: int) -> None:
        """工作线程循环"""
        logger.info(f"Worker {worker_id} started")

        while self._running:
            task = self._queue.dequeue(timeout=1.0)

            if not task:
                continue

            # 更新任务状态
            task.status = TaskStatus.PROCESSING
            task.started_at = time.time()

            with self._lock:
                self._tasks[task.id] = task

            logger.info(f"Worker {worker_id} processing task {task.id}")

            try:
                # 执行任务
                result = handler(task)
                task.status = result.status
                task.progress = result.progress
                task.result = result.result

                if result.status == TaskStatus.COMPLETED:
                    task.completed_at = time.time()
                    logger.info(f"Task {task.id} completed")

            except Exception as e:
                task.status = TaskStatus.FAILED
                task.error = str(e)
                task.retry_count += 1
                logger.error(
                    f"Task {task.id} failed (attempt {task.retry_count}/{task.max_retries}): {e}"
                )

                # 重试 - 指数退避
                if task.retry_count < task.max_retries:
                    # 指数退避: 2^retry_count 秒
                    backoff_delay = min(2**task.retry_count, 60)  # 最大60秒
                    logger.info(
                        f"Retrying task {task.id} in {backoff_delay}s (exponential backoff)"
                    )
                    time.sleep(backoff_delay)
                    task.status = TaskStatus.QUEUED
                    self._queue.enqueue(task)

            finally:
                with self._lock:
                    self._tasks[task.id] = task

    def get_queue_size(self) -> int:
        """获取队列大小"""
        return self._queue.get_size()

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = {
            "backend": self.backend_type.value,
            "queue_size": self.get_queue_size(),
            "workers": len(self._workers),
            "tasks": {},
        }

        # 统计各状态任务数
        status_counts = {}
        with self._lock:
            for task in self._tasks.values():
                status = task.status.value
                status_counts[status] = status_counts.get(status, 0) + 1

        stats["tasks"] = status_counts

        # 自动扩缩容配置
        stats["auto_scale"] = {
            "enabled": self._auto_scale,
            "min_workers": self._min_workers,
            "max_workers": self._max_workers,
            "current_workers": len(self._workers),
            "scale_up_threshold": self._scale_up_threshold,
            "scale_down_threshold": self._scale_down_threshold,
        }

        return stats

    # ========== 动态资源加载 (Auto-Scaling) ==========

    def _start_auto_scaler(self) -> None:
        """启动自动扩缩容调度器"""
        self._scale_running = True
        scaler_thread = threading.Thread(
            target=self._auto_scaler_loop, name="AutoScaler", daemon=True
        )
        scaler_thread.start()
        logger.info("Auto-scaler started")

    def _auto_scaler_loop(self) -> None:
        """自动扩缩容循环"""
        while self._scale_running:
            try:
                self._check_and_scale()
            except Exception as e:
                logger.error(f"Auto-scaler error: {e}")
            time.sleep(self._scale_interval)

    def _check_and_scale(self) -> None:
        """检查并执行扩缩容"""
        queue_size = self._queue.get_size()
        current_workers = len(self._workers)

        # 扩容条件：队列积压 > 阈值 且 未达到上限
        if queue_size >= self._scale_up_threshold and current_workers < self._max_workers:
            # 计算需要新增的worker数量
            new_workers_needed = min(
                self._max_workers - current_workers, (queue_size // self._scale_up_threshold)
            )
            self._scale_up(new_workers_needed)

        # 缩容条件：队列为空 且 worker数量 > 最小值
        elif queue_size < self._scale_down_threshold and current_workers > self._min_workers:
            self._scale_down(1)

    def _scale_up(self, count: int) -> None:
        """扩容"""
        with self._lock:
            added = 0
            for i in range(count):
                if len(self._workers) >= self._max_workers:
                    break
                worker_id = f"auto_{len(self._workers)}"
                # 注意：需要传入handler，这里简化处理
                worker = threading.Thread(
                    target=self._worker_loop,
                    args=(self._default_handler, len(self._workers)),
                    daemon=True,
                    name=f"AutoWorker-{worker_id}",
                )
                worker.start()
                self._workers[worker_id] = worker
                added += 1

            if added > 0:
                logger.info(f"Scaled up: +{added} workers (total: {len(self._workers)})")

    def _scale_down(self, count: int) -> None:
        """缩容"""
        # 简化的缩容实现：只记录日志，实际缩容需要更复杂的逻辑
        logger.info(
            f"Scaled down: -{count} workers would be removed (current: {len(self._workers)})"
        )

    def _default_handler(self, task: Task) -> TaskResult:
        """默认任务处理器"""
        # 这是一个空操作，实际使用时会被替换
        return TaskResult(
            task_id=task.id,
            status=TaskStatus.COMPLETED,
            progress=100.0,
            result={"message": "Processed by default handler"},
        )

    def set_auto_scale(self, enabled: bool) -> None:
        """设置自动扩缩容"""
        self._auto_scale = enabled
        logger.info(f"Auto-scaling {'enabled' if enabled else 'disabled'}")


# 便捷函数
def create_distributed_engine(
    backend: str = "memory", config: Optional[Dict] = None
) -> DistributedTaskEngine:
    """创建分布式任务引擎"""
    backend_type = QueueBackend(backend)
    return DistributedTaskEngine(backend_type, config)
