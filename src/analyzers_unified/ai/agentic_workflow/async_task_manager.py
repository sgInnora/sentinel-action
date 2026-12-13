"""
异步API任务系统 (Phase 22.2)
==============================

FastAPI集成的异步分析任务管理器。

核心能力:
- 任务状态机: submitted → queued → running → completed/failed/cancelled
- 多租户隔离: 租户级队列和配额管理
- Webhook回调: 任务状态变更通知 + 指数退避重试
- WebSocket推送: 实时任务进度推送
- ConcurrentToolNode集成: 复用现有工具执行基础设施

用法:
    from .async_task_manager import AsyncTaskManager, TaskStatus
    manager = AsyncTaskManager()
    task_id = await manager.submit_task(payload, tenant_id="tenant_001")
    status = manager.get_status(task_id)

5-LLM CIC共识 (Phase 22 Round 1-2):
  - 全部5/5 LLM同意: AsyncTaskManager + TaskQueue + WebhookNotifier + WebSocketBroker
  - Architect: Celery替代方案 → 改用asyncio+Redis(更轻量)
  - Critic: 多租户配额+Redis事务
  - MiniMax: 状态机+通知去重
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================
# Enums & Data Classes
# ============================================================


class TaskStatus(StrEnum):
    """任务状态"""

    SUBMITTED = "submitted"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


# 合法状态转换
_TASK_TRANSITIONS: Dict[str, Set[str]] = {
    "submitted": {"queued", "cancelled"},
    "queued": {"running", "cancelled"},
    "running": {"completed", "failed", "cancelled"},
    "completed": set(),
    "failed": set(),
    "cancelled": set(),
}


class TaskType(StrEnum):
    """任务类型"""

    ANALYSIS = "analysis"
    SCAN = "scan"
    REPORT = "report"
    PENTEST = "pentest"


class TaskPriority(StrEnum):
    """任务优先级"""

    CRITICAL = "critical"
    HIGH = "high"
    NORMAL = "normal"
    LOW = "low"


_PRIORITY_ORDER = {
    TaskPriority.CRITICAL: 0,
    TaskPriority.HIGH: 1,
    TaskPriority.NORMAL: 2,
    TaskPriority.LOW: 3,
}


@dataclass
class Task:
    """任务实体"""

    task_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    tenant_id: str = ""
    task_type: TaskType = TaskType.ANALYSIS
    priority: TaskPriority = TaskPriority.NORMAL
    status: TaskStatus = TaskStatus.SUBMITTED
    payload: Dict[str, Any] = field(default_factory=dict)
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    progress: float = 0.0  # 0.0 - 1.0
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    webhook_url: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def duration(self) -> float:
        if self.started_at is None:
            return 0.0
        end = self.completed_at or time.time()
        return end - self.started_at

    @property
    def is_terminal(self) -> bool:
        return self.status in (TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED)

    def transition_to(self, new_status: TaskStatus) -> bool:
        """状态转换（强制校验合法性）"""
        allowed = _TASK_TRANSITIONS.get(self.status.value, set())
        if new_status.value not in allowed:
            logger.warning(
                "Invalid transition: %s → %s for task %s",
                self.status.value,
                new_status.value,
                self.task_id,
            )
            return False
        self.status = new_status
        if new_status == TaskStatus.RUNNING:
            self.started_at = time.time()
        elif new_status in (TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED):
            self.completed_at = time.time()
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "tenant_id": self.tenant_id,
            "task_type": self.task_type.value,
            "priority": self.priority.value,
            "status": self.status.value,
            "progress": round(self.progress, 2),
            "duration": round(self.duration, 2),
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "has_result": self.result is not None,
        }


@dataclass
class TenantQuota:
    """租户配额"""

    tenant_id: str = ""
    max_concurrent: int = 5
    max_queue_size: int = 50
    current_running: int = 0
    current_queued: int = 0

    @property
    def can_submit(self) -> bool:
        return self.current_queued < self.max_queue_size

    @property
    def can_run(self) -> bool:
        return self.current_running < self.max_concurrent

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "max_concurrent": self.max_concurrent,
            "max_queue_size": self.max_queue_size,
            "current_running": self.current_running,
            "current_queued": self.current_queued,
            "can_submit": self.can_submit,
            "can_run": self.can_run,
        }


# ============================================================
# Task Queue — 多租户优先级队列
# ============================================================


class TaskQueue:
    """多租户优先级任务队列

    基于内存实现（可替换为Redis）。
    每个租户独立队列，按优先级排序。
    """

    def __init__(self, max_size_per_tenant: int = 50) -> None:
        self._queues: Dict[str, List[Task]] = {}  # tenant_id → sorted tasks
        self._max_size = max_size_per_tenant

    def enqueue(self, task: Task) -> bool:
        """入队（按优先级插入）"""
        tenant_id = task.tenant_id or "__default__"
        queue = self._queues.setdefault(tenant_id, [])

        if len(queue) >= self._max_size:
            logger.warning("Queue full for tenant %s", tenant_id)
            return False

        # 按优先级排序插入
        priority_val = _PRIORITY_ORDER.get(task.priority, 2)
        insert_idx = len(queue)
        for i, existing in enumerate(queue):
            existing_priority = _PRIORITY_ORDER.get(existing.priority, 2)
            if priority_val < existing_priority:
                insert_idx = i
                break
        queue.insert(insert_idx, task)

        task.transition_to(TaskStatus.QUEUED)
        return True

    def dequeue(self, tenant_id: str = "__default__") -> Optional[Task]:
        """出队（取优先级最高的任务）"""
        queue = self._queues.get(tenant_id, [])
        if not queue:
            return None
        return queue.pop(0)

    def peek(self, tenant_id: str = "__default__") -> Optional[Task]:
        """查看队首任务"""
        queue = self._queues.get(tenant_id, [])
        return queue[0] if queue else None

    def remove(self, task_id: str) -> Optional[Task]:
        """从队列中移除指定任务"""
        for tenant_id, queue in self._queues.items():
            for i, task in enumerate(queue):
                if task.task_id == task_id:
                    return queue.pop(i)
        return None

    def get_queue_size(self, tenant_id: str = "__default__") -> int:
        return len(self._queues.get(tenant_id, []))

    def get_all_tenant_ids(self) -> List[str]:
        return list(self._queues.keys())

    @property
    def total_size(self) -> int:
        return sum(len(q) for q in self._queues.values())

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "total_size": self.total_size,
            "tenants": {tid: len(q) for tid, q in self._queues.items()},
        }


# ============================================================
# Webhook Notifier
# ============================================================


@dataclass
class WebhookEvent:
    """Webhook事件"""

    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    task_id: str = ""
    status: str = ""
    url: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    retries: int = 0
    max_retries: int = 3
    created_at: float = field(default_factory=time.time)
    delivered: bool = False
    error: Optional[str] = None


class WebhookNotifier:
    """Webhook通知器

    任务状态变更时发送HTTP回调。
    支持指数退避重试（最多3次）。
    """

    def __init__(self, max_retries: int = 3) -> None:
        self._max_retries = max_retries
        self._events: List[WebhookEvent] = []
        self._dedup: Set[str] = set()  # task_id:status 去重
        self._http_client: Optional[Any] = None  # httpx.AsyncClient (lazy)

    async def notify(
        self,
        task: Task,
        status: TaskStatus,
    ) -> bool:
        """发送Webhook通知"""
        if not task.webhook_url:
            return False

        # 去重检查
        dedup_key = f"{task.task_id}:{status.value}"
        if dedup_key in self._dedup:
            return True
        self._dedup.add(dedup_key)

        event = WebhookEvent(
            task_id=task.task_id,
            status=status.value,
            url=task.webhook_url,
            payload={
                "task_id": task.task_id,
                "status": status.value,
                "progress": task.progress,
                "timestamp": time.time(),
            },
            max_retries=self._max_retries,
        )
        self._events.append(event)

        return await self._deliver(event)

    async def _deliver(self, event: WebhookEvent) -> bool:
        """递送Webhook（含重试）"""
        while event.retries <= event.max_retries:
            try:
                success = await self._send_http(event.url, event.payload)
                if success:
                    event.delivered = True
                    return True
            except Exception as exc:
                event.error = str(exc)

            event.retries += 1
            if event.retries <= event.max_retries:
                # 指数退避
                await asyncio.sleep(0.1 * (2 ** (event.retries - 1)))

        logger.warning(
            "Webhook delivery failed after %d retries for task %s",
            event.max_retries,
            event.task_id,
        )
        return False

    async def _send_http(self, url: str, payload: Dict[str, Any]) -> bool:
        """发送HTTP POST（可mock）"""
        try:
            import httpx

            if self._http_client is None:
                self._http_client = httpx.AsyncClient(timeout=10.0)
            resp = await self._http_client.post(url, json=payload)
            return 200 <= resp.status_code < 300
        except ImportError:
            logger.debug("httpx not available, webhook skipped")
            return False
        except Exception as exc:
            raise exc

    async def retry_failed(self) -> int:
        """重试所有失败的Webhook"""
        retried = 0
        for event in self._events:
            if not event.delivered and event.retries <= event.max_retries:
                if await self._deliver(event):
                    retried += 1
        return retried

    @property
    def stats(self) -> Dict[str, Any]:
        total = len(self._events)
        delivered = sum(1 for e in self._events if e.delivered)
        failed = sum(1 for e in self._events if not e.delivered and e.retries > e.max_retries)
        return {
            "total_events": total,
            "delivered": delivered,
            "failed": failed,
            "pending": total - delivered - failed,
        }


# ============================================================
# WebSocket Broker
# ============================================================


class WebSocketBroker:
    """WebSocket推送管理器

    管理WebSocket连接，按租户推送任务状态变更。
    """

    def __init__(self) -> None:
        self._connections: Dict[str, List[Any]] = {}  # tenant_id → [WebSocket]
        self._message_log: List[Dict[str, Any]] = []

    def add_connection(self, tenant_id: str, ws: Any) -> None:
        """注册WebSocket连接"""
        conns = self._connections.setdefault(tenant_id, [])
        conns.append(ws)

    def remove_connection(self, tenant_id: str, ws: Any) -> None:
        """移除WebSocket连接"""
        conns = self._connections.get(tenant_id, [])
        if ws in conns:
            conns.remove(ws)

    async def broadcast(self, tenant_id: str, message: Dict[str, Any]) -> int:
        """向租户所有连接广播消息"""
        conns = self._connections.get(tenant_id, [])
        sent = 0
        stale: List[Any] = []

        for ws in conns:
            try:
                if hasattr(ws, "send_json"):
                    await ws.send_json(message)
                elif hasattr(ws, "send"):
                    await ws.send(json.dumps(message))
                sent += 1
            except Exception:
                stale.append(ws)

        # 清理断开的连接
        for ws in stale:
            self.remove_connection(tenant_id, ws)

        self._message_log.append(
            {
                "tenant_id": tenant_id,
                "message": message,
                "sent": sent,
                "timestamp": time.time(),
            }
        )
        return sent

    async def send_task_update(self, task: Task) -> int:
        """发送任务状态更新"""
        return await self.broadcast(
            task.tenant_id or "__default__",
            {
                "type": "task_update",
                "task_id": task.task_id,
                "status": task.status.value,
                "progress": task.progress,
                "timestamp": time.time(),
            },
        )

    def get_connection_count(self, tenant_id: str = "__default__") -> int:
        return len(self._connections.get(tenant_id, []))

    @property
    def total_connections(self) -> int:
        return sum(len(conns) for conns in self._connections.values())

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "total_connections": self.total_connections,
            "tenants": {tid: len(conns) for tid, conns in self._connections.items()},
            "messages_sent": len(self._message_log),
        }


# ============================================================
# Tenant Registry
# ============================================================


class TenantRegistry:
    """租户注册表 — 管理配额和权限"""

    def __init__(
        self,
        default_max_concurrent: int = 5,
        default_max_queue: int = 50,
    ):
        self._quotas: Dict[str, TenantQuota] = {}
        self._default_concurrent = default_max_concurrent
        self._default_queue = default_max_queue

    def get_quota(self, tenant_id: str) -> TenantQuota:
        """获取租户配额（不存在则创建默认）"""
        if tenant_id not in self._quotas:
            self._quotas[tenant_id] = TenantQuota(
                tenant_id=tenant_id,
                max_concurrent=self._default_concurrent,
                max_queue_size=self._default_queue,
            )
        return self._quotas[tenant_id]

    def set_quota(
        self,
        tenant_id: str,
        max_concurrent: Optional[int] = None,
        max_queue_size: Optional[int] = None,
    ) -> TenantQuota:
        """设置租户配额"""
        quota = self.get_quota(tenant_id)
        if max_concurrent is not None:
            quota.max_concurrent = max_concurrent
        if max_queue_size is not None:
            quota.max_queue_size = max_queue_size
        return quota

    def increment_running(self, tenant_id: str) -> None:
        quota = self.get_quota(tenant_id)
        quota.current_running += 1

    def decrement_running(self, tenant_id: str) -> None:
        quota = self.get_quota(tenant_id)
        quota.current_running = max(0, quota.current_running - 1)

    def increment_queued(self, tenant_id: str) -> None:
        quota = self.get_quota(tenant_id)
        quota.current_queued += 1

    def decrement_queued(self, tenant_id: str) -> None:
        quota = self.get_quota(tenant_id)
        quota.current_queued = max(0, quota.current_queued - 1)

    def validate_submission(self, tenant_id: str) -> bool:
        """验证租户是否可以提交新任务"""
        return self.get_quota(tenant_id).can_submit

    def list_tenants(self) -> List[str]:
        return list(self._quotas.keys())


# ============================================================
# Async Task Manager — 核心管理器
# ============================================================


class AsyncTaskManager:
    """异步任务管理器

    管理分析任务的完整生命周期:
    1. 提交(submit) → 入队(enqueue) → 执行(run) → 完成/失败
    2. Webhook/WebSocket通知
    3. 多租户配额限制
    """

    def __init__(
        self,
        task_queue: Optional[TaskQueue] = None,
        webhook: Optional[WebhookNotifier] = None,
        ws_broker: Optional[WebSocketBroker] = None,
        tenant_registry: Optional[TenantRegistry] = None,
        executor: Optional[Callable] = None,
        max_workers: int = 4,
    ):
        self._queue = task_queue or TaskQueue()
        self._webhook = webhook or WebhookNotifier()
        self._ws = ws_broker or WebSocketBroker()
        self._tenants = tenant_registry or TenantRegistry()
        self._executor = executor  # 自定义执行函数
        self._tasks: Dict[str, Task] = {}  # task_id → Task
        self._semaphore = asyncio.Semaphore(max_workers)
        self._worker_tasks: Dict[str, asyncio.Task] = {}

    async def submit_task(
        self,
        payload: Dict[str, Any],
        tenant_id: str = "__default__",
        task_type: TaskType = TaskType.ANALYSIS,
        priority: TaskPriority = TaskPriority.NORMAL,
        webhook_url: Optional[str] = None,
    ) -> str:
        """提交新任务

        Returns: task_id
        Raises: ValueError if quota exceeded
        """
        # 配额检查
        if not self._tenants.validate_submission(tenant_id):
            raise ValueError(f"Queue quota exceeded for tenant {tenant_id}")

        task = Task(
            tenant_id=tenant_id,
            task_type=task_type,
            priority=priority,
            payload=payload,
            webhook_url=webhook_url,
        )
        self._tasks[task.task_id] = task

        # 入队
        if not self._queue.enqueue(task):
            raise ValueError(f"Failed to enqueue task for tenant {tenant_id}")

        self._tenants.increment_queued(tenant_id)

        # 通知
        await self._notify_status_change(task)

        # 尝试启动worker
        await self._try_schedule(tenant_id)

        return task.task_id

    def get_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """获取任务状态"""
        task = self._tasks.get(task_id)
        if task is None:
            return None
        return task.to_dict()

    def get_result(self, task_id: str) -> Optional[Dict[str, Any]]:
        """获取任务结果"""
        task = self._tasks.get(task_id)
        if task is None:
            return None
        return task.result

    async def cancel_task(self, task_id: str) -> bool:
        """取消任务"""
        task = self._tasks.get(task_id)
        if task is None:
            return False

        if task.is_terminal:
            return False

        # 从队列移除
        self._queue.remove(task_id)

        if task.status == TaskStatus.QUEUED:
            self._tenants.decrement_queued(task.tenant_id)

        if task.status == TaskStatus.RUNNING:
            # 取消正在执行的asyncio.Task
            worker = self._worker_tasks.get(task_id)
            if worker and not worker.done():
                worker.cancel()
            self._tenants.decrement_running(task.tenant_id)

        task.transition_to(TaskStatus.CANCELLED)
        await self._notify_status_change(task)
        return True

    def list_tasks(
        self,
        tenant_id: Optional[str] = None,
        status: Optional[TaskStatus] = None,
    ) -> List[Dict[str, Any]]:
        """列出任务"""
        tasks = self._tasks.values()
        if tenant_id:
            tasks = [t for t in tasks if t.tenant_id == tenant_id]
        if status:
            tasks = [t for t in tasks if t.status == status]
        return [t.to_dict() for t in tasks]

    async def update_progress(self, task_id: str, progress: float) -> bool:
        """更新任务进度"""
        task = self._tasks.get(task_id)
        if task is None or task.status != TaskStatus.RUNNING:
            return False
        task.progress = min(max(progress, 0.0), 1.0)
        await self._ws.send_task_update(task)
        return True

    async def _try_schedule(self, tenant_id: str) -> None:
        """尝试调度队列中的任务"""
        quota = self._tenants.get_quota(tenant_id)
        if not quota.can_run:
            return

        task = self._queue.dequeue(tenant_id)
        if task is None:
            return

        self._tenants.decrement_queued(tenant_id)
        self._tenants.increment_running(tenant_id)

        # 启动worker
        worker = asyncio.ensure_future(self._execute_task(task))
        self._worker_tasks[task.task_id] = worker

    async def _execute_task(self, task: Task) -> None:
        """执行单个任务"""
        async with self._semaphore:
            task.transition_to(TaskStatus.RUNNING)
            await self._notify_status_change(task)

            try:
                if self._executor:
                    result = await self._executor(task.payload)
                else:
                    result = await self._default_executor(task.payload)

                task.result = result
                task.progress = 1.0
                task.transition_to(TaskStatus.COMPLETED)

            except asyncio.CancelledError:
                task.transition_to(TaskStatus.CANCELLED)

            except Exception as exc:
                task.error = str(exc)
                task.transition_to(TaskStatus.FAILED)
                logger.error("Task %s failed: %s", task.task_id, exc)

            finally:
                self._tenants.decrement_running(task.tenant_id)
                self._worker_tasks.pop(task.task_id, None)
                await self._notify_status_change(task)

                # 调度下一个任务
                await self._try_schedule(task.tenant_id)

    async def _default_executor(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """默认执行器（测试用）"""
        await asyncio.sleep(0.01)  # 模拟处理
        return {"status": "completed", "payload_keys": list(payload.keys())}

    async def _notify_status_change(self, task: Task) -> None:
        """通知状态变更"""
        # Webhook
        try:
            await self._webhook.notify(task, task.status)
        except Exception as exc:
            logger.debug("Webhook notify failed: %s", exc)

        # WebSocket
        try:
            await self._ws.send_task_update(task)
        except Exception as exc:
            logger.debug("WebSocket notify failed: %s", exc)

    @property
    def stats(self) -> Dict[str, Any]:
        total = len(self._tasks)
        by_status: Dict[str, int] = {}
        for task in self._tasks.values():
            by_status[task.status.value] = by_status.get(task.status.value, 0) + 1

        return {
            "total_tasks": total,
            "by_status": by_status,
            "queue": self._queue.stats,
            "webhook": self._webhook.stats,
            "websocket": self._ws.stats,
        }


# ============================================================
# Convenience Functions
# ============================================================


def create_task_manager(
    max_workers: int = 4,
    max_concurrent_per_tenant: int = 5,
    max_queue_per_tenant: int = 50,
) -> AsyncTaskManager:
    """创建配置好的AsyncTaskManager"""
    return AsyncTaskManager(
        tenant_registry=TenantRegistry(
            default_max_concurrent=max_concurrent_per_tenant,
            default_max_queue=max_queue_per_tenant,
        ),
        max_workers=max_workers,
    )
