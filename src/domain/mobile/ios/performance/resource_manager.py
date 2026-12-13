#!/usr/bin/env python3
"""
iOS分析资源管理器

提供资源池、任务调度和自动扩缩容功能

作者: Claude
日期: 2025-07-16
版本: 0.1.0
"""

import asyncio
import json
import logging
import os
import queue
import sys
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

import psutil


@dataclass
class Resource:
    """资源定义"""

    id: str
    type: str
    capacity: float
    used: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)


@dataclass
class Task:
    """任务定义"""

    id: str
    type: str
    priority: int
    resource_requirements: Dict[str, float]
    callback: Callable
    args: tuple = ()
    kwargs: dict = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    status: str = "pending"
    result: Any = None
    error: Optional[Exception] = None


class ResourcePool:
    """资源池管理"""

    def __init__(
        self, name: str, resource_type: str, initial_size: int = 5, max_size: int = 20
    ) -> None:
        self.name = name
        self.resource_type = resource_type
        self.initial_size = initial_size
        self.max_size = max_size

        self.resources: Dict[str, Resource] = {}
        self.available: queue.Queue = queue.Queue()
        self.in_use: Dict[str, Resource] = {}

        self._lock = threading.Lock()
        self._initialize_pool()

    def _initialize_pool(self) -> None:
        """初始化资源池"""
        for i in range(self.initial_size):
            resource = self._create_resource(f"{self.name}_{i}")
            self.resources[resource.id] = resource
            self.available.put(resource)

    def _create_resource(self, resource_id: str) -> Resource:
        """创建新资源"""
        return Resource(
            id=resource_id, type=self.resource_type, capacity=100.0, metadata={"pool": self.name}
        )

    @contextmanager
    def acquire(self, timeout: Optional[float] = None) -> Resource:
        """获取资源（上下文管理器）"""
        resource = self.get(timeout)
        try:
            yield resource
        finally:
            self.release(resource)

    def get(self, timeout: Optional[float] = None) -> Resource:
        """获取资源"""
        try:
            # 尝试从可用队列获取
            resource = self.available.get(timeout=timeout)
        except queue.Empty:
            # 如果没有可用资源，尝试创建新的
            with self._lock:
                if len(self.resources) < self.max_size:
                    resource_id = f"{self.name}_{len(self.resources)}"
                    resource = self._create_resource(resource_id)
                    self.resources[resource.id] = resource
                else:
                    raise Exception(f"资源池 {self.name} 已达到最大容量")

        # 标记为使用中
        with self._lock:
            self.in_use[resource.id] = resource
            resource.last_used = time.time()

        return resource

    def release(self, resource: Resource) -> None:
        """释放资源"""
        with self._lock:
            if resource.id in self.in_use:
                del self.in_use[resource.id]
                resource.used = 0.0
                self.available.put(resource)

    def get_stats(self) -> Dict[str, Any]:
        """获取资源池统计信息"""
        with self._lock:
            return {
                "name": self.name,
                "type": self.resource_type,
                "total": len(self.resources),
                "available": self.available.qsize(),
                "in_use": len(self.in_use),
                "utilization": len(self.in_use) / len(self.resources) if self.resources else 0,
            }

    def cleanup_idle_resources(self, idle_time: float = 300) -> Any:
        """清理闲置资源"""
        current_time = time.time()
        resources_to_remove = []

        with self._lock:
            for resource_id, resource in self.resources.items():
                if resource_id not in self.in_use:
                    if current_time - resource.last_used > idle_time:
                        resources_to_remove.append(resource_id)

        # 移除闲置资源
        for resource_id in resources_to_remove:
            if resource_id in self.resources:
                del self.resources[resource_id]
                # 从可用队列中移除
                new_available = queue.Queue()
                while not self.available.empty():
                    try:
                        resource = self.available.get_nowait()
                        if resource.id != resource_id:
                            new_available.put(resource)
                    except queue.Empty:
                        break
                self.available = new_available

        return len(resources_to_remove)


class TaskScheduler:
    """任务调度器"""

    def __init__(self, max_concurrent_tasks: int = 10) -> None:
        self.max_concurrent_tasks = max_concurrent_tasks
        self.task_queue: queue.PriorityQueue = queue.PriorityQueue()
        self.running_tasks: Dict[str, Task] = {}
        self.completed_tasks: Dict[str, Task] = {}

        self.executor = ThreadPoolExecutor(max_workers=max_concurrent_tasks)
        self.scheduler_thread = None
        self.running = False

        self._lock = threading.Lock()
        self._task_counter = 0

    def start(self) -> None:
        """启动调度器"""
        self.running = True
        self.scheduler_thread = threading.Thread(target=self._scheduler_loop, daemon=True)
        self.scheduler_thread.start()

    def stop(self) -> None:
        """停止调度器"""
        self.running = False
        if self.scheduler_thread:
            self.scheduler_thread.join(timeout=5.0)
        self.executor.shutdown(wait=True)

    def submit_task(self, task: Task) -> str:
        """提交任务"""
        with self._lock:
            self._task_counter += 1
            if not task.id:
                task.id = f"task_{self._task_counter}"

        # 将任务加入优先级队列（优先级越小越先执行）
        self.task_queue.put((-task.priority, task.created_at, task))
        return task.id

    def _scheduler_loop(self) -> None:
        """调度循环"""
        while self.running:
            try:
                # 检查是否可以运行新任务
                if len(self.running_tasks) < self.max_concurrent_tasks:
                    try:
                        # 从队列获取任务
                        _, _, task = self.task_queue.get(timeout=0.1)
                        self._execute_task(task)
                    except queue.Empty:
                        pass

                # 清理已完成的任务
                self._cleanup_completed_tasks()

                time.sleep(0.1)
            except Exception as e:
                logging.exception(f"调度器错误: {e}")

    def _execute_task(self, task: Task) -> None:
        """执行任务"""
        task.status = "running"
        task.started_at = time.time()

        with self._lock:
            self.running_tasks[task.id] = task

        # 提交到线程池执行
        future = self.executor.submit(self._run_task, task)
        future.add_done_callback(lambda f: self._task_completed(task))

    def _run_task(self, task: Task) -> None:
        """运行任务"""
        try:
            result = task.callback(*task.args, **task.kwargs)
            task.result = result
            task.status = "completed"
        except Exception as e:
            task.error = e
            task.status = "failed"
        finally:
            task.completed_at = time.time()

    def _task_completed(self, task: Task) -> None:
        """任务完成处理"""
        with self._lock:
            if task.id in self.running_tasks:
                del self.running_tasks[task.id]
            self.completed_tasks[task.id] = task

    def _cleanup_completed_tasks(self) -> None:
        """清理已完成的任务"""
        # 只保留最近1000个已完成的任务
        if len(self.completed_tasks) > 1000:
            # 按完成时间排序，删除最老的
            sorted_tasks = sorted(
                self.completed_tasks.items(), key=lambda x: x[1].completed_at or 0
            )

            for task_id, _ in sorted_tasks[:-1000]:
                del self.completed_tasks[task_id]

    def get_task_status(self, task_id: str) -> Optional[Task]:
        """获取任务状态"""
        with self._lock:
            if task_id in self.running_tasks:
                return self.running_tasks[task_id]
            if task_id in self.completed_tasks:
                return self.completed_tasks[task_id]
        return None

    def get_stats(self) -> Dict[str, Any]:
        """获取调度器统计信息"""
        with self._lock:
            return {
                "queued": self.task_queue.qsize(),
                "running": len(self.running_tasks),
                "completed": len(self.completed_tasks),
                "total_submitted": self._task_counter,
            }


class AutoScaler:
    """自动扩缩容管理器"""

    def __init__(
        self, resource_manager: "ResourceManager", min_resources: int = 2, max_resources: int = 20
    ):
        self.resource_manager = resource_manager
        self.min_resources = min_resources
        self.max_resources = max_resources

        self.scaling_policies = {
            "cpu": {"high": 80, "low": 20},
            "memory": {"high": 80, "low": 30},
            "queue": {"high": 10, "low": 2},
        }

        self.scaling_history = []
        self.last_scale_time = 0
        self.cooldown_period = 60  # 秒

        self.monitoring_thread = None
        self.running = False

    def start(self) -> None:
        """启动自动扩缩容"""
        self.running = True
        self.monitoring_thread = threading.Thread(target=self._monitor_and_scale, daemon=True)
        self.monitoring_thread.start()

    def stop(self) -> None:
        """停止自动扩缩容"""
        self.running = False
        if self.monitoring_thread:
            self.monitoring_thread.join(timeout=5.0)

    def _monitor_and_scale(self) -> None:
        """监控和扩缩容循环"""
        while self.running:
            try:
                metrics = self._collect_metrics()
                decision = self._make_scaling_decision(metrics)

                if decision and self._can_scale():
                    self._execute_scaling(decision)

                time.sleep(10)  # 每10秒检查一次
            except Exception as e:
                logging.exception(f"自动扩缩容错误: {e}")

    def _collect_metrics(self) -> Dict[str, float]:
        """收集指标"""
        cpu_percent = psutil.cpu_percent(interval=1)
        memory_percent = psutil.virtual_memory().percent

        # 获取任务队列长度
        queue_length = 0
        for pool in self.resource_manager.resource_pools.values():
            stats = pool.get_stats()
            queue_length += stats.get("in_use", 0)

        return {"cpu": cpu_percent, "memory": memory_percent, "queue": queue_length}

    def _make_scaling_decision(self, metrics: Dict[str, float]) -> Optional[str]:
        """做出扩缩容决策"""
        # 检查是否需要扩容
        for metric, value in metrics.items():
            if metric in self.scaling_policies:
                if value > self.scaling_policies[metric]["high"]:
                    current_resources = self._get_current_resource_count()
                    if current_resources < self.max_resources:
                        return "scale_up"

        # 检查是否可以缩容
        all_below_low = True
        for metric, value in metrics.items():
            if metric in self.scaling_policies:
                if value > self.scaling_policies[metric]["low"]:
                    all_below_low = False
                    break

        if all_below_low:
            current_resources = self._get_current_resource_count()
            if current_resources > self.min_resources:
                return "scale_down"

        return None

    def _can_scale(self) -> bool:
        """检查是否可以执行扩缩容（冷却期）"""
        return time.time() - self.last_scale_time > self.cooldown_period

    def _execute_scaling(self, decision: str) -> None:
        """执行扩缩容"""
        if decision == "scale_up":
            self._scale_up()
        elif decision == "scale_down":
            self._scale_down()

        self.last_scale_time = time.time()
        self.scaling_history.append({"timestamp": self.last_scale_time, "action": decision})

    def _scale_up(self) -> None:
        """扩容"""
        for pool_name, pool in self.resource_manager.resource_pools.items():
            current_size = len(pool.resources)
            if current_size < pool.max_size:
                # 增加20%的资源
                new_resources = int(current_size * 0.2) or 1
                for i in range(new_resources):
                    if len(pool.resources) < pool.max_size:
                        resource_id = f"{pool.name}_{len(pool.resources)}"
                        resource = pool._create_resource(resource_id)
                        pool.resources[resource_id] = resource
                        pool.available.put(resource)

        logging.info("执行扩容操作")

    def _scale_down(self) -> None:
        """缩容"""
        for pool_name, pool in self.resource_manager.resource_pools.items():
            # 清理闲置资源
            removed = pool.cleanup_idle_resources(idle_time=60)
            if removed > 0:
                logging.info(f"从池 {pool_name} 移除了 {removed} 个闲置资源")

    def _get_current_resource_count(self) -> int:
        """获取当前资源总数"""
        total = 0
        for pool in self.resource_manager.resource_pools.values():
            total += len(pool.resources)
        return total

    def get_scaling_history(self) -> List[Dict[str, Any]]:
        """获取扩缩容历史"""
        return self.scaling_history[-100:]  # 返回最近100条记录


class ResourceManager:
    """iOS分析资源管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

        # 资源池
        self.resource_pools: Dict[str, ResourcePool] = {}

        # 任务调度器
        self.task_scheduler = TaskScheduler(
            max_concurrent_tasks=self.config.get("max_concurrent_tasks", 10)
        )

        # 自动扩缩容
        self.auto_scaler = AutoScaler(
            self,
            min_resources=self.config.get("min_resources", 2),
            max_resources=self.config.get("max_resources", 20),
        )

        # 资源分配策略
        self.allocation_strategy = self.config.get("allocation_strategy", "round_robin")

        # 统计信息
        self.stats = defaultdict(int)

        self._initialize_default_pools()

    def _initialize_default_pools(self) -> None:
        """初始化默认资源池"""
        # 分析器资源池
        self.create_resource_pool("analyzer", "analyzer", 5, 20)

        # IO资源池
        self.create_resource_pool("io", "io", 10, 50)

        # 计算资源池
        self.create_resource_pool("compute", "compute", 5, 20)

    def start(self) -> None:
        """启动资源管理器"""
        self.task_scheduler.start()
        self.auto_scaler.start()
        logging.info("资源管理器已启动")

    def stop(self) -> None:
        """停止资源管理器"""
        self.auto_scaler.stop()
        self.task_scheduler.stop()

        # 清理所有资源池
        for pool in self.resource_pools.values():
            pool.cleanup_idle_resources(idle_time=0)

        logging.info("资源管理器已停止")

    def create_resource_pool(
        self, name: str, resource_type: str, initial_size: int = 5, max_size: int = 20
    ):
        """创建资源池"""
        if name in self.resource_pools:
            raise ValueError(f"资源池 {name} 已存在")

        pool = ResourcePool(name, resource_type, initial_size, max_size)
        self.resource_pools[name] = pool
        return pool

    def get_resource_pool(self, name: str) -> Optional[ResourcePool]:
        """获取资源池"""
        return self.resource_pools.get(name)

    def allocate_resources(self, task: Task) -> Dict[str, Resource]:
        """为任务分配资源"""
        allocated = {}

        try:
            for resource_type, required_capacity in task.resource_requirements.items():
                pool = self.get_resource_pool(resource_type)
                if not pool:
                    raise ValueError(f"资源池 {resource_type} 不存在")

                resource = pool.get(timeout=5.0)
                if resource.capacity < required_capacity:
                    raise ValueError(f"资源 {resource.id} 容量不足")

                resource.used = required_capacity
                allocated[resource_type] = resource

            return allocated

        except Exception as e:
            # 如果分配失败，释放已分配的资源
            for resource in allocated.values():
                pool = self.get_resource_pool(resource.type)
                if pool:
                    pool.release(resource)
            raise e

    def release_resources(self, resources: Dict[str, Resource]) -> None:
        """释放资源"""
        for resource_type, resource in resources.items():
            pool = self.get_resource_pool(resource_type)
            if pool:
                pool.release(resource)

    def submit_analysis_task(
        self,
        task_type: str,
        callback: Callable,
        args: tuple = (),
        kwargs: dict = None,
        priority: int = 5,
        resource_requirements: Dict[str, float] = None,
    ) -> str:
        """提交分析任务"""
        task = Task(
            id=f"analysis_{int(time.time() * 1000)}",
            type=task_type,
            priority=priority,
            resource_requirements=resource_requirements or {"analyzer": 1.0},
            callback=callback,
            args=args,
            kwargs=kwargs or {},
        )

        # 提交到调度器
        task_id = self.task_scheduler.submit_task(task)

        # 更新统计
        self.stats["tasks_submitted"] += 1

        return task_id

    def get_task_result(self, task_id: str, timeout: Optional[float] = None) -> Any:
        """获取任务结果"""
        start_time = time.time()

        while True:
            task = self.task_scheduler.get_task_status(task_id)

            if not task:
                raise ValueError(f"任务 {task_id} 不存在")

            if task.status == "completed":
                return task.result
            if task.status == "failed":
                raise task.error

            if timeout and time.time() - start_time > timeout:
                raise TimeoutError(f"等待任务 {task_id} 超时")

            time.sleep(0.1)

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = {
            "resource_pools": {},
            "task_scheduler": self.task_scheduler.get_stats(),
            "auto_scaler": {"scaling_history": self.auto_scaler.get_scaling_history()},
            "overall": dict(self.stats),
        }

        # 添加资源池统计
        for name, pool in self.resource_pools.items():
            stats["resource_pools"][name] = pool.get_stats()

        return stats

    def optimize_resource_allocation(self) -> None:
        """优化资源分配"""
        # 分析资源使用模式
        usage_patterns = self._analyze_usage_patterns()

        # 调整资源池大小
        for pool_name, pattern in usage_patterns.items():
            pool = self.resource_pools.get(pool_name)
            if pool:
                if pattern["avg_utilization"] > 0.8:
                    # 高利用率，考虑扩容
                    new_size = min(pool.max_size, len(pool.resources) + 2)
                    while len(pool.resources) < new_size:
                        resource_id = f"{pool.name}_{len(pool.resources)}"
                        resource = pool._create_resource(resource_id)
                        pool.resources[resource_id] = resource
                        pool.available.put(resource)

                elif pattern["avg_utilization"] < 0.2:
                    # 低利用率，考虑缩容
                    pool.cleanup_idle_resources(idle_time=60)

    def _analyze_usage_patterns(self) -> Dict[str, Any]:
        """分析资源使用模式"""
        patterns = {}

        for name, pool in self.resource_pools.items():
            stats = pool.get_stats()
            patterns[name] = {
                "avg_utilization": stats["utilization"],
                "total_resources": stats["total"],
                "recommendation": "optimal",
            }

            if stats["utilization"] > 0.8:
                patterns[name]["recommendation"] = "increase"
            elif stats["utilization"] < 0.2:
                patterns[name]["recommendation"] = "decrease"

        return patterns


# 示例使用
def example_usage() -> Any:
    """示例使用"""
    # 创建资源管理器
    manager = ResourceManager({"max_concurrent_tasks": 20, "min_resources": 2, "max_resources": 30})

    # 启动管理器
    manager.start()

    # 定义分析任务
    def analyze_ios_app(app_path: str) -> Any:
        time.sleep(1)  # 模拟分析
        return f"Analysis complete for {app_path}"

    # 提交任务
    task_ids = []
    for i in range(10):
        task_id = manager.submit_analysis_task(
            task_type="ios_analysis",
            callback=analyze_ios_app,
            args=(f"/path/to/app_{i}.ipa",),
            priority=5,
            resource_requirements={"analyzer": 1.0, "io": 0.5},
        )
        task_ids.append(task_id)

    # 等待结果
    for task_id in task_ids:
        try:
            result = manager.get_task_result(task_id, timeout=10)
            print(f"Task {task_id}: {result}")
        except Exception as e:
            print(f"Task {task_id} failed: {e}")

    # 获取统计信息
    stats = manager.get_stats()
    print(json.dumps(stats, indent=2))

    # 停止管理器
    manager.stop()


if __name__ == "__main__":
    example_usage()
