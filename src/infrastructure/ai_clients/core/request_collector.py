#!/usr/bin/env python3
"""
AI模型API请求收集器
----------------

负责收集和管理AI模型API请求，实现批量处理的第一环节。
提供多种请求收集策略和优先级管理，确保请求能够被有效地组织成批次。

设计原则:
1. 灵活性: 支持不同的收集策略和批处理优先级
2. 高效性: 快速收集和组织请求，减少批处理延迟
3. 可靠性: 确保所有请求都能被正确收集和处理
4. 可观测性: 提供详细的指标和状态信息

作者: Claude
日期: 2025-05-19
"""

import json
import logging
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

# 从批处理器导入类型
from src.infrastructure.ai_clients.core.batch_processor import (
    BatchConfig,
    BatchRequest,
    RequestPriority,
    RequestState,
)


# 配置日志
logger = logging.getLogger(__name__)


class CollectionStrategy(Enum):
    """请求收集策略"""

    FIFO = "fifo"  # 先进先出
    PRIORITY = "priority"  # 优先级优先
    DEADLINE = "deadline"  # 截止时间优先
    FAIR = "fair"  # 公平策略(平衡不同来源)
    RESOURCE_AWARE = "resource"  # 资源感知策略


@dataclass
class RequestSource:
    """请求来源信息"""

    source_id: str
    """来源ID"""

    name: str
    """来源名称"""

    quota: Optional[int] = None
    """每分钟最大请求数配额"""

    current_requests: int = 0
    """当前请求数"""

    total_requests: int = 0
    """总请求数"""

    last_reset: float = field(default_factory=time.time)
    """上次配额重置时间"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """元数据"""


@dataclass
class CollectorConfig:
    """收集器配置"""

    strategy: CollectionStrategy = CollectionStrategy.PRIORITY
    """收集策略"""

    max_queue_size: int = 1000
    """最大队列大小"""

    default_priority: RequestPriority = RequestPriority.NORMAL
    """默认优先级"""

    fairness_window: int = 5
    """公平窗口大小(秒)"""

    deadline_factor: float = 0.8
    """截止时间因子(0-1)，影响优先级计算"""

    quota_reset_interval: int = 60
    """配额重置间隔(秒)"""

    enable_resource_monitoring: bool = False
    """是否启用资源监控"""

    max_memory_usage_mb: int = 1024
    """最大内存使用量(MB)"""

    event_hooks: Dict[str, List[Callable]] = field(default_factory=lambda: defaultdict(list))
    """事件钩子"""


class RequestCollector:
    """AI模型API请求收集器"""

    def __init__(self, config: Optional[CollectorConfig] = None) -> None:
        """
        初始化请求收集器

        Args:
            config: 收集器配置
        """
        self.config = config or CollectorConfig()

        # 请求队列和索引
        self.queues = {
            RequestPriority.CRITICAL: deque(),
            RequestPriority.HIGH: deque(),
            RequestPriority.NORMAL: deque(),
            RequestPriority.LOW: deque(),
        }
        self.requests = {}  # request_id -> BatchRequest

        # 请求来源管理
        self.sources = {}  # source_id -> RequestSource

        # 状态和统计
        self.stats = {
            "total_collected": 0,
            "total_retrieved": 0,
            "by_priority": {p.name: 0 for p in RequestPriority},
            "by_source": {},
            "queue_sizes": {},
            "start_time": time.time(),
        }

        # 并发控制
        self.lock = threading.RLock()

    def register_source(
        self,
        source_id: str,
        name: str,
        quota: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        注册请求来源

        Args:
            source_id: 来源ID
            name: 来源名称
            quota: 每分钟最大请求数配额
            metadata: 元数据
        """
        with self.lock:
            self.sources[source_id] = RequestSource(
                source_id=source_id, name=name, quota=quota, metadata=metadata or {}
            )

            # 初始化统计信息
            self.stats["by_source"][source_id] = {"total": 0, "current_minute": 0, "quota": quota}

            logger.info(f"已注册请求来源: {name} (ID: {source_id}), 配额: {quota}")

    def collect(
        self,
        data: Any,
        priority: RequestPriority = None,
        source_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        收集请求

        Args:
            data: 请求数据
            priority: 请求优先级
            source_id: 来源ID
            metadata: 请求元数据

        Returns:
            请求ID

        Raises:
            ValueError: 如果收集失败
        """
        with self.lock:
            # 检查队列是否已满
            total_requests = sum(len(q) for q in self.queues.values())
            if total_requests >= self.config.max_queue_size:
                raise ValueError(f"请求队列已满(当前大小: {total_requests})")

            # 使用默认优先级(如果未指定)
            if priority is None:
                priority = self.config.default_priority

            # 处理来源
            if source_id and source_id in self.sources:
                source = self.sources[source_id]

                # 检查并重置配额
                current_time = time.time()
                if current_time - source.last_reset >= self.config.quota_reset_interval:
                    source.current_requests = 0
                    source.last_reset = current_time

                # 检查配额
                if source.quota is not None and source.current_requests >= source.quota:
                    raise ValueError(
                        f"来源 {source.name} 已超过配额限制(每 {self.config.quota_reset_interval} 秒 {source.quota} 个请求)"
                    )

                # 更新来源统计
                source.current_requests += 1
                source.total_requests += 1

                self.stats["by_source"][source_id]["total"] += 1
                self.stats["by_source"][source_id]["current_minute"] += 1

            # 生成请求ID
            request_id = str(uuid.uuid4())

            # 创建请求
            request = BatchRequest(
                request_id=request_id,
                data=data,
                priority=priority,
                state=RequestState.PENDING,
                metadata=metadata or {},
            )

            # 如果指定了来源，添加到请求元数据
            if source_id:
                request.metadata["source_id"] = source_id

            # 存储请求
            self.requests[request_id] = request
            self.queues[priority].append(request)

            # 更新统计信息
            self.stats["total_collected"] += 1
            self.stats["by_priority"][priority.name] += 1
            self.stats["queue_sizes"] = {p.name: len(q) for p, q in self.queues.items()}

            # 触发事件钩子
            self._trigger_event("request_collected", request)

            logger.debug(f"已收集请求(ID: {request_id}, 优先级: {priority.name})")
            return request_id

    def retrieve_batch(self, batch_size: int) -> List[BatchRequest]:
        """
        检索一批请求

        Args:
            batch_size: 批次大小

        Returns:
            请求列表
        """
        with self.lock:
            batch = []
            remaining = batch_size

            if self.config.strategy == CollectionStrategy.PRIORITY:
                # 优先级策略: 从高到低处理各个优先级队列
                for priority in sorted(RequestPriority, key=lambda p: p.value, reverse=True):
                    queue = self.queues[priority]
                    while queue and remaining > 0:
                        batch.append(queue.popleft())
                        remaining -= 1

            elif self.config.strategy == CollectionStrategy.FIFO:
                # FIFO策略: 基于创建时间排序
                all_requests = []
                for priority, queue in self.queues.items():
                    all_requests.extend(list(queue))

                # 清空队列
                for queue in self.queues.values():
                    queue.clear()

                # 按创建时间排序
                all_requests.sort(key=lambda r: r.created_at)

                # 取所需数量
                batch = all_requests[:batch_size]

                # 将剩余请求放回队列
                for request in all_requests[batch_size:]:
                    self.queues[request.priority].append(request)

            elif self.config.strategy == CollectionStrategy.DEADLINE:
                # 截止时间策略: 结合等待时间和优先级
                all_requests = []
                for priority, queue in self.queues.items():
                    all_requests.extend(list(queue))

                # 清空队列
                for queue in self.queues.values():
                    queue.clear()

                # 计算每个请求的截止时间分数
                current_time = time.time()
                for request in all_requests:
                    wait_time = current_time - request.created_at
                    priority_value = request.priority.value

                    # 计算分数: 优先级值 * 截止时间因子 + 等待时间
                    deadline_score = (priority_value * self.config.deadline_factor) + wait_time
                    request.metadata["deadline_score"] = deadline_score

                # 按截止时间分数排序(高分优先)
                all_requests.sort(key=lambda r: r.metadata.get("deadline_score", 0), reverse=True)

                # 取所需数量
                batch = all_requests[:batch_size]

                # 将剩余请求放回队列
                for request in all_requests[batch_size:]:
                    self.queues[request.priority].append(request)

            elif self.config.strategy == CollectionStrategy.FAIR:
                # 公平策略: 均衡不同来源的请求
                sources_requests = defaultdict(list)
                unassigned_requests = []

                # 按来源分组请求
                for priority, queue in self.queues.items():
                    for request in list(queue):
                        source_id = request.metadata.get("source_id")
                        if source_id:
                            sources_requests[source_id].append(request)
                        else:
                            unassigned_requests.append(request)

                # 清空队列
                for queue in self.queues.values():
                    queue.clear()

                # 公平分配批次名额
                source_count = len(sources_requests)
                if source_count > 0:
                    # 每个来源的初始配额
                    quota_per_source = max(1, batch_size // source_count)
                    remaining_slots = batch_size

                    # 首先从每个来源取固定配额
                    for source_id, requests in sources_requests.items():
                        source_quota = min(quota_per_source, len(requests))
                        batch.extend(requests[:source_quota])

                        # 保存未使用的请求
                        sources_requests[source_id] = requests[source_quota:]

                        remaining_slots -= source_quota

                    # 如果还有剩余名额，继续分配
                    if remaining_slots > 0:
                        # 收集所有剩余的请求
                        remaining_requests = []
                        for requests in sources_requests.values():
                            remaining_requests.extend(requests)

                        # 添加未分配来源的请求
                        remaining_requests.extend(unassigned_requests)

                        # 按优先级和等待时间排序
                        remaining_requests.sort(
                            key=lambda r: (r.priority.value, time.time() - r.created_at),
                            reverse=True,
                        )

                        # 添加到批次
                        batch.extend(remaining_requests[:remaining_slots])

                        # 将未使用的请求放回队列
                        for request in remaining_requests[remaining_slots:]:
                            self.queues[request.priority].append(request)
                else:
                    # 没有来源信息，退化为优先级策略
                    for priority in sorted(RequestPriority, key=lambda p: p.value, reverse=True):
                        queue = self.queues[priority]
                        while queue and remaining > 0:
                            batch.append(queue.popleft())
                            remaining -= 1

            elif self.config.strategy == CollectionStrategy.RESOURCE_AWARE:
                # 资源感知策略: 基于当前系统资源状态调整批次大小
                if self.config.enable_resource_monitoring:
                    # 如果资源监控启用，可能会减少批次大小
                    adjusted_batch_size = self._adjust_batch_size_by_resources(batch_size)
                    remaining = adjusted_batch_size
                else:
                    remaining = batch_size

                # 使用优先级策略检索请求
                for priority in sorted(RequestPriority, key=lambda p: p.value, reverse=True):
                    queue = self.queues[priority]
                    while queue and remaining > 0:
                        batch.append(queue.popleft())
                        remaining -= 1

            # 更新统计信息
            self.stats["total_retrieved"] += len(batch)
            self.stats["queue_sizes"] = {p.name: len(q) for p, q in self.queues.items()}

            # 触发事件钩子
            self._trigger_event("batch_retrieved", batch)

            logger.debug(f"已检索请求批次(大小: {len(batch)})")
            return batch

    def get_request(self, request_id: str) -> Optional[BatchRequest]:
        """
        获取单个请求

        Args:
            request_id: 请求ID

        Returns:
            请求对象，如果不存在则返回None
        """
        with self.lock:
            return self.requests.get(request_id)

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息字典
        """
        with self.lock:
            stats = self.stats.copy()
            stats.update(
                {
                    "uptime": time.time() - self.stats["start_time"],
                    "total_pending": sum(len(q) for q in self.queues.values()),
                    "sources_count": len(self.sources),
                    "collection_strategy": self.config.strategy.value,
                }
            )
            return stats

    def register_event_hook(self, event_name: str, callback: Callable) -> None:
        """
        注册事件钩子

        Args:
            event_name: 事件名称
            callback: 回调函数
        """
        with self.lock:
            self.config.event_hooks[event_name].append(callback)

    def _trigger_event(self, event_name: str, data: Any) -> None:
        """
        触发事件钩子

        Args:
            event_name: 事件名称
            data: 事件数据
        """
        for callback in self.config.event_hooks.get(event_name, []):
            try:
                callback(data)
            except Exception as e:
                logger.error(f"事件钩子 {event_name} 执行失败: {e}")

    def _adjust_batch_size_by_resources(self, batch_size: int) -> int:
        """
        根据资源状态调整批次大小

        Args:
            batch_size: 原始批次大小

        Returns:
            调整后的批次大小
        """
        try:
            import os

            import psutil

            # 获取当前进程的内存使用情况
            process = psutil.Process(os.getpid())
            memory_info = process.memory_info()
            memory_usage_mb = memory_info.rss / (1024 * 1024)

            # 获取CPU使用率
            cpu_percent = psutil.cpu_percent(interval=0.1)

            # 根据资源使用情况调整批次大小
            if memory_usage_mb > self.config.max_memory_usage_mb * 0.9:
                # 内存使用接近上限，减少批次大小
                return max(1, batch_size // 2)
            if cpu_percent > 80:
                # CPU使用率高，稍微减少批次大小
                return max(1, int(batch_size * 0.8))

            return batch_size

        except ImportError:
            logger.warning("psutil库未安装，无法进行资源监控")
            return batch_size
        except Exception as e:
            logger.error(f"资源监控失败: {e}")
            return batch_size


# 使用示例
if __name__ == "__main__":
    # 创建收集器
    config = CollectorConfig(strategy=CollectionStrategy.PRIORITY, max_queue_size=100)
    collector = RequestCollector(config)

    # 注册来源
    collector.register_source("source1", "测试来源1", quota=20)
    collector.register_source("source2", "测试来源2", quota=30)

    # 收集请求
    for i in range(10):
        # 使用不同优先级和来源
        priority = RequestPriority.NORMAL
        if i % 3 == 0:
            priority = RequestPriority.HIGH
        elif i % 7 == 0:
            priority = RequestPriority.CRITICAL

        source_id = "source1" if i % 2 == 0 else "source2"

        try:
            request_id = collector.collect(
                data=f"测试请求-{i}",
                priority=priority,
                source_id=source_id,
                metadata={"test_index": i},
            )
            print(f"已收集请求: {request_id}, 优先级: {priority.name}, 来源: {source_id}")
        except ValueError as e:
            print(f"收集请求失败: {e}")

    # 检索批次
    batch = collector.retrieve_batch(batch_size=5)
    print(f"\n检索到 {len(batch)} 个请求:")
    for request in batch:
        print(
            f"  - ID: {request.request_id}, 优先级: {request.priority.name}, 数据: {request.data}"
        )

    # 打印统计信息
    print("\n收集器统计:")
    stats = collector.get_stats()
    for key, value in stats.items():
        if isinstance(value, dict):
            print(f"  {key}:")
            for sub_key, sub_value in value.items():
                print(f"    {sub_key}: {sub_value}")
        else:
            print(f"  {key}: {value}")
