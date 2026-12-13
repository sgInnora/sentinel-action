#!/usr/bin/env python3
"""
AI模型API批处理调度器
-----------------

提供批处理调度功能，协调请求收集和批处理器之间的交互。
负责根据策略和资源情况，决定何时启动批处理，以及如何分配资源。

设计原则:
1. 自适应调度: 根据系统负载和请求特征自动调整批处理参数
2. 资源管理: 优化资源使用，防止系统过载
3. 性能监控: 收集和分析性能指标，指导调度决策
4. 容错机制: 处理异常情况，保证系统可靠性

作者: Claude
日期: 2025-05-19
"""

import heapq
import json
import logging
import os
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Tuple, TypeVar, Union

# 导入相关组件
from src.infrastructure.ai_clients.core.batch_processor import (
    AsyncBatchProcessor,
    BatchConfig,
    BatchProcessor,
    BatchRequest,
    RequestPriority,
    RequestState,
)
from src.infrastructure.ai_clients.core.request_collector import (
    CollectionStrategy,
    CollectorConfig,
    RequestCollector,
)


# 配置日志
logger = logging.getLogger(__name__)

# 类型变量
T = TypeVar("T")  # 请求数据类型
R = TypeVar("R")  # 响应数据类型


class SchedulingStrategy(Enum):
    """调度策略"""

    INTERVAL = "interval"  # 固定时间间隔
    THRESHOLD = "threshold"  # 请求数量阈值
    ADAPTIVE = "adaptive"  # 自适应策略
    HYBRID = "hybrid"  # 混合策略
    RESOURCE_AWARE = "resource"  # 资源感知策略


class BatchState(Enum):
    """批次状态"""

    SCHEDULED = "scheduled"  # 已调度
    RUNNING = "running"  # 运行中
    COMPLETED = "completed"  # 已完成
    FAILED = "failed"  # 失败


@dataclass
class ScheduledBatch:
    """已调度的批次"""

    batch_id: str
    """批次ID"""

    scheduled_time: float
    """调度时间"""

    estimated_size: int
    """预计请求数量"""

    priority: int
    """批次优先级"""

    state: BatchState = BatchState.SCHEDULED
    """批次状态"""

    actual_size: Optional[int] = None
    """实际请求数量"""

    start_time: Optional[float] = None
    """开始时间"""

    end_time: Optional[float] = None
    """结束时间"""

    # 支持堆操作的比较方法
    def __lt__(self, other: Any) -> Any:
        # 按调度时间和优先级排序
        if self.scheduled_time == other.scheduled_time:
            return self.priority > other.priority  # 高优先级先处理
        return self.scheduled_time < other.scheduled_time


@dataclass
class SchedulerConfig:
    """调度器配置"""

    strategy: SchedulingStrategy = SchedulingStrategy.ADAPTIVE
    """调度策略"""

    interval: float = 1.0
    """调度间隔(秒)，用于INTERVAL策略"""

    threshold: int = 5
    """请求数量阈值，用于THRESHOLD策略"""

    max_concurrent_batches: int = 5
    """最大并发批次数"""

    min_batch_size: int = 2
    """最小批次大小"""

    max_batch_size: int = 20
    """最大批次大小"""

    batch_timeout: float = 30.0
    """批次超时时间(秒)"""

    backoff_factor: float = 1.5
    """退避因子，用于失败重试"""

    max_retry: int = 2
    """最大重试次数"""

    adaptive_window: int = 10
    """自适应窗口大小，用于ADAPTIVE策略"""

    resource_check_interval: float = 5.0
    """资源检查间隔(秒)，用于RESOURCE_AWARE策略"""

    resource_thresholds: Dict[str, float] = field(
        default_factory=lambda: {
            "cpu": 80.0,  # CPU使用率阈值(%)
            "memory": 85.0,  # 内存使用率阈值(%)
            "pending_batches": 10,  # 待处理批次数量阈值
        }
    )
    """资源阈值，用于RESOURCE_AWARE策略"""

    enable_auto_tuning: bool = True
    """是否启用自动调优"""

    metrics_window: int = 100
    """指标窗口大小"""

    idle_shutdown_timeout: Optional[float] = None
    """空闲关闭超时(秒)，None表示不自动关闭"""


class BatchScheduler[T, R]:
    """AI模型API批处理调度器"""

    def __init__(
        self,
        processor: Callable[[List[T]], List[R]],
        scheduler_config: Optional[SchedulerConfig] = None,
        collector_config: Optional[CollectorConfig] = None,
        batch_config: Optional[BatchConfig] = None,
    ):
        """
        初始化批处理调度器

        Args:
            processor: 批处理处理器函数
            scheduler_config: 调度器配置
            collector_config: 收集器配置
            batch_config: 批处理器配置
        """
        # 配置
        self.config = scheduler_config or SchedulerConfig()
        self.collector_config = collector_config or CollectorConfig()
        self.batch_config = batch_config or BatchConfig()

        # 初始化组件
        self.collector = RequestCollector(self.collector_config)
        self.batch_processor = BatchProcessor(processor, self.batch_config)

        # 调度状态
        self.scheduled_batches = []  # 堆(优先队列)
        self.active_batches = {}  # batch_id -> ScheduledBatch
        self.completed_batches = {}  # batch_id -> ScheduledBatch

        # 锁和事件
        self.scheduler_lock = threading.RLock()
        self.scheduler_event = threading.Event()

        # 线程
        self.scheduler_thread = None
        self.resource_monitor_thread = None
        self.stop_signal = threading.Event()
        self.last_activity_time = time.time()

        # 性能指标
        self.metrics = {
            "total_scheduled": 0,
            "total_completed": 0,
            "total_failed": 0,
            "avg_batch_size": 0,
            "avg_response_time": 0.0,
            "avg_waiting_time": 0.0,
            "batch_sizes": [],  # 最近批次大小
            "response_times": [],  # 最近响应时间
            "errors": [],  # 最近错误
            "throughput": 0.0,  # 每秒请求数
            "resource_usage": {"cpu": 0.0, "memory": 0.0},
        }

        # 自动调优状态
        self.tuning_state = {
            "current_max_batch_size": self.config.max_batch_size,
            "current_interval": self.config.interval,
            "optimal_batch_size": None,
            "optimal_interval": None,
            "last_tuning_time": time.time(),
        }

        # 队列历史记录（用于增长率检测）
        # 存储元组: (timestamp, queue_length)
        self._queue_history = deque(maxlen=60)

        # 启动线程
        self._start_scheduler_thread()
        if self.config.strategy == SchedulingStrategy.RESOURCE_AWARE:
            self._start_resource_monitor_thread()

    def _start_scheduler_thread(self) -> None:
        """启动调度线程"""
        if self.scheduler_thread is not None and self.scheduler_thread.is_alive():
            return

        self.scheduler_thread = threading.Thread(
            target=self._scheduler_loop, daemon=True, name="BatchSchedulerThread"
        )
        self.scheduler_thread.start()
        logger.info("批处理调度线程已启动")

    def _start_resource_monitor_thread(self) -> None:
        """启动资源监控线程"""
        if self.resource_monitor_thread is not None and self.resource_monitor_thread.is_alive():
            return

        self.resource_monitor_thread = threading.Thread(
            target=self._resource_monitor_loop, daemon=True, name="ResourceMonitorThread"
        )
        self.resource_monitor_thread.start()
        logger.info("资源监控线程已启动")

    def _scheduler_loop(self) -> None:
        """调度线程主循环"""
        while not self.stop_signal.is_set():
            try:
                # 处理空闲超时
                if self.config.idle_shutdown_timeout is not None:
                    idle_time = time.time() - self.last_activity_time
                    if idle_time > self.config.idle_shutdown_timeout:
                        logger.info(
                            f"调度器空闲超过 {self.config.idle_shutdown_timeout} 秒，正在关闭"
                        )
                        self.stop()
                        break

                # 根据策略确定是否调度新批次
                should_schedule = self._should_schedule()

                if should_schedule:
                    # 调度新批次
                    self._schedule_batch()

                # 检查已调度的批次
                self._check_scheduled_batches()

                # 检查活动批次状态
                self._check_active_batches()

                # 自动调优(如果启用)
                if self.config.enable_auto_tuning:
                    self._auto_tune()

                # 根据策略等待
                wait_time = self._calculate_wait_time()
                self.scheduler_event.wait(wait_time)
                self.scheduler_event.clear()

            except Exception as e:
                logger.error(f"调度线程发生错误: {e}", exc_info=True)
                # 短暂暂停避免CPU过载
                time.sleep(0.5)

    def _resource_monitor_loop(self) -> None:
        """资源监控线程主循环"""
        try:
            import psutil
        except ImportError:
            logger.warning("psutil库未安装，资源监控将使用简化模式")
            psutil = None

        while not self.stop_signal.is_set():
            try:
                # 收集资源使用信息
                if psutil is not None:
                    # CPU使用率
                    cpu_percent = psutil.cpu_percent(interval=0.1)

                    # 内存使用率
                    memory = psutil.virtual_memory()
                    memory_percent = memory.percent

                    # 更新指标
                    self.metrics["resource_usage"]["cpu"] = cpu_percent
                    self.metrics["resource_usage"]["memory"] = memory_percent

                    # 检查是否超过阈值
                    cpu_threshold = self.config.resource_thresholds.get("cpu", 80.0)
                    memory_threshold = self.config.resource_thresholds.get("memory", 85.0)

                    if cpu_percent > cpu_threshold or memory_percent > memory_threshold:
                        logger.warning(
                            f"资源使用超过阈值: CPU={cpu_percent}%, 内存={memory_percent}%"
                        )

                        # 如果资源超过阈值，调整调度参数
                        with self.scheduler_lock:
                            # 临时减小批次大小
                            self.tuning_state["current_max_batch_size"] = max(
                                self.config.min_batch_size,
                                int(self.tuning_state["current_max_batch_size"] * 0.8),
                            )

                            # 增加调度间隔
                            self.tuning_state["current_interval"] = min(
                                5.0, self.tuning_state["current_interval"] * 1.2
                            )

                            logger.info(
                                f"已调整调度参数: 批次大小={self.tuning_state['current_max_batch_size']}, "
                                f"间隔={self.tuning_state['current_interval']:.2f}s"
                            )
                else:
                    # 简化的资源监控 - 仅检查待处理批次数
                    with self.scheduler_lock:
                        pending_batches = len(self.scheduled_batches)
                        pending_threshold = self.config.resource_thresholds.get(
                            "pending_batches", 10
                        )

                        if pending_batches > pending_threshold:
                            logger.warning(
                                f"待处理批次数 ({pending_batches}) 超过阈值 ({pending_threshold})"
                            )

                            # 调整调度参数
                            self.tuning_state["current_interval"] = min(
                                5.0, self.tuning_state["current_interval"] * 1.2
                            )

                # 等待下一次检查
                time.sleep(self.config.resource_check_interval)

            except Exception as e:
                logger.error(f"资源监控线程发生错误: {e}", exc_info=True)
                time.sleep(1.0)

    def _calculate_queue_growth_rate(self, current_queue_length: int) -> Optional[float]:
        """
        计算队列增长率（请求/秒）

        Args:
            current_queue_length: 当前队列长度

        Returns:
            增长率，如果历史数据不足则返回None
        """
        current_time = time.time()

        # 记录当前状态
        self._queue_history.append((current_time, current_queue_length))

        # 历史数据不足（少于3个数据点），无法计算增长率
        if len(self._queue_history) < 3:
            return None

        # 获取最早和最新的数据点
        earliest_time, earliest_queue = self._queue_history[0]
        latest_time, latest_queue = self._queue_history[-1]

        # 计算时间差（秒）
        time_diff = latest_time - earliest_time

        # 避免除以0
        if time_diff <= 0:
            return None

        # 计算增长率（请求/秒）
        growth_rate = (latest_queue - earliest_queue) / time_diff

        return growth_rate

    def _should_schedule(self) -> bool:
        """
        根据策略确定是否调度新批次

        Returns:
            是否应该调度新批次
        """
        with self.scheduler_lock:
            # 检查活动批次数量
            if len(self.active_batches) >= self.config.max_concurrent_batches:
                return False

            # 获取待处理请求数量
            collector_stats = self.collector.get_stats()
            pending_requests = collector_stats.get("total_pending", 0)

            # 没有待处理请求
            if pending_requests == 0:
                return False

            # 根据策略判断
            if self.config.strategy == SchedulingStrategy.INTERVAL:
                # 固定时间间隔策略 - 由等待时间控制，此处只检查是否有请求
                return pending_requests >= self.config.min_batch_size

            if self.config.strategy == SchedulingStrategy.THRESHOLD:
                # 请求数量阈值策略
                return pending_requests >= self.config.threshold

            if self.config.strategy == SchedulingStrategy.ADAPTIVE:
                # 自适应策略 - 根据历史性能和当前队列状态

                # 如果队列中的请求超过最大批次大小的2倍，立即调度
                if pending_requests >= self.tuning_state["current_max_batch_size"] * 2:
                    return True

                # 如果队列中的请求超过最小批次大小，并且增长率高，立即调度
                if pending_requests >= self.config.min_batch_size:
                    # 如果有高优先级请求，优先处理
                    for priority in [RequestPriority.CRITICAL, RequestPriority.HIGH]:
                        priority_count = collector_stats.get("queue_sizes", {}).get(
                            priority.name, 0
                        )
                        if priority_count > 0:
                            return True

                    # 否则，根据增长率判断
                    growth_rate = self._calculate_queue_growth_rate(pending_requests)

                    # 如果有足够的历史数据
                    if growth_rate is not None:
                        # 增长率阈值：5请求/秒
                        growth_rate_threshold = 5.0
                        # 如果增长率高且队列长度超过最小批次大小，立即调度
                        if (
                            growth_rate > growth_rate_threshold
                            and pending_requests >= self.config.min_batch_size
                        ):
                            return True

                    # 历史数据不足或增长率低，使用阈值判断
                    return pending_requests >= self.config.threshold

                return False

            if self.config.strategy == SchedulingStrategy.RESOURCE_AWARE:
                # 资源感知策略 - 根据资源使用情况调整

                # 获取资源使用情况
                cpu_usage = self.metrics["resource_usage"]["cpu"]
                memory_usage = self.metrics["resource_usage"]["memory"]

                # 资源阈值
                cpu_threshold = self.config.resource_thresholds.get("cpu", 80.0)
                memory_threshold = self.config.resource_thresholds.get("memory", 85.0)

                # 如果资源使用率高，减少调度
                if cpu_usage > cpu_threshold or memory_usage > memory_threshold:
                    # 只有大量请求积压时才调度
                    return pending_requests >= self.config.threshold * 2

                # 资源充足，正常调度
                return pending_requests >= self.config.threshold

            if self.config.strategy == SchedulingStrategy.HYBRID:
                # 混合策略 - 结合多种因素

                # 首先检查是否有足够的请求
                has_min_requests = pending_requests >= self.config.min_batch_size

                if not has_min_requests:
                    return False

                # 检查是否有高优先级请求
                high_priority_requests = 0
                for priority in [RequestPriority.CRITICAL, RequestPriority.HIGH]:
                    high_priority_requests += collector_stats.get("queue_sizes", {}).get(
                        priority.name, 0
                    )

                # 有高优先级请求，立即调度
                if high_priority_requests > 0:
                    return True

                # 大量请求积压，提高调度频率
                if pending_requests >= self.tuning_state["current_max_batch_size"]:
                    return True

                # 否则根据阈值判断
                return pending_requests >= self.config.threshold

            # 默认情况
            return pending_requests >= self.config.min_batch_size

    def _schedule_batch(self) -> Optional[str]:
        """
        调度新的批次

        Returns:
            批次ID，如果调度失败则返回None
        """
        with self.scheduler_lock:
            # 获取收集器统计信息
            collector_stats = self.collector.get_stats()
            pending_requests = collector_stats.get("total_pending", 0)

            # 确定批次大小
            batch_size = min(pending_requests, self.tuning_state["current_max_batch_size"])

            # 批次太小，不调度
            if batch_size < self.config.min_batch_size:
                return None

            # 创建调度批次
            batch_id = str(uuid.uuid4())
            scheduled_time = time.time()

            # 根据队列中的优先级确定批次优先级
            priority = 0
            for p_name, count in collector_stats.get("queue_sizes", {}).items():
                if count > 0:
                    try:
                        p_enum = RequestPriority[p_name]
                        priority = max(priority, p_enum.value)
                    except (KeyError, ValueError):
                        pass

            scheduled_batch = ScheduledBatch(
                batch_id=batch_id,
                scheduled_time=scheduled_time,
                estimated_size=batch_size,
                priority=priority,
            )

            # 添加到调度队列
            heapq.heappush(self.scheduled_batches, scheduled_batch)

            # 更新指标
            self.metrics["total_scheduled"] += 1

            # 更新最后活动时间
            self.last_activity_time = time.time()

            logger.debug(f"已调度批次(ID: {batch_id}, 大小: {batch_size}, 优先级: {priority})")
            return batch_id

    def _check_scheduled_batches(self) -> None:
        """检查并处理已调度的批次"""
        with self.scheduler_lock:
            # 没有调度的批次或已达到最大并发数
            if (
                not self.scheduled_batches
                or len(self.active_batches) >= self.config.max_concurrent_batches
            ):
                return

            # 获取下一个要处理的批次
            next_batch = heapq.heappop(self.scheduled_batches)

            # 检查是否到达调度时间
            current_time = time.time()
            if next_batch.scheduled_time <= current_time:
                # 开始处理批次
                self._process_scheduled_batch(next_batch)
            else:
                # 还没到时间，放回队列
                heapq.heappush(self.scheduled_batches, next_batch)

    def _process_scheduled_batch(self, scheduled_batch: ScheduledBatch) -> None:
        """
        处理已调度的批次

        Args:
            scheduled_batch: 已调度的批次
        """
        try:
            # 从收集器检索请求
            batch_requests = self.collector.retrieve_batch(scheduled_batch.estimated_size)

            if not batch_requests:
                logger.warning(f"批次 {scheduled_batch.batch_id} 没有检索到请求")
                return

            # 更新批次状态
            scheduled_batch.state = BatchState.RUNNING
            scheduled_batch.start_time = time.time()
            scheduled_batch.actual_size = len(batch_requests)

            # 添加到活动批次
            self.active_batches[scheduled_batch.batch_id] = scheduled_batch

            # 提取请求数据
            request_data = [request.data for request in batch_requests]

            # 将请求提交到批处理器
            for data in request_data:
                self.batch_processor.submit(data)

            # 更新指标
            wait_time = scheduled_batch.start_time - scheduled_batch.scheduled_time
            self._update_metrics("waiting_time", wait_time)

            logger.debug(
                f"开始处理批次(ID: {scheduled_batch.batch_id}, 大小: {len(batch_requests)})"
            )

        except Exception as e:
            logger.error(f"处理批次 {scheduled_batch.batch_id} 时发生错误: {e}", exc_info=True)

            # 标记批次为失败
            scheduled_batch.state = BatchState.FAILED
            scheduled_batch.end_time = time.time()

            # 从活动批次中移除
            if scheduled_batch.batch_id in self.active_batches:
                del self.active_batches[scheduled_batch.batch_id]

            # 添加到完成批次
            self.completed_batches[scheduled_batch.batch_id] = scheduled_batch

            # 限制完成批次的数量
            self._limit_completed_batches()

            # 更新指标
            self.metrics["total_failed"] += 1
            self.metrics["errors"].append(str(e))
            self._limit_metrics_lists()

    def _check_active_batches(self) -> None:
        """检查活动批次的状态"""
        with self.scheduler_lock:
            # 没有活动批次
            if not self.active_batches:
                return

            # 复制键列表，避免在迭代中修改字典
            batch_ids = list(self.active_batches.keys())

            for batch_id in batch_ids:
                batch = self.active_batches[batch_id]

                # 检查是否超时
                current_time = time.time()
                if (
                    batch.start_time
                    and (current_time - batch.start_time) > self.config.batch_timeout
                ):
                    logger.warning(f"批次 {batch_id} 处理超时")

                    # 标记为失败
                    batch.state = BatchState.FAILED
                    batch.end_time = current_time

                    # 移动到完成批次
                    del self.active_batches[batch_id]
                    self.completed_batches[batch_id] = batch

                    # 更新指标
                    self.metrics["total_failed"] += 1
                    self.metrics["errors"].append("批次处理超时")
                    self._limit_metrics_lists()
                    continue

                # 检查批次处理器的状态
                # 注意：这里假设从批处理器中检查批次状态的方法存在，实际可能需要调整
                processor_stats = self.batch_processor.get_stats()

                # 检查批次是否已完成
                # 这里是简化的检查，实际实现可能需要更复杂的逻辑
                if processor_stats.get("active_batches", 0) == 0:
                    # 假设批次已完成
                    batch.state = BatchState.COMPLETED
                    batch.end_time = current_time

                    # 计算处理时间
                    processing_time = batch.end_time - batch.start_time

                    # 移动到完成批次
                    del self.active_batches[batch_id]
                    self.completed_batches[batch_id] = batch

                    # 更新指标
                    self.metrics["total_completed"] += 1
                    self._update_metrics("response_time", processing_time)
                    self._update_metrics("batch_size", batch.actual_size)

                    # 计算吞吐量
                    total_time = current_time - self.metrics.get("start_time", current_time)
                    if total_time > 0:
                        total_requests = sum(size for size in self.metrics["batch_sizes"])
                        self.metrics["throughput"] = total_requests / total_time

                    logger.debug(
                        f"批次完成(ID: {batch_id}, 大小: {batch.actual_size}, "
                        f"处理时间: {processing_time:.2f}s)"
                    )

                    # 限制完成批次的数量
                    self._limit_completed_batches()

    def _calculate_wait_time(self) -> float:
        """
        计算下一次调度检查的等待时间

        Returns:
            等待时间(秒)
        """
        if self.config.strategy == SchedulingStrategy.INTERVAL:
            # 固定时间间隔策略
            return self.tuning_state["current_interval"]

        if self.config.strategy == SchedulingStrategy.ADAPTIVE:
            # 自适应策略 - 根据队列状态动态调整
            collector_stats = self.collector.get_stats()
            pending_requests = collector_stats.get("total_pending", 0)

            # 队列中的请求越多，等待时间越短
            if pending_requests >= self.tuning_state["current_max_batch_size"]:
                return max(0.1, self.tuning_state["current_interval"] / 2)
            if pending_requests >= self.config.threshold:
                return max(0.2, self.tuning_state["current_interval"] * 0.75)
            return self.tuning_state["current_interval"]

        if self.config.strategy == SchedulingStrategy.RESOURCE_AWARE:
            # 资源感知策略 - 根据资源使用情况
            cpu_usage = self.metrics["resource_usage"]["cpu"]
            cpu_threshold = self.config.resource_thresholds.get("cpu", 80.0)

            # CPU使用率高时增加等待时间
            if cpu_usage > cpu_threshold:
                return min(5.0, self.tuning_state["current_interval"] * 1.5)
            return self.tuning_state["current_interval"]

        if self.config.strategy == SchedulingStrategy.HYBRID:
            # 混合策略 - 结合多种因素
            collector_stats = self.collector.get_stats()
            pending_requests = collector_stats.get("total_pending", 0)

            # 检查是否有高优先级请求
            has_high_priority = False
            for priority in [RequestPriority.CRITICAL, RequestPriority.HIGH]:
                if collector_stats.get("queue_sizes", {}).get(priority.name, 0) > 0:
                    has_high_priority = True
                    break

            # 有高优先级请求，减少等待时间
            if has_high_priority:
                return max(0.1, self.tuning_state["current_interval"] / 2)

            # 队列中的请求很多，减少等待时间
            if pending_requests >= self.tuning_state["current_max_batch_size"]:
                return max(0.2, self.tuning_state["current_interval"] * 0.75)

            # 正常等待
            return self.tuning_state["current_interval"]

        # 默认等待时间
        return self.config.interval

    def _update_metrics(self, metric_name: str, value: Union[int, float]) -> None:
        """
        更新性能指标

        Args:
            metric_name: 指标名称
            value: 指标值
        """
        with self.scheduler_lock:
            if metric_name == "batch_size":
                self.metrics["batch_sizes"].append(value)
                # 计算平均值
                self.metrics["avg_batch_size"] = sum(self.metrics["batch_sizes"]) / len(
                    self.metrics["batch_sizes"]
                )

            elif metric_name == "response_time":
                self.metrics["response_times"].append(value)
                # 计算平均值
                self.metrics["avg_response_time"] = sum(self.metrics["response_times"]) / len(
                    self.metrics["response_times"]
                )

            elif metric_name == "waiting_time":
                # 使用指数移动平均
                alpha = 0.1
                if (
                    "avg_waiting_time" not in self.metrics
                    or self.metrics["avg_waiting_time"] == 0.0
                ):
                    self.metrics["avg_waiting_time"] = value
                else:
                    self.metrics["avg_waiting_time"] = (1 - alpha) * self.metrics[
                        "avg_waiting_time"
                    ] + alpha * value

            # 限制列表长度
            self._limit_metrics_lists()

    def _limit_metrics_lists(self) -> None:
        """限制指标列表的长度"""
        window = self.config.metrics_window

        if len(self.metrics["batch_sizes"]) > window:
            self.metrics["batch_sizes"] = self.metrics["batch_sizes"][-window:]

        if len(self.metrics["response_times"]) > window:
            self.metrics["response_times"] = self.metrics["response_times"][-window:]

        if len(self.metrics["errors"]) > window:
            self.metrics["errors"] = self.metrics["errors"][-window:]

    def _limit_completed_batches(self) -> None:
        """限制已完成批次的数量"""
        max_completed = 100
        if len(self.completed_batches) > max_completed:
            # 删除最旧的批次
            oldest_batches = sorted(
                self.completed_batches.items(), key=lambda x: x[1].scheduled_time
            )[: len(self.completed_batches) - max_completed]

            for batch_id, _ in oldest_batches:
                del self.completed_batches[batch_id]

    def _auto_tune(self) -> None:
        """自动调优调度参数"""
        # 检查是否应该进行调优
        current_time = time.time()
        tuning_interval = 60  # 1分钟

        if current_time - self.tuning_state["last_tuning_time"] < tuning_interval:
            return

        with self.scheduler_lock:
            # 重置调优时间
            self.tuning_state["last_tuning_time"] = current_time

            # 检查是否有足够的数据进行调优
            if len(self.metrics["response_times"]) < 5:
                return

            # 分析当前性能
            avg_response_time = self.metrics["avg_response_time"]
            avg_batch_size = self.metrics["avg_batch_size"]
            throughput = self.metrics["throughput"]

            # 调整批次大小
            if avg_response_time > 5.0 and avg_batch_size > self.config.min_batch_size * 1.5:
                # 响应时间过长，减小批次大小
                new_batch_size = max(
                    self.config.min_batch_size,
                    int(self.tuning_state["current_max_batch_size"] * 0.9),
                )
                logger.info(
                    f"响应时间过长，减小批次大小: {self.tuning_state['current_max_batch_size']} -> {new_batch_size}"
                )
                self.tuning_state["current_max_batch_size"] = new_batch_size

            elif avg_response_time < 1.0 and throughput < 100:
                # 响应时间短，增加批次大小
                new_batch_size = min(
                    self.config.max_batch_size,
                    int(self.tuning_state["current_max_batch_size"] * 1.1) + 1,
                )
                logger.info(
                    f"响应时间短，增加批次大小: {self.tuning_state['current_max_batch_size']} -> {new_batch_size}"
                )
                self.tuning_state["current_max_batch_size"] = new_batch_size

            # 调整调度间隔
            collector_stats = self.collector.get_stats()
            pending_requests = collector_stats.get("total_pending", 0)

            if pending_requests > self.tuning_state["current_max_batch_size"] * 2:
                # 队列堆积，减少间隔
                new_interval = max(0.1, self.tuning_state["current_interval"] * 0.9)
                logger.info(
                    f"队列堆积，减少调度间隔: {self.tuning_state['current_interval']:.2f}s -> {new_interval:.2f}s"
                )
                self.tuning_state["current_interval"] = new_interval

            elif pending_requests < self.config.min_batch_size and self.metrics["throughput"] < 10:
                # 队列几乎为空且吞吐量低，增加间隔
                new_interval = min(5.0, self.tuning_state["current_interval"] * 1.1)
                logger.info(
                    f"队列几乎为空，增加调度间隔: {self.tuning_state['current_interval']:.2f}s -> {new_interval:.2f}s"
                )
                self.tuning_state["current_interval"] = new_interval

    def submit(
        self,
        data: T,
        priority: RequestPriority = RequestPriority.NORMAL,
        source_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        提交请求

        Args:
            data: 请求数据
            priority: 请求优先级
            source_id: 来源ID
            metadata: 请求元数据

        Returns:
            请求ID
        """
        # 更新最后活动时间
        self.last_activity_time = time.time()

        # 提交到收集器
        request_id = self.collector.collect(
            data=data, priority=priority, source_id=source_id, metadata=metadata
        )

        # 通知调度线程
        self.scheduler_event.set()

        return request_id

    def get_result(
        self, request_id: str, timeout: Optional[float] = None
    ) -> Tuple[bool, Optional[R], Optional[Exception]]:
        """
        获取请求结果

        Args:
            request_id: 请求ID
            timeout: 超时时间(秒)

        Returns:
            元组(是否完成, 结果, 错误)
        """
        # 获取请求
        request = self.collector.get_request(request_id)
        if not request:
            return (False, None, Exception(f"请求ID {request_id} 不存在"))

        # 检查批次ID
        if not request.batch_id:
            # 请求尚未分配到批次
            if timeout is not None:
                # 等待分配批次
                end_time = time.time() + timeout
                while time.time() < end_time:
                    # 重新获取请求，检查是否已分配批次
                    request = self.collector.get_request(request_id)
                    if request and request.batch_id:
                        break
                    time.sleep(0.01)

            # 仍未分配批次
            if not request.batch_id:
                return (False, None, None)

        # 请求已完成
        if request.state == RequestState.COMPLETED:
            return (True, request.result, None)

        # 请求失败
        if request.state == RequestState.FAILED:
            return (True, None, request.error)

        # 设置超时时间
        end_time = time.time() + timeout if timeout is not None else None

        # 等待结果
        while True:
            # 检查是否超时
            if end_time is not None and time.time() > end_time:
                return (False, None, None)

            # 重新获取请求状态
            request = self.collector.get_request(request_id)

            # 请求已完成
            if request.state == RequestState.COMPLETED:
                return (True, request.result, None)

            # 请求失败
            if request.state == RequestState.FAILED:
                return (True, None, request.error)

            # 短暂暂停避免过度CPU使用
            time.sleep(0.01)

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
        self.collector.register_source(source_id, name, quota, metadata)

    def get_stats(self) -> Dict[str, Any]:
        """
        获取调度器统计信息

        Returns:
            统计信息字典
        """
        with self.scheduler_lock:
            # 合并多个统计信息
            stats = {
                "scheduler": {
                    "strategy": self.config.strategy.value,
                    "current_max_batch_size": self.tuning_state["current_max_batch_size"],
                    "current_interval": self.tuning_state["current_interval"],
                    "scheduled_batches": len(self.scheduled_batches),
                    "active_batches": len(self.active_batches),
                    "completed_batches": len(self.completed_batches),
                    "uptime": time.time() - self.metrics.get("start_time", time.time()),
                },
                "metrics": self.metrics.copy(),
                "collector": self.collector.get_stats(),
                "processor": self.batch_processor.get_stats(),
            }
            return stats

    def get_tuning_stats(self) -> Dict[str, Any]:
        """
        获取调优统计信息

        Returns:
            调优统计信息字典
        """
        with self.scheduler_lock:
            return {
                "tuning_enabled": self.config.enable_auto_tuning,
                "last_tuning_time": self.tuning_state["last_tuning_time"],
                "current_max_batch_size": self.tuning_state["current_max_batch_size"],
                "original_max_batch_size": self.config.max_batch_size,
                "current_interval": self.tuning_state["current_interval"],
                "original_interval": self.config.interval,
                "optimal_batch_size": self.tuning_state["optimal_batch_size"],
                "optimal_interval": self.tuning_state["optimal_interval"],
                "performance": {
                    "avg_response_time": self.metrics["avg_response_time"],
                    "throughput": self.metrics["throughput"],
                    "avg_batch_size": self.metrics["avg_batch_size"],
                },
            }

    def stop(self) -> None:
        """停止调度器"""
        # 设置停止信号
        self.stop_signal.set()
        self.scheduler_event.set()  # 唤醒线程

        # 等待线程结束
        if self.scheduler_thread and self.scheduler_thread.is_alive():
            self.scheduler_thread.join(timeout=2.0)
            logger.info("调度线程已停止")

        if self.resource_monitor_thread and self.resource_monitor_thread.is_alive():
            self.resource_monitor_thread.join(timeout=2.0)
            logger.info("资源监控线程已停止")

        # 停止批处理器
        self.batch_processor.stop()

    def __del__(self) -> None:
        """析构方法"""
        self.stop()


# 使用示例
if __name__ == "__main__":
    # 定义简单的批处理函数(仅用于演示)
    def demo_processor(requests: List[str]) -> List[str]:
        """示例处理器，将字符串请求转为大写并添加时间戳"""
        time.sleep(0.5)  # 模拟处理时间
        return [f"{req.upper()}-{time.time()}" for req in requests]

    # 创建调度器
    scheduler_config = SchedulerConfig(
        strategy=SchedulingStrategy.ADAPTIVE,
        interval=1.0,
        threshold=5,
        min_batch_size=2,
        max_batch_size=10,
    )

    scheduler = BatchScheduler(processor=demo_processor, scheduler_config=scheduler_config)

    # 注册来源
    scheduler.register_source("test_source", "测试来源", quota=100)

    try:
        # 提交测试请求
        request_ids = []
        for i in range(20):
            # 使用不同优先级
            if i % 10 == 0:
                priority = RequestPriority.CRITICAL
            elif i % 5 == 0:
                priority = RequestPriority.HIGH
            else:
                priority = RequestPriority.NORMAL

            request_id = scheduler.submit(
                data=f"测试请求-{i}", priority=priority, source_id="test_source"
            )
            request_ids.append(request_id)
            print(f"已提交请求: {request_id}, 优先级: {priority.name}")

            # 模拟请求间隔
            time.sleep(0.1)

        # 等待所有请求完成
        print("\n等待请求处理...")
        for request_id in request_ids:
            is_done, result, error = scheduler.get_result(request_id, timeout=10.0)
            if is_done:
                if error:
                    print(f"请求 {request_id} 失败: {error}")
                else:
                    print(f"请求 {request_id} 结果: {result}")
            else:
                print(f"请求 {request_id} 未在超时内完成")

        # 打印统计信息
        print("\n调度器统计:")
        stats = scheduler.get_stats()
        print(f"调度策略: {stats['scheduler']['strategy']}")
        print(f"批次大小: {stats['scheduler']['current_max_batch_size']}")
        print(f"调度间隔: {stats['scheduler']['current_interval']:.2f}s")
        print(f"已调度批次: {stats['metrics']['total_scheduled']}")
        print(f"已完成批次: {stats['metrics']['total_completed']}")
        print(f"平均响应时间: {stats['metrics']['avg_response_time']:.2f}s")
        print(f"吞吐量: {stats['metrics']['throughput']:.2f}请求/秒")

    finally:
        # 停止调度器
        scheduler.stop()
