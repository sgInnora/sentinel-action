#!/usr/bin/env python3
"""
AI模型API批处理器
---------------

提供批量处理AI模型API请求的功能，将多个单独请求合并为批量请求，
减少API调用次数并提高性能。

设计原则:
1. 请求收集: 将多个请求收集在一个时间窗口或达到数量阈值时批量处理
2. 批处理调度: 根据资源状态和优先级动态调度批处理作业
3. 结果分发: 将批处理结果正确分发给各个原始请求
4. 错误处理: 当批处理部分失败时，提供合适的错误恢复和降级策略

作者: Claude
日期: 2025-05-19
"""

import asyncio
import json
import logging
import os
import re
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union


# 配置日志
logger = logging.getLogger(__name__)

# 类型变量定义
T = TypeVar("T")  # 请求类型
R = TypeVar("R")  # 响应类型


class RequestPriority(Enum):
    """请求优先级"""

    LOW = 0
    NORMAL = 1
    HIGH = 2
    CRITICAL = 3


class BatchStrategy(Enum):
    """批处理策略"""

    SIZE = "size"  # 基于大小的批处理
    TIME = "time"  # 基于时间的批处理
    HYBRID = "hybrid"  # 混合策略(同时考虑大小和时间)
    ADAPTIVE = "adaptive"  # 自适应策略(根据系统负载自动调整)


class RequestState(Enum):
    """请求状态"""

    PENDING = "pending"  # 等待中
    BATCHED = "batched"  # 已加入批处理
    PROCESSING = "processing"  # 处理中
    COMPLETED = "completed"  # 已完成
    FAILED = "failed"  # 失败


@dataclass
class BatchConfig:
    """批处理配置"""

    max_batch_size: int = 10
    """单批次最大请求数"""

    max_wait_time: float = 0.8
    """最大等待时间(秒)"""

    min_batch_size: int = 2
    """启动批处理的最小请求数"""

    strategy: BatchStrategy = BatchStrategy.HYBRID
    """批处理策略"""

    max_concurrent_batches: int = 5
    """最大并发批处理数"""

    timeout: float = 30.0
    """批处理超时时间(秒)"""

    retry_count: int = 1
    """批处理失败重试次数"""

    retry_delay: float = 1.0
    """重试延迟(秒)"""

    prioritize_by_wait_time: bool = True
    """是否基于等待时间优先级化"""

    execution_mode: str = "async"
    """执行模式: 'async' 或 'sync'"""


@dataclass
class BatchRequest[T]:
    """单个批处理请求"""

    request_id: str
    """请求ID"""

    data: T
    """请求数据"""

    priority: RequestPriority = RequestPriority.NORMAL
    """请求优先级"""

    created_at: float = field(default_factory=time.time)
    """创建时间"""

    state: RequestState = RequestState.PENDING
    """请求状态"""

    result: Optional[Any] = None
    """请求结果"""

    error: Optional[Exception] = None
    """请求错误"""

    batch_id: Optional[str] = None
    """所属批次ID"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """请求元数据"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        result = {
            "request_id": self.request_id,
            "priority": self.priority.name,
            "created_at": self.created_at,
            "state": self.state.name,
            "batch_id": self.batch_id,
        }

        # 添加数据的摘要(如果可能)
        try:
            if isinstance(self.data, dict):
                result["data_summary"] = {k: str(v)[:50] for k, v in self.data.items()}
            elif isinstance(self.data, str):
                result["data_summary"] = self.data[:50] + ("..." if len(self.data) > 50 else "")
            else:
                result["data_summary"] = str(self.data)[:50]
        except Exception:
            result["data_summary"] = "无法生成摘要"

        # 添加结果的摘要(如果有)
        if self.result is not None:
            try:
                if isinstance(self.result, dict):
                    result["result_summary"] = {k: str(v)[:50] for k, v in self.result.items()}
                elif isinstance(self.result, str):
                    result["result_summary"] = self.result[:50] + (
                        "..." if len(self.result) > 50 else ""
                    )
                else:
                    result["result_summary"] = str(self.result)[:50]
            except Exception:
                result["result_summary"] = "无法生成摘要"

        # 添加错误信息(如果有)
        if self.error is not None:
            result["error"] = str(self.error)

        return result


@dataclass
class BatchJob[T, R]:
    """批处理作业"""

    batch_id: str
    """批次ID"""

    requests: List[BatchRequest[T]]
    """批次中的请求列表"""

    processor: Callable[[List[T]], List[R]]
    """批处理处理器函数"""

    created_at: float = field(default_factory=time.time)
    """创建时间"""

    started_at: Optional[float] = None
    """开始处理时间"""

    completed_at: Optional[float] = None
    """完成时间"""

    state: str = "pending"
    """批次状态: pending, processing, completed, failed"""

    results: Optional[List[R]] = None
    """批处理结果"""

    error: Optional[Exception] = None
    """批处理错误"""

    retry_count: int = 0
    """已重试次数"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """批次元数据"""

    def mark_started(self) -> None:
        """标记为已开始"""
        self.started_at = time.time()
        self.state = "processing"

    def mark_completed(self, results: List[R]) -> None:
        """标记为已完成"""
        self.completed_at = time.time()
        self.state = "completed"
        self.results = results

    def mark_failed(self, error: Exception) -> None:
        """标记为失败"""
        self.completed_at = time.time()
        self.state = "failed"
        self.error = error

    @property
    def processing_time(self) -> Optional[float]:
        """处理时间(秒)"""
        if self.started_at is None:
            return None

        end_time = self.completed_at or time.time()
        return end_time - self.started_at

    @property
    def wait_time(self) -> float:
        """等待时间(秒)"""
        start_time = self.started_at or time.time()
        return start_time - self.created_at

    @property
    def total_time(self) -> Optional[float]:
        """总时间(秒)"""
        if self.completed_at is None:
            return None

        return self.completed_at - self.created_at

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "batch_id": self.batch_id,
            "request_count": len(self.requests),
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "state": self.state,
            "processing_time": self.processing_time,
            "wait_time": self.wait_time,
            "total_time": self.total_time,
            "retry_count": self.retry_count,
            "has_error": self.error is not None,
            "error": str(self.error) if self.error else None,
        }


class BatchProcessor[T, R]:
    """AI模型API批处理器"""

    def __init__(
        self, processor: Callable[[List[T]], List[R]], config: Optional[BatchConfig] = None
    ):
        """
        初始化批处理器

        Args:
            processor: 批处理处理器函数，接收请求列表，返回结果列表
            config: 批处理配置
        """
        self.processor = processor
        self.config = config or BatchConfig()

        # 队列和状态
        self.requests: Dict[str, BatchRequest[T]] = {}
        self.pending_requests: List[BatchRequest[T]] = []
        self.active_batches: Dict[str, BatchJob[T, R]] = {}
        self.completed_batches: Dict[str, BatchJob[T, R]] = {}

        # 异步处理
        self.processing_lock = threading.RLock()
        self.pending_event = threading.Event()
        self.processor_thread = None
        self.stop_signal = threading.Event()

        # 统计
        self.stats = {
            "total_requests": 0,
            "total_batches": 0,
            "successful_batches": 0,
            "failed_batches": 0,
            "avg_batch_size": 0,
            "avg_wait_time": 0.0,
            "avg_processing_time": 0.0,
            "total_errors": 0,
            "requests_per_second": 0.0,
            "start_time": time.time(),
        }

        # 启动处理线程(如果异步模式)
        if self.config.execution_mode == "async":
            self._start_processor_thread()

    def _start_processor_thread(self) -> None:
        """启动处理线程"""
        if self.processor_thread is not None and self.processor_thread.is_alive():
            return

        self.processor_thread = threading.Thread(
            target=self._processor_loop, daemon=True, name="BatchProcessorThread"
        )
        self.processor_thread.start()
        logger.info("批处理处理线程已启动")

    def _processor_loop(self) -> None:
        """处理线程主循环"""
        while not self.stop_signal.is_set():
            try:
                # 检查是否有足够的请求形成批次
                should_process = self._should_process_batch()

                if should_process:
                    # 创建和处理批次
                    self._create_and_process_batches()
                    # 重置事件(因为已经处理了待处理请求)
                    self.pending_event.clear()
                else:
                    # 等待新请求或超时
                    self.pending_event.wait(self.config.max_wait_time)
                    self.pending_event.clear()

                    # 即使没有足够的请求，但如果等待时间超过阈值也处理
                    if self._check_wait_time_threshold():
                        self._create_and_process_batches()

            except Exception as e:
                logger.error(f"批处理线程发生错误: {e}", exc_info=True)
                # 短暂暂停避免CPU过载
                time.sleep(0.1)

    def _should_process_batch(self) -> bool:
        """
        检查是否应该处理批次

        Returns:
            是否应该处理批次
        """
        with self.processing_lock:
            # 没有待处理请求
            if not self.pending_requests:
                return False

            # 已达到最小批次大小
            if len(self.pending_requests) >= self.config.min_batch_size:
                return True

            # 检查是否有等待时间长的请求
            current_time = time.time()
            oldest_request = min(self.pending_requests, key=lambda r: r.created_at, default=None)

            if (
                oldest_request
                and (current_time - oldest_request.created_at) >= self.config.max_wait_time
            ):
                return True

            return False

    def _check_wait_time_threshold(self) -> bool:
        """
        检查是否有请求等待时间超过阈值

        Returns:
            是否有请求等待时间超过阈值
        """
        with self.processing_lock:
            if not self.pending_requests:
                return False

            current_time = time.time()
            oldest_request = min(self.pending_requests, key=lambda r: r.created_at, default=None)

            return (
                oldest_request
                and (current_time - oldest_request.created_at) >= self.config.max_wait_time
            )

    def _create_and_process_batches(self) -> None:
        """创建并处理批次"""
        with self.processing_lock:
            # 检查是否超过最大并发批次
            if len(self.active_batches) >= self.config.max_concurrent_batches:
                logger.debug(f"已达到最大并发批次数 {self.config.max_concurrent_batches}，等待中")
                return

            # 没有请求可处理
            if not self.pending_requests:
                return

            # 按优先级排序
            self.pending_requests.sort(key=lambda r: (r.priority.value, r.created_at), reverse=True)

            # 确定当前批次大小
            remaining = min(len(self.pending_requests), self.config.max_batch_size)

            # 从队列中获取请求
            batch_requests = self.pending_requests[:remaining]
            self.pending_requests = self.pending_requests[remaining:]

            # 创建批次作业
            batch_id = str(uuid.uuid4())

            # 更新请求状态
            for request in batch_requests:
                request.state = RequestState.BATCHED
                request.batch_id = batch_id

            # 创建批处理作业
            batch_job = BatchJob(
                batch_id=batch_id, requests=batch_requests, processor=self.processor
            )

            # 添加到活动批次
            self.active_batches[batch_id] = batch_job
            self.stats["total_batches"] += 1

            # 启动处理
            self._process_batch(batch_job)

    def _process_batch(self, batch_job: BatchJob[T, R]) -> None:
        """
        处理批次

        Args:
            batch_job: 批处理作业
        """
        try:
            # 标记为处理中
            batch_job.mark_started()

            # 准备请求数据
            request_data = [request.data for request in batch_job.requests]

            # 更新请求状态
            for request in batch_job.requests:
                request.state = RequestState.PROCESSING

            # 处理批次
            try:
                # 调用处理器
                results = batch_job.processor(request_data)

                # 标记批次为完成
                batch_job.mark_completed(results)

                # 更新请求状态和结果
                for i, request in enumerate(batch_job.requests):
                    if i < len(results):
                        request.result = results[i]
                        request.state = RequestState.COMPLETED
                    else:
                        # 结果数量少于请求数量
                        request.error = Exception("批处理结果数量不足")
                        request.state = RequestState.FAILED

                # 更新统计信息
                self.stats["successful_batches"] += 1
                self._update_performance_stats(batch_job)

            except Exception as e:
                logger.error(f"批处理 {batch_job.batch_id} 失败: {e}", exc_info=True)

                # 标记批次为失败
                batch_job.mark_failed(e)

                # 更新请求状态
                for request in batch_job.requests:
                    request.error = e
                    request.state = RequestState.FAILED

                # 更新统计信息
                self.stats["failed_batches"] += 1
                self.stats["total_errors"] += 1

            # 无论成功失败，都移动到已完成列表
            with self.processing_lock:
                del self.active_batches[batch_job.batch_id]
                self.completed_batches[batch_job.batch_id] = batch_job

                # 限制已完成批次的数量
                max_completed = 100
                if len(self.completed_batches) > max_completed:
                    oldest_batch_id = min(
                        self.completed_batches.keys(),
                        key=lambda bid: self.completed_batches[bid].created_at,
                    )
                    del self.completed_batches[oldest_batch_id]

        except Exception as e:
            logger.error(f"处理批次 {batch_job.batch_id} 时发生未捕获的错误: {e}", exc_info=True)

    def _update_performance_stats(self, batch_job: BatchJob[T, R]) -> None:
        """
        更新性能统计信息

        Args:
            batch_job: 已完成的批处理作业
        """
        # 计算新的平均值
        alpha = 0.05  # 平滑因子

        # 更新平均批次大小
        new_avg_batch_size = (1 - alpha) * self.stats["avg_batch_size"] + alpha * len(
            batch_job.requests
        )
        self.stats["avg_batch_size"] = new_avg_batch_size

        # 更新平均等待时间
        if batch_job.wait_time:
            new_avg_wait_time = (1 - alpha) * self.stats[
                "avg_wait_time"
            ] + alpha * batch_job.wait_time
            self.stats["avg_wait_time"] = new_avg_wait_time

        # 更新平均处理时间
        if batch_job.processing_time:
            new_avg_processing_time = (1 - alpha) * self.stats[
                "avg_processing_time"
            ] + alpha * batch_job.processing_time
            self.stats["avg_processing_time"] = new_avg_processing_time

        # 更新每秒请求数
        elapsed = time.time() - self.stats["start_time"]
        if elapsed > 0:
            self.stats["requests_per_second"] = self.stats["total_requests"] / elapsed

    def submit(
        self,
        data: T,
        priority: RequestPriority = RequestPriority.NORMAL,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        提交请求到批处理器

        Args:
            data: 请求数据
            priority: 请求优先级
            metadata: 请求元数据

        Returns:
            请求ID，用于获取结果
        """
        request_id = str(uuid.uuid4())

        # 创建请求
        request = BatchRequest(
            request_id=request_id, data=data, priority=priority, metadata=metadata or {}
        )

        # 保存请求
        with self.processing_lock:
            self.requests[request_id] = request
            self.pending_requests.append(request)
            self.stats["total_requests"] += 1

        # 通知处理线程
        self.pending_event.set()

        return request_id

    def get_result(
        self, request_id: str, timeout: Optional[float] = None
    ) -> Tuple[bool, Optional[R], Optional[Exception]]:
        """
        获取请求结果

        Args:
            request_id: 请求ID
            timeout: 超时时间(秒)，None表示无限等待

        Returns:
            元组(是否完成, 结果, 错误)
        """
        if request_id not in self.requests:
            return (False, None, Exception(f"请求ID {request_id} 不存在"))

        request = self.requests[request_id]

        # 如果已完成，直接返回结果
        if request.state == RequestState.COMPLETED:
            return (True, request.result, None)

        if request.state == RequestState.FAILED:
            return (True, None, request.error)

        # 设置超时时间
        end_time = time.time() + timeout if timeout is not None else None

        # 等待结果
        while True:
            # 检查是否超时
            if end_time is not None and time.time() > end_time:
                return (False, None, None)

            # 检查状态
            if request.state == RequestState.COMPLETED:
                return (True, request.result, None)

            if request.state == RequestState.FAILED:
                return (True, None, request.error)

            # 短暂暂停避免过度CPU使用
            time.sleep(0.01)

    def get_request_status(self, request_id: str) -> Dict[str, Any]:
        """
        获取请求状态

        Args:
            request_id: 请求ID

        Returns:
            请求状态信息
        """
        if request_id not in self.requests:
            return {"error": f"请求ID {request_id} 不存在"}

        request = self.requests[request_id]
        return request.to_dict()

    def get_stats(self) -> Dict[str, Any]:
        """
        获取批处理器统计信息

        Returns:
            统计信息
        """
        with self.processing_lock:
            stats = self.stats.copy()
            stats.update(
                {
                    "pending_requests": len(self.pending_requests),
                    "active_batches": len(self.active_batches),
                    "completed_batches": len(self.completed_batches),
                    "execution_mode": self.config.execution_mode,
                    "max_batch_size": self.config.max_batch_size,
                    "max_wait_time": self.config.max_wait_time,
                    "uptime": time.time() - self.stats["start_time"],
                }
            )
            return stats

    def stop(self) -> None:
        """停止批处理器"""
        if self.processor_thread:
            self.stop_signal.set()
            self.pending_event.set()  # 唤醒线程
            self.processor_thread.join(timeout=2.0)
            logger.info("批处理处理线程已停止")

    def __del__(self) -> None:
        """析构方法"""
        self.stop()


# 定义异步批处理器
class AsyncBatchProcessor[T, R]:
    """异步AI模型API批处理器"""

    def __init__(
        self, processor: Callable[[List[T]], List[R]], config: Optional[BatchConfig] = None
    ):
        """
        初始化异步批处理器

        Args:
            processor: 批处理处理器函数，接收请求列表，返回结果列表
            config: 批处理配置
        """
        self.processor = processor
        self.config = config or BatchConfig()

        # 确保设置为异步模式
        self.config.execution_mode = "async"

        # 使用同步批处理器作为后端
        self.batch_processor = BatchProcessor(processor, self.config)

    async def submit_async(
        self,
        data: T,
        priority: RequestPriority = RequestPriority.NORMAL,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        异步提交请求

        Args:
            data: 请求数据
            priority: 请求优先级
            metadata: 请求元数据

        Returns:
            请求ID
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.batch_processor.submit(data, priority, metadata)
        )

    async def get_result_async(
        self, request_id: str, timeout: Optional[float] = None
    ) -> Tuple[bool, Optional[R], Optional[Exception]]:
        """
        异步获取结果

        Args:
            request_id: 请求ID
            timeout: 超时时间(秒)

        Returns:
            元组(是否完成, 结果, 错误)
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.batch_processor.get_result(request_id, timeout)
        )

    async def get_request_status_async(self, request_id: str) -> Dict[str, Any]:
        """
        异步获取请求状态

        Args:
            request_id: 请求ID

        Returns:
            请求状态信息
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.batch_processor.get_request_status(request_id)
        )

    async def get_stats_async(self) -> Dict[str, Any]:
        """
        异步获取统计信息

        Returns:
            统计信息
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self.batch_processor.get_stats)

    def stop(self) -> None:
        """停止批处理器"""
        self.batch_processor.stop()


# 使用示例
if __name__ == "__main__":
    # 定义简单的批处理函数(仅用于演示)
    def demo_processor(requests: List[str]) -> List[str]:
        """示例处理器，将字符串请求转为大写并添加时间戳"""
        time.sleep(0.5)  # 模拟处理时间
        return [f"{req.upper()}-{time.time()}" for req in requests]

    # 创建批处理器
    processor = BatchProcessor(demo_processor)

    # 提交测试请求
    request_ids = []
    for i in range(20):
        request_id = processor.submit(f"test-request-{i}")
        request_ids.append(request_id)
        time.sleep(0.1)  # 模拟请求间隔

    # 获取结果
    for request_id in request_ids:
        is_done, result, error = processor.get_result(request_id, timeout=5.0)
        if is_done:
            if error:
                print(f"请求 {request_id} 失败: {error}")
            else:
                print(f"请求 {request_id} 结果: {result}")
        else:
            print(f"请求 {request_id} 未在超时内完成")

    # 打印统计信息
    print("\n批处理器统计:")
    stats = processor.get_stats()
    for key, value in stats.items():
        print(f"  {key}: {value}")

    # 停止批处理器
    processor.stop()
