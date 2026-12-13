#!/usr/bin/env python3
"""
性能监控模块

提供功能用于监控和分析系统操作的性能指标，包括执行时间、内存使用和资源消耗。
可用于识别性能瓶颈和优化机会。
"""

import logging
import os
import statistics
import threading
import time
import traceback
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Dict, List, Optional, Set

import psutil


# 设置日志记录器
logger = logging.getLogger("sentinel.performance_monitor")


class OperationTimer:
    """操作计时器，用于跟踪单个操作的执行时间"""

    def __init__(self, name: str) -> None:
        """
        初始化操作计时器

        Args:
            name: 操作名称
        """
        self.name = name
        self.start_time = None
        self.end_time = None
        self.duration = None
        self.is_running = False
        self.memory_usage_start = None
        self.memory_usage_end = None

    def start(self) -> float:
        """
        开始计时

        Returns:
            开始时间戳
        """
        self.start_time = time.time()
        self.is_running = True

        # 记录内存使用
        try:
            self.memory_usage_start = psutil.Process(os.getpid()).memory_info().rss
        except Exception:
            self.memory_usage_start = None

        return self.start_time

    def stop(self) -> float:
        """
        停止计时

        Returns:
            持续时间（秒）
        """
        if not self.is_running:
            return 0.0

        self.end_time = time.time()
        self.duration = self.end_time - self.start_time
        self.is_running = False

        # 记录内存使用
        try:
            self.memory_usage_end = psutil.Process(os.getpid()).memory_info().rss
        except Exception:
            self.memory_usage_end = None

        return self.duration

    @property
    def elapsed(self) -> float:
        """
        获取已经过的时间

        Returns:
            已经过的时间（秒）
        """
        if not self.is_running:
            return self.duration or 0.0

        return time.time() - self.start_time

    @property
    def memory_delta(self) -> Optional[int]:
        """
        获取内存使用变化

        Returns:
            内存增长字节数，如果不可用则返回None
        """
        if self.memory_usage_start is None or self.memory_usage_end is None:
            return None

        return self.memory_usage_end - self.memory_usage_start

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            操作计时数据字典
        """
        return {
            "name": self.name,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.duration,
            "is_running": self.is_running,
            "memory_start": self.memory_usage_start,
            "memory_end": self.memory_usage_end,
            "memory_delta": self.memory_delta,
        }


class OperationContext:
    """操作上下文管理器，用于简化计时器使用"""

    def __init__(self, perf_monitor: "PerformanceMonitor", operation_name: str) -> None:
        """
        初始化操作上下文

        Args:
            perf_monitor: 性能监控器
            operation_name: 操作名称
        """
        self.perf_monitor = perf_monitor
        self.operation_name = operation_name
        self.timer_id = None

    def __enter__(self) -> "OperationContext":
        """上下文管理器入口"""
        self.timer_id = self.perf_monitor.start_timer(self.operation_name)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """上下文管理器退出"""
        if self.timer_id:
            self.perf_monitor.stop_timer(self.timer_id)


class PerformanceMonitor:
    """性能监控器，用于跟踪多个操作的性能指标"""

    def __init__(
        self, max_history: int = 1000, stats_interval: int = 3600, auto_log: bool = True
    ) -> None:
        """
        初始化性能监控器

        Args:
            max_history: 保留的历史记录最大数量
            stats_interval: 自动统计时间间隔（秒）
            auto_log: 是否自动记录性能日志
        """
        self.operations: Dict[str, List[OperationTimer]] = {}
        self.active_timers: Dict[str, OperationTimer] = {}
        self.max_history = max_history
        self.stats_interval = stats_interval
        self.auto_log = auto_log
        self.running = False
        self.stats_thread = None
        self.lock = threading.RLock()
        self.monitors: Dict[str, Dict[str, Any]] = {}

    def start(self) -> None:
        """启动性能监控"""
        if self.running:
            return

        self.running = True

        # 启动自动统计线程
        if self.auto_log:
            self.stats_thread = threading.Thread(target=self._stats_loop, daemon=True)
            self.stats_thread.start()
            logger.info("性能监控器已启动")

    def stop(self) -> None:
        """停止性能监控"""
        self.running = False

        if self.stats_thread and self.stats_thread.is_alive():
            self.stats_thread.join(timeout=1.0)

        # 停止所有计时器
        with self.lock:
            for timer_id, timer in list(self.active_timers.items()):
                timer.stop()
            self.active_timers.clear()

        logger.info("性能监控器已停止")

    def _stats_loop(self) -> None:
        """自动统计循环"""
        last_stats_time = time.time()

        while self.running:
            try:
                current_time = time.time()

                # 检查是否到达统计时间
                if current_time - last_stats_time >= self.stats_interval:
                    self.log_statistics()
                    last_stats_time = current_time

                # 记录当前资源使用情况
                if current_time - last_stats_time >= 60:  # 每分钟记录一次
                    self._log_resource_usage()

                # 睡眠一段时间
                time.sleep(10)

            except Exception as e:
                logger.error(f"性能统计循环出错: {e!s}")
                time.sleep(60)  # 出错后休息一分钟

    def _log_resource_usage(self) -> None:
        """记录当前资源使用情况"""
        try:
            process = psutil.Process(os.getpid())
            memory_info = process.memory_info()
            cpu_percent = process.cpu_percent(interval=0.1)

            logger.info(
                f"资源使用 - CPU: {cpu_percent:.1f}%, "
                f"内存: {memory_info.rss / (1024 * 1024):.1f} MB, "
                f"活动计时器: {len(self.active_timers)}"
            )
        except Exception:
            pass

    @contextmanager
    def track_operation(self, operation_name: str) -> "OperationContext":
        """
        跟踪操作执行时间的上下文管理器

        Args:
            operation_name: 操作名称

        Returns:
            操作上下文管理器
        """
        return OperationContext(self, operation_name)

    def start_timer(self, operation_name: str) -> str:
        """
        开始计时特定操作

        Args:
            operation_name: 操作名称

        Returns:
            计时器ID
        """
        with self.lock:
            timer_id = str(uuid.uuid4())
            timer = OperationTimer(operation_name)
            timer.start()
            self.active_timers[timer_id] = timer

            return timer_id

    def stop_timer(self, timer_id: str) -> Optional[float]:
        """
        停止计时特定操作

        Args:
            timer_id: 计时器ID

        Returns:
            操作持续时间（秒），如果计时器不存在则返回None
        """
        with self.lock:
            if timer_id not in self.active_timers:
                return None

            timer = self.active_timers.pop(timer_id)
            duration = timer.stop()

            # 保存到历史记录
            if timer.name not in self.operations:
                self.operations[timer.name] = []

            self.operations[timer.name].append(timer)

            # 限制历史记录数量
            if len(self.operations[timer.name]) > self.max_history:
                self.operations[timer.name] = self.operations[timer.name][-self.max_history :]

            return duration

    def start_monitor(self, monitor_id: str) -> str:
        """
        开始持续监控

        Args:
            monitor_id: 监控ID

        Returns:
            监控对象ID
        """
        with self.lock:
            self.monitors[monitor_id] = {
                "start_time": time.time(),
                "last_update": time.time(),
                "timers": {},
                "metrics": {},
            }

            return monitor_id

    def update_monitor(self, monitor_id: str, metrics: Dict[str, Any]) -> bool:
        """
        更新监控指标

        Args:
            monitor_id: 监控ID
            metrics: 指标字典

        Returns:
            是否成功更新
        """
        with self.lock:
            if monitor_id not in self.monitors:
                return False

            self.monitors[monitor_id]["last_update"] = time.time()
            self.monitors[monitor_id]["metrics"].update(metrics)

            return True

    def stop_monitor(self, monitor_id: str) -> Dict[str, Any]:
        """
        停止监控

        Args:
            monitor_id: 监控ID

        Returns:
            监控结果字典
        """
        with self.lock:
            if monitor_id not in self.monitors:
                return {}

            monitor = self.monitors.pop(monitor_id)
            monitor["end_time"] = time.time()
            monitor["duration"] = monitor["end_time"] - monitor["start_time"]

            # 停止所有相关计时器
            for timer_id in list(monitor["timers"].keys()):
                if timer_id in self.active_timers:
                    self.stop_timer(timer_id)

            return monitor

    def get_statistics(self, operation_name: Optional[str] = None) -> Dict[str, Any]:
        """
        获取操作性能统计

        Args:
            operation_name: 操作名称，如果为None则返回所有操作的统计

        Returns:
            性能统计字典
        """
        with self.lock:
            stats = {}

            if operation_name:
                # 获取特定操作的统计
                if operation_name in self.operations:
                    stats[operation_name] = self._calculate_operation_stats(
                        self.operations[operation_name]
                    )
            else:
                # 获取所有操作的统计
                for op_name, timers in self.operations.items():
                    stats[op_name] = self._calculate_operation_stats(timers)

            return stats

    def _calculate_operation_stats(self, timers: List[OperationTimer]) -> Dict[str, Any]:
        """
        计算操作的统计指标

        Args:
            timers: 操作计时器列表

        Returns:
            统计指标字典
        """
        if not timers:
            return {
                "count": 0,
                "avg_duration": 0,
                "min_duration": 0,
                "max_duration": 0,
                "total_duration": 0,
                "memory_delta_avg": None,
            }

        # 收集持续时间和内存变化
        durations = [t.duration for t in timers if t.duration is not None]
        memory_deltas = [t.memory_delta for t in timers if t.memory_delta is not None]

        stats = {
            "count": len(timers),
            "avg_duration": statistics.mean(durations) if durations else 0,
            "min_duration": min(durations) if durations else 0,
            "max_duration": max(durations) if durations else 0,
            "total_duration": sum(durations) if durations else 0,
            "memory_delta_avg": statistics.mean(memory_deltas) if memory_deltas else None,
        }

        # 计算最近的趋势
        if len(durations) >= 5:
            recent_durations = durations[-5:]
            stats["recent_avg_duration"] = statistics.mean(recent_durations)
            stats["trend"] = "stable"

            if stats["recent_avg_duration"] < stats["avg_duration"] * 0.8:
                stats["trend"] = "improving"
            elif stats["recent_avg_duration"] > stats["avg_duration"] * 1.2:
                stats["trend"] = "degrading"

        return stats

    def log_statistics(self) -> None:
        """记录性能统计到日志"""
        stats = self.get_statistics()

        if not stats:
            logger.info("没有可用的性能统计")
            return

        logger.info("====== 性能统计 ======")

        for op_name, op_stats in stats.items():
            logger.info(
                f"{op_name}: {op_stats['count']}次调用, "
                f"平均: {op_stats['avg_duration']:.3f}秒, "
                f"最大: {op_stats['max_duration']:.3f}秒"
            )

            if "trend" in op_stats:
                logger.info(f"  趋势: {op_stats['trend']}")

            if op_stats.get("memory_delta_avg"):
                memory_mb = op_stats["memory_delta_avg"] / (1024 * 1024)
                logger.info(f"  平均内存变化: {memory_mb:.2f} MB")

        logger.info("=======================")

    def get_metrics(self) -> Dict[str, Any]:
        """
        获取完整性能指标

        Returns:
            性能指标字典
        """
        with self.lock:
            metrics = {
                "timestamp": datetime.now().isoformat(),
                "operations": self.get_statistics(),
                "active_timers": len(self.active_timers),
                "active_monitors": len(self.monitors),
            }

            # 添加系统资源指标
            try:
                process = psutil.Process(os.getpid())

                metrics["system"] = {
                    "cpu_percent": process.cpu_percent(interval=0.1),
                    "memory_usage_mb": process.memory_info().rss / (1024 * 1024),
                    "threads": process.num_threads(),
                    "open_files": len(process.open_files()),
                    "connections": len(process.connections()),
                    "uptime": time.time() - process.create_time(),
                }
            except Exception:
                metrics["system"] = {"error": "无法获取系统资源指标"}

            return metrics

    def reset_statistics(self, operation_name: Optional[str] = None) -> None:
        """
        重置性能统计

        Args:
            operation_name: 操作名称，如果为None则重置所有操作
        """
        with self.lock:
            if operation_name:
                # 重置特定操作
                if operation_name in self.operations:
                    self.operations[operation_name] = []
            else:
                # 重置所有操作
                self.operations.clear()

            logger.info(f"已重置性能统计: {operation_name or '所有操作'}")

    def get_slow_operations(self, threshold_seconds: float = 1.0) -> Dict[str, Any]:
        """
        获取慢操作列表

        Args:
            threshold_seconds: 慢操作阈值（秒）

        Returns:
            慢操作统计字典
        """
        with self.lock:
            slow_ops = {}

            for op_name, timers in self.operations.items():
                # 找出超过阈值的操作
                slow_timers = [t for t in timers if t.duration and t.duration > threshold_seconds]

                if slow_timers:
                    slow_ops[op_name] = {
                        "count": len(slow_timers),
                        "average": statistics.mean([t.duration for t in slow_timers]),
                        "max": max([t.duration for t in slow_timers]),
                        "percent": len(slow_timers) / len(timers) * 100 if timers else 0,
                        "recent": (
                            [t.duration for t in slow_timers[-5:]]
                            if len(slow_timers) >= 5
                            else None
                        ),
                    }

            return slow_ops

    def identify_bottlenecks(self) -> Dict[str, Any]:
        """
        识别性能瓶颈

        Returns:
            瓶颈分析字典
        """
        stats = self.get_statistics()
        slow_ops = self.get_slow_operations()

        # 计算总执行时间
        total_time = sum([op["total_duration"] for op in stats.values()])

        bottlenecks = {
            "total_execution_time": total_time,
            "hotspots": [],
            "slow_operations": [],
            "memory_issues": [],
        }

        # 识别热点（占用总时间比例最高的操作）
        for op_name, op_stats in stats.items():
            if total_time > 0:
                time_percent = (op_stats["total_duration"] / total_time) * 100

                if time_percent > 10:  # 占比超过10%的操作被视为热点
                    bottlenecks["hotspots"].append(
                        {
                            "operation": op_name,
                            "time_percent": time_percent,
                            "avg_duration": op_stats["avg_duration"],
                            "call_count": op_stats["count"],
                        }
                    )

        # 排序热点
        bottlenecks["hotspots"].sort(key=lambda x: x["time_percent"], reverse=True)

        # 添加慢操作
        for op_name, slow_stats in slow_ops.items():
            if slow_stats["percent"] > 5:  # 超过5%的调用是慢操作
                bottlenecks["slow_operations"].append(
                    {
                        "operation": op_name,
                        "slow_percent": slow_stats["percent"],
                        "avg_duration": slow_stats["average"],
                        "max_duration": slow_stats["max"],
                        "slow_count": slow_stats["count"],
                    }
                )

        # 排序慢操作
        bottlenecks["slow_operations"].sort(key=lambda x: x["slow_percent"], reverse=True)

        # 检查内存问题
        for op_name, op_stats in stats.items():
            if op_stats.get("memory_delta_avg") and op_stats["memory_delta_avg"] > 10 * 1024 * 1024:
                # 内存增长超过10MB的操作
                bottlenecks["memory_issues"].append(
                    {
                        "operation": op_name,
                        "memory_growth_mb": op_stats["memory_delta_avg"] / (1024 * 1024),
                        "call_count": op_stats["count"],
                    }
                )

        # 排序内存问题
        bottlenecks["memory_issues"].sort(key=lambda x: x["memory_growth_mb"], reverse=True)

        return bottlenecks


# 全局性能监控器单例
_global_monitor = None


def get_global_monitor() -> PerformanceMonitor:
    """
    获取全局性能监控器实例

    Returns:
        全局性能监控器
    """
    global _global_monitor

    if _global_monitor is None:
        _global_monitor = PerformanceMonitor()
        _global_monitor.start()

    return _global_monitor
