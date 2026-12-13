#!/usr/bin/env python3
"""
资源监控模块

提供系统资源使用监控功能，包括CPU、内存、磁盘使用情况的实时跟踪。
用于性能测试和基准测试，记录程序执行过程中的资源消耗。

作者: Claude
日期: 2025年4月17日
"""

import logging
import os
import platform
import sys
import threading
import time
from typing import Any, Dict, List, Optional

import psutil


# 配置日志
logger = logging.getLogger("sentinel.resource_monitor")


class ResourceMonitor:
    """资源监控器，跟踪CPU、内存和磁盘使用情况"""

    def __init__(
        self, interval: float = 0.5, record_history: bool = True, max_history_size: int = 1000
    ):
        """
        初始化资源监控器

        Args:
            interval: 资源监控间隔时间（秒）
            record_history: 是否记录历史数据
            max_history_size: 最大历史记录数
        """
        self.interval = interval
        self.record_history = record_history
        self.max_history_size = max_history_size

        # 初始化状态变量
        self._monitoring = False
        self._monitor_thread = None

        # 初始化数据存储
        self.current_usage = {
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "memory_mb": 0.0,
            "disk_percent": 0.0,
            "timestamp": 0.0,
        }

        # 峰值记录
        self.peak_usage = {
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "memory_mb": 0.0,
            "disk_percent": 0.0,
            "timestamp": 0.0,
        }

        # 历史数据
        self.usage_history = []

        # 累计数据
        self.cumulative_data = {
            "cpu_samples": [],
            "memory_samples": [],
            "disk_samples": [],
            "start_time": 0.0,
            "last_time": 0.0,
        }

        # 获取进程ID
        self.process = psutil.Process(os.getpid())

    def get_system_info(self) -> Dict[str, Any]:
        """
        获取系统信息

        Returns:
            系统信息字典
        """
        memory = psutil.virtual_memory()

        return {
            "os_info": platform.platform(),
            "python_version": sys.version.split()[0],
            "cpu_count": psutil.cpu_count(logical=True),
            "cpu_physical_count": psutil.cpu_count(logical=False),
            "cpu_info": platform.processor(),
            "memory_total_gb": memory.total / (1024**3),
            "memory_available_gb": memory.available / (1024**3),
            "disk_total_gb": psutil.disk_usage("/").total / (1024**3),
            "disk_free_gb": psutil.disk_usage("/").free / (1024**3),
        }

    def get_current_usage(self) -> Dict[str, float]:
        """
        获取当前资源使用情况

        Returns:
            当前资源使用情况字典
        """
        try:
            # 更新当前资源使用情况
            memory_info = self.process.memory_info()
            memory_mb = memory_info.rss / (1024**2)  # 转换为MB

            self.current_usage = {
                "cpu_percent": self.process.cpu_percent(interval=0.1),
                "memory_percent": self.process.memory_percent(),
                "memory_mb": memory_mb,
                "disk_percent": psutil.disk_usage("/").percent,
                "timestamp": time.time(),
            }

            # 更新峰值记录
            if self.current_usage["cpu_percent"] > self.peak_usage["cpu_percent"]:
                self.peak_usage["cpu_percent"] = self.current_usage["cpu_percent"]

            if self.current_usage["memory_mb"] > self.peak_usage["memory_mb"]:
                self.peak_usage["memory_mb"] = self.current_usage["memory_mb"]
                self.peak_usage["memory_percent"] = self.current_usage["memory_percent"]
                self.peak_usage["timestamp"] = self.current_usage["timestamp"]

            if self.current_usage["disk_percent"] > self.peak_usage["disk_percent"]:
                self.peak_usage["disk_percent"] = self.current_usage["disk_percent"]

            return self.current_usage

        except Exception as e:
            logger.error(f"获取资源使用情况时出错: {e!s}")
            return self.current_usage

    def _monitor_loop(self) -> None:
        """资源监控循环"""
        while self._monitoring:
            try:
                # 获取当前资源使用情况
                usage = self.get_current_usage()

                # 记录历史数据
                if self.record_history:
                    self.usage_history.append(usage.copy())

                    # 限制历史记录大小
                    if len(self.usage_history) > self.max_history_size:
                        self.usage_history = self.usage_history[-self.max_history_size :]

                # 累计数据采样
                self.cumulative_data["cpu_samples"].append(usage["cpu_percent"])
                self.cumulative_data["memory_samples"].append(usage["memory_mb"])
                self.cumulative_data["disk_samples"].append(usage["disk_percent"])
                self.cumulative_data["last_time"] = usage["timestamp"]

                # 等待下一个监控间隔
                time.sleep(self.interval)

            except Exception as e:
                logger.error(f"资源监控循环出错: {e!s}")
                time.sleep(self.interval)  # 发生错误时仍然等待

    def start_monitoring(self) -> None:
        """开始资源监控"""
        if self._monitoring:
            logger.warning("资源监控已经在运行")
            return

        # 重置状态和数据
        self._monitoring = True
        self.peak_usage = {
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "memory_mb": 0.0,
            "disk_percent": 0.0,
            "timestamp": 0.0,
        }
        self.usage_history = []
        self.cumulative_data = {
            "cpu_samples": [],
            "memory_samples": [],
            "disk_samples": [],
            "start_time": time.time(),
            "last_time": time.time(),
        }

        # 启动监控线程
        self._monitor_thread = threading.Thread(target=self._monitor_loop)
        self._monitor_thread.daemon = True  # 设为守护线程，主线程结束时自动结束
        self._monitor_thread.start()

        logger.debug("资源监控已启动")

    def stop_monitoring(self) -> Dict[str, Any]:
        """
        停止资源监控

        Returns:
            资源使用统计信息
        """
        if not self._monitoring:
            logger.warning("资源监控未运行")
            return self._get_empty_stats()

        # 停止监控
        self._monitoring = False

        # 等待线程结束
        if self._monitor_thread and self._monitor_thread.is_alive():
            self._monitor_thread.join(timeout=1.0)

        # 计算统计数据
        stats = self._calculate_stats()
        logger.debug("资源监控已停止")
        return stats

    def _get_empty_stats(self) -> Dict[str, Any]:
        """
        返回空的统计数据

        Returns:
            空的统计数据字典
        """
        return {
            "duration_seconds": 0.0,
            "avg_cpu_percent": 0.0,
            "max_cpu_percent": 0.0,
            "min_cpu_percent": 0.0,
            "avg_memory_mb": 0.0,
            "peak_memory_mb": 0.0,
            "min_memory_mb": 0.0,
            "avg_disk_percent": 0.0,
            "max_disk_percent": 0.0,
            "samples_count": 0,
        }

    def _calculate_stats(self) -> Dict[str, Any]:
        """
        计算资源使用统计信息

        Returns:
            统计信息字典
        """
        # 检查是否有样本数据
        if not self.cumulative_data["cpu_samples"]:
            return self._get_empty_stats()

        # 计算持续时间
        duration = self.cumulative_data["last_time"] - self.cumulative_data["start_time"]

        # 计算统计数据
        cpu_samples = self.cumulative_data["cpu_samples"]
        memory_samples = self.cumulative_data["memory_samples"]
        disk_samples = self.cumulative_data["disk_samples"]

        # 计算CPU使用率统计
        avg_cpu = sum(cpu_samples) / len(cpu_samples) if cpu_samples else 0.0
        max_cpu = max(cpu_samples) if cpu_samples else 0.0
        min_cpu = min(cpu_samples) if cpu_samples else 0.0

        # 计算内存使用统计
        avg_memory = sum(memory_samples) / len(memory_samples) if memory_samples else 0.0
        peak_memory = self.peak_usage["memory_mb"]
        min_memory = min(memory_samples) if memory_samples else 0.0

        # 计算磁盘使用率统计
        avg_disk = sum(disk_samples) / len(disk_samples) if disk_samples else 0.0
        max_disk = max(disk_samples) if disk_samples else 0.0

        return {
            "duration_seconds": duration,
            "avg_cpu_percent": avg_cpu,
            "max_cpu_percent": max_cpu,
            "min_cpu_percent": min_cpu,
            "avg_memory_mb": avg_memory,
            "peak_memory_mb": peak_memory,
            "min_memory_mb": min_memory,
            "avg_disk_percent": avg_disk,
            "max_disk_percent": max_disk,
            "samples_count": len(cpu_samples),
        }

    def get_usage_history(
        self, start_time: Optional[float] = None, end_time: Optional[float] = None
    ) -> List[Dict[str, float]]:
        """
        获取指定时间范围内的资源使用历史

        Args:
            start_time: 开始时间戳，如果为None则从头开始
            end_time: 结束时间戳，如果为None则到最新记录

        Returns:
            资源使用历史记录
        """
        if not self.usage_history:
            return []

        # 默认值
        if start_time is None:
            start_time = self.usage_history[0]["timestamp"]

        if end_time is None:
            end_time = float("inf")

        # 筛选记录
        filtered_history = [
            record for record in self.usage_history if start_time <= record["timestamp"] <= end_time
        ]

        return filtered_history

    def get_peak_usage(self) -> Dict[str, float]:
        """
        获取峰值资源使用情况

        Returns:
            峰值资源使用情况字典
        """
        return self.peak_usage

    def to_json(self) -> Dict[str, Any]:
        """
        转换为JSON可序列化格式

        Returns:
            JSON格式的数据
        """
        return {
            "current_usage": self.current_usage,
            "peak_usage": self.peak_usage,
            "statistics": self._calculate_stats(),
            "system_info": self.get_system_info(),
        }


# 示例使用方法
if __name__ == "__main__":
    # 设置日志级别
    logging.basicConfig(level=logging.INFO)

    # 创建资源监控器
    monitor = ResourceMonitor(interval=0.2)

    # 打印系统信息
    print("系统信息:")
    for key, value in monitor.get_system_info().items():
        print(f"  {key}: {value}")

    # 开始监控
    print("\n开始资源监控...")
    monitor.start_monitoring()

    # 模拟工作负载
    data = []
    for i in range(10):
        # 创建一些内存负载
        data.append(" " * 1000000)  # 分配约1MB内存
        print(f"增加内存负载 #{i + 1}")

        # 让CPU忙碌一会儿
        start = time.time()
        while time.time() - start < 0.1:
            sum([i * i for i in range(10000)])

        time.sleep(0.2)

        # 打印当前资源使用情况
        usage = monitor.get_current_usage()
        print(f"  CPU: {usage['cpu_percent']:.1f}%, 内存: {usage['memory_mb']:.1f}MB")

    # 停止监控并获取统计信息
    stats = monitor.stop_monitoring()

    # 清理内存
    data = []

    # 打印统计信息
    print("\n资源监控统计:")
    print(f"  持续时间: {stats['duration_seconds']:.2f}秒")
    print(f"  平均CPU使用率: {stats['avg_cpu_percent']:.2f}%")
    print(f"  最大CPU使用率: {stats['max_cpu_percent']:.2f}%")
    print(f"  平均内存使用: {stats['avg_memory_mb']:.2f}MB")
    print(f"  峰值内存使用: {stats['peak_memory_mb']:.2f}MB")
    print(f"  样本数量: {stats['samples_count']}")
