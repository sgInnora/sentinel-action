#!/usr/bin/env python3
"""
资源监控模块

本模块提供系统资源使用情况的监控功能，包括CPU、内存、磁盘和网络使用情况。

作者: Claude
日期: 2025-04-15
"""

import asyncio
import logging
import os
import platform
import threading
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger("ResourceMonitor")

try:
    import psutil

    PSUTIL_AVAILABLE = True
except ImportError:
    logger.warning("psutil库不可用，资源监控功能将受限。建议安装psutil: pip install psutil")
    PSUTIL_AVAILABLE = False


class ResourceMonitor:
    """系统资源监控类"""

    def __init__(self, interval: float = 1.0, history_size: int = 60) -> None:
        """
        初始化资源监控器

        Args:
            interval: 监控间隔时间（秒）
            history_size: 保留的历史记录数量
        """
        self.interval = interval
        self.history_size = history_size

        # 记录历史数据
        self.cpu_history = []
        self.memory_history = []
        self.disk_history = []
        self.network_history = []

        # 当前状态
        self.current_stats = {
            "cpu": {"usage": 0.0, "count": os.cpu_count() or 1},
            "memory": {"used": 0, "total": 0, "percent": 0.0},
            "disk": {"used": 0, "total": 0, "percent": 0.0},
            "network": {"sent": 0, "received": 0, "sent_speed": 0, "received_speed": 0},
        }

        # 上次网络统计
        self.last_network_stats = None
        self.last_network_time = time.time()

        # 监控线程
        self.monitor_thread = None
        self.stop_event = threading.Event()

        # 回调函数列表
        self.callbacks = []

        # 启动时自动获取一次初始数据
        self.update_stats()

    def start_monitoring(self) -> None:
        """启动后台监控线程"""
        if self.monitor_thread is not None and self.monitor_thread.is_alive():
            logger.warning("监控线程已在运行")
            return

        self.stop_event.clear()
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        logger.info(f"资源监控线程已启动，监控间隔: {self.interval}秒")

    def stop_monitoring(self) -> None:
        """停止后台监控线程"""
        if self.monitor_thread is None or not self.monitor_thread.is_alive():
            logger.warning("监控线程未运行")
            return

        self.stop_event.set()
        self.monitor_thread.join(timeout=2.0)
        logger.info("资源监控线程已停止")

    def _monitor_loop(self) -> None:
        """监控线程主循环"""
        while not self.stop_event.is_set():
            try:
                self.update_stats()

                # 调用回调函数
                stats = self.get_current_stats()
                for callback in self.callbacks:
                    try:
                        callback(stats)
                    except Exception as e:
                        logger.error(f"调用资源监控回调函数时出错: {e}")
            except Exception as e:
                logger.error(f"监控资源使用情况时出错: {e}")

            # 等待下一个监控间隔
            self.stop_event.wait(self.interval)

    def add_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        添加资源状态更新回调函数

        Args:
            callback: 回调函数，接收当前资源状态字典作为参数
        """
        if callback not in self.callbacks:
            self.callbacks.append(callback)

    def remove_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """
        移除资源状态更新回调函数

        Args:
            callback: 要移除的回调函数
        """
        if callback in self.callbacks:
            self.callbacks.remove(callback)

    def update_stats(self) -> Dict[str, Any]:
        """
        更新当前资源使用统计信息

        Returns:
            更新后的资源统计信息
        """
        if PSUTIL_AVAILABLE:
            # 更新CPU使用率
            self.current_stats["cpu"]["usage"] = psutil.cpu_percent(interval=None)

            # 更新内存使用情况
            memory = psutil.virtual_memory()
            self.current_stats["memory"]["used"] = memory.used
            self.current_stats["memory"]["total"] = memory.total
            self.current_stats["memory"]["percent"] = memory.percent

            # 更新磁盘使用情况
            disk = psutil.disk_usage("/")
            self.current_stats["disk"]["used"] = disk.used
            self.current_stats["disk"]["total"] = disk.total
            self.current_stats["disk"]["percent"] = disk.percent

            # 更新网络使用情况
            net_io = psutil.net_io_counters()
            current_time = time.time()

            if self.last_network_stats is not None:
                # 计算网络速度
                time_diff = current_time - self.last_network_time
                if time_diff > 0:
                    sent_diff = net_io.bytes_sent - self.last_network_stats.bytes_sent
                    recv_diff = net_io.bytes_recv - self.last_network_stats.bytes_recv

                    self.current_stats["network"]["sent_speed"] = sent_diff / time_diff
                    self.current_stats["network"]["received_speed"] = recv_diff / time_diff

            self.current_stats["network"]["sent"] = net_io.bytes_sent
            self.current_stats["network"]["received"] = net_io.bytes_recv

            self.last_network_stats = net_io
            self.last_network_time = current_time
        else:
            # 简单的CPU使用率估计（在没有psutil时）
            try:
                if platform.system() == "Linux":
                    with open("/proc/stat", encoding="utf-8") as f:
                        cpu_line = f.readline().strip().split()
                        user = float(cpu_line[1])
                        nice = float(cpu_line[2])
                        system = float(cpu_line[3])
                        idle = float(cpu_line[4])
                        total = user + nice + system + idle
                        self.current_stats["cpu"]["usage"] = 100 * (1 - idle / total)
                else:
                    # 在其他平台上，使用简单估计
                    self.current_stats["cpu"]["usage"] = 50.0  # 默认值
            except Exception as e:
                logger.error(f"无法估计CPU使用率: {e}")
                self.current_stats["cpu"]["usage"] = 0.0

        # 更新历史记录
        self._update_history()

        return self.current_stats

    def _update_history(self) -> None:
        """更新历史记录"""
        current_time = time.time()

        # 添加CPU历史记录
        self.cpu_history.append({"time": current_time, "usage": self.current_stats["cpu"]["usage"]})

        # 添加内存历史记录
        self.memory_history.append(
            {
                "time": current_time,
                "used": self.current_stats["memory"]["used"],
                "percent": self.current_stats["memory"]["percent"],
            }
        )

        # 添加磁盘历史记录
        self.disk_history.append(
            {
                "time": current_time,
                "used": self.current_stats["disk"]["used"],
                "percent": self.current_stats["disk"]["percent"],
            }
        )

        # 添加网络历史记录
        self.network_history.append(
            {
                "time": current_time,
                "sent_speed": self.current_stats["network"]["sent_speed"],
                "received_speed": self.current_stats["network"]["received_speed"],
            }
        )

        # 限制历史记录大小
        if len(self.cpu_history) > self.history_size:
            self.cpu_history = self.cpu_history[-self.history_size :]

        if len(self.memory_history) > self.history_size:
            self.memory_history = self.memory_history[-self.history_size :]

        if len(self.disk_history) > self.history_size:
            self.disk_history = self.disk_history[-self.history_size :]

        if len(self.network_history) > self.history_size:
            self.network_history = self.network_history[-self.history_size :]

    def get_current_stats(self) -> Dict[str, Any]:
        """
        获取当前资源使用统计信息

        Returns:
            当前资源统计信息
        """
        return self.current_stats

    def get_cpu_history(self) -> List[Dict[str, Any]]:
        """
        获取CPU使用历史记录

        Returns:
            CPU使用历史记录列表
        """
        return self.cpu_history

    def get_memory_history(self) -> List[Dict[str, Any]]:
        """
        获取内存使用历史记录

        Returns:
            内存使用历史记录列表
        """
        return self.memory_history

    def get_disk_history(self) -> List[Dict[str, Any]]:
        """
        获取磁盘使用历史记录

        Returns:
            磁盘使用历史记录列表
        """
        return self.disk_history

    def get_network_history(self) -> List[Dict[str, Any]]:
        """
        获取网络使用历史记录

        Returns:
            网络使用历史记录列表
        """
        return self.network_history

    def get_resource_usage_summary(self) -> Dict[str, Any]:
        """
        获取资源使用摘要

        Returns:
            资源使用摘要字典
        """
        # 计算CPU使用率平均值
        if self.cpu_history:
            avg_cpu = sum(entry["usage"] for entry in self.cpu_history) / len(self.cpu_history)
        else:
            avg_cpu = 0.0

        # 计算内存使用率平均值
        if self.memory_history:
            avg_memory = sum(entry["percent"] for entry in self.memory_history) / len(
                self.memory_history
            )
        else:
            avg_memory = 0.0

        # 计算磁盘使用率平均值
        if self.disk_history:
            avg_disk = sum(entry["percent"] for entry in self.disk_history) / len(self.disk_history)
        else:
            avg_disk = 0.0

        # 计算网络使用率平均值
        if self.network_history:
            avg_sent = sum(entry["sent_speed"] for entry in self.network_history) / len(
                self.network_history
            )
            avg_received = sum(entry["received_speed"] for entry in self.network_history) / len(
                self.network_history
            )
        else:
            avg_sent = 0.0
            avg_received = 0.0

        return {
            "cpu": {
                "current": self.current_stats["cpu"]["usage"],
                "average": avg_cpu,
                "max": (
                    max([entry["usage"] for entry in self.cpu_history]) if self.cpu_history else 0.0
                ),
                "count": self.current_stats["cpu"]["count"],
            },
            "memory": {
                "current_percent": self.current_stats["memory"]["percent"],
                "average_percent": avg_memory,
                "total_bytes": self.current_stats["memory"]["total"],
                "used_bytes": self.current_stats["memory"]["used"],
            },
            "disk": {
                "current_percent": self.current_stats["disk"]["percent"],
                "average_percent": avg_disk,
                "total_bytes": self.current_stats["disk"]["total"],
                "used_bytes": self.current_stats["disk"]["used"],
            },
            "network": {
                "current_sent_speed": self.current_stats["network"]["sent_speed"],
                "current_received_speed": self.current_stats["network"]["received_speed"],
                "average_sent_speed": avg_sent,
                "average_received_speed": avg_received,
                "total_sent": self.current_stats["network"]["sent"],
                "total_received": self.current_stats["network"]["received"],
            },
        }

    def get_available_resources(self) -> Dict[str, float]:
        """
        获取可用资源百分比

        Returns:
            包含各资源可用百分比的字典
        """
        return {
            "cpu": max(0.0, 100.0 - self.current_stats["cpu"]["usage"]),
            "memory": max(0.0, 100.0 - self.current_stats["memory"]["percent"]),
            "disk": max(0.0, 100.0 - self.current_stats["disk"]["percent"]),
        }

    def is_resource_available(
        self,
        cpu_threshold: float = 80.0,
        memory_threshold: float = 85.0,
        disk_threshold: float = 90.0,
    ) -> Tuple[bool, str]:
        """
        检查资源是否可用

        Args:
            cpu_threshold: CPU使用率阈值（百分比）
            memory_threshold: 内存使用率阈值（百分比）
            disk_threshold: 磁盘使用率阈值（百分比）

        Returns:
            (是否可用, 不可用原因)元组
        """
        # 检查CPU使用率
        if self.current_stats["cpu"]["usage"] > cpu_threshold:
            return (
                False,
                f"CPU使用率过高: {self.current_stats['cpu']['usage']:.1f}% > {cpu_threshold}%",
            )

        # 检查内存使用率
        if self.current_stats["memory"]["percent"] > memory_threshold:
            return (
                False,
                f"内存使用率过高: {self.current_stats['memory']['percent']:.1f}% > {memory_threshold}%",
            )

        # 检查磁盘使用率
        if self.current_stats["disk"]["percent"] > disk_threshold:
            return (
                False,
                f"磁盘使用率过高: {self.current_stats['disk']['percent']:.1f}% > {disk_threshold}%",
            )

        return True, ""

    def get_recommended_concurrency(self, max_concurrency: int = 10) -> int:
        """
        计算推荐的并发数量

        Args:
            max_concurrency: 最大允许的并发数量

        Returns:
            推荐的并发数量
        """
        # 基于CPU核心数和当前CPU使用率计算
        cpu_count = self.current_stats["cpu"]["count"]
        cpu_usage = self.current_stats["cpu"]["usage"]

        # 计算空闲的CPU核心数
        idle_cores = cpu_count * (1.0 - cpu_usage / 100.0)

        # 考虑内存使用情况
        memory_factor = 1.0 - (self.current_stats["memory"]["percent"] / 100.0)

        # 根据资源可用情况计算推荐并发数
        recommended = max(1, int(idle_cores * memory_factor))

        # 限制在最大并发数内
        return min(recommended, max_concurrency)


# 全局资源监控器实例
_global_resource_monitor = None


def get_resource_monitor() -> ResourceMonitor:
    """
    获取全局资源监控器实例

    Returns:
        ResourceMonitor实例
    """
    global _global_resource_monitor
    if _global_resource_monitor is None:
        _global_resource_monitor = ResourceMonitor()
    return _global_resource_monitor
