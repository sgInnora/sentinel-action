#!/usr/bin/env python3

"""
Radare2 内存优化器
================

提供Radare2分析过程中的内存优化功能，包括：
- 内存使用监控和控制
- 自动垃圾回收机制
- 分析数据分页管理
- 内存泄漏检测
- 资源自动释放
"""

import asyncio
import gc
import logging
import os
import threading
import time
import weakref
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Union

import psutil


@dataclass
class MemoryUsage:
    """内存使用情况"""

    total_memory: int  # 总内存 (bytes)
    available_memory: int  # 可用内存 (bytes)
    used_memory: int  # 已用内存 (bytes)
    process_memory: int  # 进程内存 (bytes)
    memory_percent: float  # 内存使用百分比
    timestamp: float  # 时间戳


@dataclass
class MemoryAlert:
    """内存告警"""

    alert_type: str  # 告警类型
    message: str  # 告警消息
    memory_usage: MemoryUsage  # 内存使用情况
    threshold: float  # 阈值
    timestamp: float  # 时间戳


class MemoryMonitor:
    """内存监控器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化内存监控器

        Args:
            config: 配置选项
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)

        # 监控配置
        self.warning_threshold = self.config.get("warning_threshold", 0.8)  # 80%
        self.critical_threshold = self.config.get("critical_threshold", 0.9)  # 90%
        self.monitor_interval = self.config.get("monitor_interval", 5.0)  # 5秒

        # 进程信息
        self.process = psutil.Process()

        # 监控状态
        self._monitoring = False
        self._monitor_task = None
        self._memory_history = []
        self._max_history_size = self.config.get("max_history_size", 100)

        # 回调函数
        self._warning_callbacks = []
        self._critical_callbacks = []

        # 统计信息
        self._total_alerts = 0
        self._warning_alerts = 0
        self._critical_alerts = 0

    async def start_monitoring(self) -> None:
        """开始内存监控"""
        if self._monitoring:
            return

        self._monitoring = True
        self._monitor_task = asyncio.create_task(self._monitor_loop())
        self.logger.info("内存监控已启动")

    async def stop_monitoring(self) -> None:
        """停止内存监控"""
        if not self._monitoring:
            return

        self._monitoring = False

        if self._monitor_task:
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError:
                pass

        self.logger.info("内存监控已停止")

    async def _monitor_loop(self) -> None:
        """监控循环"""
        while self._monitoring:
            try:
                # 获取内存使用情况
                memory_usage = self.get_memory_usage()

                # 记录历史
                self._record_memory_usage(memory_usage)

                # 检查阈值
                await self._check_thresholds(memory_usage)

                # 等待下次检查
                await asyncio.sleep(self.monitor_interval)

            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"内存监控循环出错: {e}")
                await asyncio.sleep(self.monitor_interval)

    def get_memory_usage(self) -> MemoryUsage:
        """获取当前内存使用情况"""
        # 系统内存信息
        system_memory = psutil.virtual_memory()

        # 进程内存信息
        process_memory = self.process.memory_info()

        return MemoryUsage(
            total_memory=system_memory.total,
            available_memory=system_memory.available,
            used_memory=system_memory.used,
            process_memory=process_memory.rss,
            memory_percent=system_memory.percent / 100.0,
            timestamp=time.time(),
        )

    def _record_memory_usage(self, usage: MemoryUsage) -> None:
        """记录内存使用历史"""
        self._memory_history.append(usage)

        # 限制历史记录大小
        if len(self._memory_history) > self._max_history_size:
            self._memory_history.pop(0)

    async def _check_thresholds(self, usage: MemoryUsage) -> None:
        """检查内存阈值"""
        if usage.memory_percent >= self.critical_threshold:
            # 严重告警
            alert = MemoryAlert(
                alert_type="critical",
                message=f"内存使用率达到 {usage.memory_percent:.1%}，超过严重阈值 {self.critical_threshold:.1%}",
                memory_usage=usage,
                threshold=self.critical_threshold,
                timestamp=time.time(),
            )

            await self._trigger_alert(alert)
            self._critical_alerts += 1

        elif usage.memory_percent >= self.warning_threshold:
            # 警告告警
            alert = MemoryAlert(
                alert_type="warning",
                message=f"内存使用率达到 {usage.memory_percent:.1%}，超过警告阈值 {self.warning_threshold:.1%}",
                memory_usage=usage,
                threshold=self.warning_threshold,
                timestamp=time.time(),
            )

            await self._trigger_alert(alert)
            self._warning_alerts += 1

        self._total_alerts = self._warning_alerts + self._critical_alerts

    async def _trigger_alert(self, alert: MemoryAlert) -> None:
        """触发内存告警"""
        self.logger.warning(f"内存告警: {alert.message}")

        # 调用回调函数
        callbacks = (
            self._critical_callbacks if alert.alert_type == "critical" else self._warning_callbacks
        )

        for callback in callbacks:
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(alert)
                else:
                    callback(alert)
            except Exception as e:
                self.logger.error(f"内存告警回调执行失败: {e}")

    def add_warning_callback(self, callback: Callable) -> None:
        """添加警告回调"""
        self._warning_callbacks.append(callback)

    def add_critical_callback(self, callback: Callable) -> None:
        """添加严重告警回调"""
        self._critical_callbacks.append(callback)

    def get_memory_stats(self) -> Dict[str, Any]:
        """获取内存统计信息"""
        current_usage = self.get_memory_usage()

        # 计算历史统计
        if self._memory_history:
            avg_usage = sum(u.memory_percent for u in self._memory_history) / len(
                self._memory_history
            )
            max_usage = max(u.memory_percent for u in self._memory_history)
            min_usage = min(u.memory_percent for u in self._memory_history)
        else:
            avg_usage = max_usage = min_usage = 0.0

        return {
            "current_usage": {
                "memory_percent": current_usage.memory_percent,
                "process_memory_mb": current_usage.process_memory / 1024 / 1024,
                "available_memory_mb": current_usage.available_memory / 1024 / 1024,
            },
            "thresholds": {"warning": self.warning_threshold, "critical": self.critical_threshold},
            "history_stats": {
                "average_usage": avg_usage,
                "max_usage": max_usage,
                "min_usage": min_usage,
                "history_size": len(self._memory_history),
            },
            "alert_stats": {
                "total_alerts": self._total_alerts,
                "warning_alerts": self._warning_alerts,
                "critical_alerts": self._critical_alerts,
            },
        }


class R2DataManager:
    """Radare2数据管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化数据管理器

        Args:
            config: 配置选项
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)

        # 数据存储
        self._analysis_cache = {}  # 分析结果缓存
        self._temp_data = {}  # 临时数据
        self._weak_refs = weakref.WeakValueDictionary()  # 弱引用

        # 缓存配置
        self.max_cache_size = self.config.get("max_cache_size", 100)
        self.max_temp_data_size = self.config.get("max_temp_data_size", 50)
        self.auto_cleanup_interval = self.config.get("auto_cleanup_interval", 60.0)

        # 清理任务
        self._cleanup_task = None
        self._cleanup_enabled = self.config.get("auto_cleanup", True)

        # 统计信息
        self._cache_hits = 0
        self._cache_misses = 0
        self._cleanup_count = 0

    async def start_auto_cleanup(self) -> None:
        """启动自动清理"""
        if not self._cleanup_enabled or self._cleanup_task:
            return

        self._cleanup_task = asyncio.create_task(self._cleanup_loop())
        self.logger.info("自动清理已启动")

    async def stop_auto_cleanup(self) -> None:
        """停止自动清理"""
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass
            self._cleanup_task = None

        self.logger.info("自动清理已停止")

    async def _cleanup_loop(self) -> None:
        """清理循环"""
        while True:
            try:
                await asyncio.sleep(self.auto_cleanup_interval)
                await self.cleanup_expired_data()
            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"自动清理出错: {e}")

    def store_analysis_result(self, key: str, result: Any, ttl: Optional[float] = None) -> None:
        """
        存储分析结果

        Args:
            key: 缓存键
            result: 分析结果
            ttl: 生存时间（秒）
        """
        # 检查缓存大小
        if len(self._analysis_cache) >= self.max_cache_size:
            self._evict_oldest_cache()

        # 存储结果
        timestamp = time.time()
        self._analysis_cache[key] = {
            "result": result,
            "timestamp": timestamp,
            "ttl": ttl,
            "access_count": 0,
        }

        self.logger.debug(f"存储分析结果: {key}")

    def get_analysis_result(self, key: str) -> Optional[Any]:
        """
        获取分析结果

        Args:
            key: 缓存键

        Returns:
            分析结果或None
        """
        if key in self._analysis_cache:
            cache_entry = self._analysis_cache[key]

            # 检查是否过期
            if cache_entry["ttl"]:
                elapsed = time.time() - cache_entry["timestamp"]
                if elapsed > cache_entry["ttl"]:
                    del self._analysis_cache[key]
                    self._cache_misses += 1
                    return None

            # 更新访问信息
            cache_entry["access_count"] += 1
            cache_entry["last_access"] = time.time()

            self._cache_hits += 1
            return cache_entry["result"]

        self._cache_misses += 1
        return None

    def store_temp_data(self, key: str, data: Any) -> None:
        """
        存储临时数据

        Args:
            key: 数据键
            data: 临时数据
        """
        # 检查临时数据大小
        if len(self._temp_data) >= self.max_temp_data_size:
            self._evict_oldest_temp()

        self._temp_data[key] = {"data": data, "timestamp": time.time()}

        self.logger.debug(f"存储临时数据: {key}")

    def get_temp_data(self, key: str) -> Optional[Any]:
        """
        获取临时数据

        Args:
            key: 数据键

        Returns:
            临时数据或None
        """
        if key in self._temp_data:
            return self._temp_data[key]["data"]
        return None

    def remove_temp_data(self, key: str) -> None:
        """
        移除临时数据

        Args:
            key: 数据键
        """
        if key in self._temp_data:
            del self._temp_data[key]
            self.logger.debug(f"移除临时数据: {key}")

    def _evict_oldest_cache(self) -> None:
        """清理最旧的缓存项"""
        if not self._analysis_cache:
            return

        # 找到最旧的缓存项
        oldest_key = min(
            self._analysis_cache.keys(), key=lambda k: self._analysis_cache[k]["timestamp"]
        )

        del self._analysis_cache[oldest_key]
        self.logger.debug(f"清理缓存项: {oldest_key}")

    def _evict_oldest_temp(self) -> None:
        """清理最旧的临时数据"""
        if not self._temp_data:
            return

        # 找到最旧的临时数据
        oldest_key = min(self._temp_data.keys(), key=lambda k: self._temp_data[k]["timestamp"])

        del self._temp_data[oldest_key]
        self.logger.debug(f"清理临时数据: {oldest_key}")

    async def cleanup_expired_data(self) -> int:
        """
        清理过期数据

        Returns:
            清理的数据项数量
        """
        cleaned_count = 0
        current_time = time.time()

        # 清理过期缓存
        expired_cache_keys = []
        for key, cache_entry in self._analysis_cache.items():
            if cache_entry["ttl"]:
                elapsed = current_time - cache_entry["timestamp"]
                if elapsed > cache_entry["ttl"]:
                    expired_cache_keys.append(key)

        for key in expired_cache_keys:
            del self._analysis_cache[key]
            cleaned_count += 1

        # 清理长时间未使用的临时数据
        temp_ttl = self.config.get("temp_data_ttl", 3600.0)  # 1小时
        expired_temp_keys = []

        for key, temp_entry in self._temp_data.items():
            elapsed = current_time - temp_entry["timestamp"]
            if elapsed > temp_ttl:
                expired_temp_keys.append(key)

        for key in expired_temp_keys:
            del self._temp_data[key]
            cleaned_count += 1

        if cleaned_count > 0:
            self._cleanup_count += cleaned_count
            self.logger.info(f"清理了 {cleaned_count} 个过期数据项")

        return cleaned_count

    def clear_all_data(self) -> None:
        """清空所有数据"""
        cache_count = len(self._analysis_cache)
        temp_count = len(self._temp_data)

        self._analysis_cache.clear()
        self._temp_data.clear()

        total_cleared = cache_count + temp_count
        self.logger.info(f"清空所有数据: {total_cleared} 项")

    def get_data_stats(self) -> Dict[str, Any]:
        """获取数据统计信息"""
        cache_hit_rate = (
            self._cache_hits / (self._cache_hits + self._cache_misses)
            if (self._cache_hits + self._cache_misses) > 0
            else 0.0
        )

        # 计算缓存大小
        cache_size = len(self._analysis_cache)
        temp_size = len(self._temp_data)

        return {
            "cache_stats": {
                "size": cache_size,
                "max_size": self.max_cache_size,
                "hit_rate": cache_hit_rate,
                "hits": self._cache_hits,
                "misses": self._cache_misses,
            },
            "temp_data_stats": {"size": temp_size, "max_size": self.max_temp_data_size},
            "cleanup_stats": {
                "cleanup_count": self._cleanup_count,
                "auto_cleanup_enabled": self._cleanup_enabled,
            },
        }


class R2MemoryOptimizer:
    """Radare2内存优化器主类"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化内存优化器

        Args:
            config: 配置选项
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)

        # 子组件
        self.monitor = MemoryMonitor(self.config.get("monitor", {}))
        self.data_manager = R2DataManager(self.config.get("data_manager", {}))

        # 优化配置
        self.gc_threshold = self.config.get("gc_threshold", 0.85)  # 85%内存时触发GC
        self.aggressive_cleanup = self.config.get("aggressive_cleanup", False)

        # 回调设置
        self._setup_callbacks()

        # 初始化状态
        self._initialized = False

    def _setup_callbacks(self) -> None:
        """设置内存告警回调"""
        # 警告级别回调
        self.monitor.add_warning_callback(self._on_memory_warning)

        # 严重级别回调
        self.monitor.add_critical_callback(self._on_memory_critical)

    async def _on_memory_warning(self, alert: MemoryAlert) -> None:
        """内存警告处理"""
        self.logger.warning(f"内存警告: {alert.message}")

        # 执行轻量级清理
        await self._perform_light_cleanup()

    async def _on_memory_critical(self, alert: MemoryAlert) -> None:
        """内存严重告警处理"""
        self.logger.critical(f"内存严重告警: {alert.message}")

        # 执行激进清理
        await self._perform_aggressive_cleanup()

    async def _perform_light_cleanup(self) -> None:
        """执行轻量级清理"""
        # 清理过期数据
        cleaned_count = await self.data_manager.cleanup_expired_data()

        # 执行Python垃圾回收
        collected = gc.collect()

        self.logger.info(f"轻量级清理完成: 清理数据 {cleaned_count} 项, GC收集 {collected} 对象")

    async def _perform_aggressive_cleanup(self) -> None:
        """执行激进清理"""
        if not self.aggressive_cleanup:
            await self._perform_light_cleanup()
            return

        # 清空所有缓存数据
        self.data_manager.clear_all_data()

        # 强制垃圾回收
        for _ in range(3):
            collected = gc.collect()
            if collected == 0:
                break

        self.logger.warning("激进清理完成: 已清空所有缓存数据")

    async def initialize(self) -> None:
        """初始化内存优化器"""
        if self._initialized:
            return

        # 启动监控
        await self.monitor.start_monitoring()

        # 启动数据管理器
        await self.data_manager.start_auto_cleanup()

        self._initialized = True
        self.logger.info("内存优化器已初始化")

    async def shutdown(self) -> None:
        """关闭内存优化器"""
        if not self._initialized:
            return

        # 停止监控
        await self.monitor.stop_monitoring()

        # 停止数据管理器
        await self.data_manager.stop_auto_cleanup()

        # 最终清理
        await self._perform_light_cleanup()

        self._initialized = False
        self.logger.info("内存优化器已关闭")

    def get_optimization_stats(self) -> Dict[str, Any]:
        """获取优化统计信息"""
        memory_stats = self.monitor.get_memory_stats()
        data_stats = self.data_manager.get_data_stats()

        return {
            "memory_monitoring": memory_stats,
            "data_management": data_stats,
            "configuration": {
                "gc_threshold": self.gc_threshold,
                "aggressive_cleanup": self.aggressive_cleanup,
            },
        }

    # 便捷方法
    async def manual_cleanup(self, aggressive: bool = False) -> Dict[str, Any]:
        """
        手动执行清理

        Args:
            aggressive: 是否执行激进清理

        Returns:
            清理统计信息
        """
        start_time = time.time()
        initial_memory = self.monitor.get_memory_usage()

        if aggressive:
            await self._perform_aggressive_cleanup()
        else:
            await self._perform_light_cleanup()

        final_memory = self.monitor.get_memory_usage()
        execution_time = time.time() - start_time

        memory_freed = initial_memory.process_memory - final_memory.process_memory

        return {
            "cleanup_type": "aggressive" if aggressive else "light",
            "execution_time": execution_time,
            "memory_freed_mb": memory_freed / 1024 / 1024,
            "initial_memory_percent": initial_memory.memory_percent,
            "final_memory_percent": final_memory.memory_percent,
            "memory_improvement": initial_memory.memory_percent - final_memory.memory_percent,
        }

    def force_gc(self) -> int:
        """
        强制执行垃圾回收

        Returns:
            收集的对象数量
        """
        total_collected = 0

        for generation in range(3):
            collected = gc.collect(generation)
            total_collected += collected

        self.logger.debug(f"强制GC完成, 收集对象: {total_collected}")
        return total_collected
