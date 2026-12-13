"""
iOS增强运行时监控器

提供iOS应用运行时监控的高级功能，包括实时数据流、性能指标收集、
高级数据导出和与统一监控系统的完整集成。

作者: An Wu
版本: 2.0
创建日期: 2025-05-28
"""

import asyncio
import gzip
import json
import logging
import os
import queue
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import AsyncGenerator, Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Union

import websocket

# 集成错误处理和日志系统
from ..utils.error_handler import ErrorCategory, ErrorSeverity, IOSAnalysisError
from ..utils.integration import with_error_handling
from ..utils.logger import LogLevel, StructuredLogger

# 原有的运行时监控器
from .ios_runtime_monitor import DeviceType, RuntimeMonitor, iOSVersion


# 日志配置
logger = StructuredLogger(__name__)


@dataclass
class PerformanceMetrics:
    """性能指标数据"""

    timestamp: float = field(default_factory=time.time)
    cpu_usage: float = 0.0
    memory_usage: float = 0.0
    disk_usage: float = 0.0
    network_latency: float = 0.0
    event_processing_rate: float = 0.0
    queue_size: int = 0
    error_rate: float = 0.0
    uptime: float = 0.0
    dropped_events: int = 0
    total_events: int = 0
    # 反欺骗: cpu/memory/disk/network 真实采集已实现才置 True; 否则保持默认 0.0 (不伪造)
    metrics_collected: bool = False


@dataclass
class StreamConfig:
    """流媒体配置"""

    websocket_url: Optional[str] = None
    batch_size: int = 100
    flush_interval: float = 5.0  # 秒
    buffer_size: int = 10000
    compression: bool = True
    retry_attempts: int = 3
    retry_delay: float = 1.0
    max_reconnect_attempts: int = 10
    heartbeat_interval: float = 30.0


@dataclass
class ExportConfig:
    """导出配置"""

    format: str = "json"  # json, csv, sql, parquet
    compression: bool = True
    include_metadata: bool = True
    chunk_size: int = 1000
    filters: Dict[str, Any] = field(default_factory=dict)
    time_range: Optional[tuple] = None  # (start_time, end_time)
    event_types: Optional[List[str]] = None
    max_records: Optional[int] = None


class EnhancedRuntimeMonitor(RuntimeMonitor):
    """
    增强的iOS运行时监控器

    在基础运行时监控器基础上添加实时流媒体、性能监控、
    高级数据导出和统一监控系统集成功能。
    """

    @with_error_handling(category=ErrorCategory.RUNTIME_MONITORING)
    def __init__(
        self,
        app_bundle_id: str,
        device_id: Optional[str] = None,
        device_type: DeviceType = DeviceType.SIMULATOR,
        ios_version: Optional[iOSVersion] = None,
        hook_config_path: Optional[str] = None,
        stream_config: Optional[StreamConfig] = None,
        export_config: Optional[ExportConfig] = None,
    ):
        """
        初始化增强运行时监控器

        Args:
            app_bundle_id: 应用Bundle ID
            device_id: 设备ID
            device_type: 设备类型
            ios_version: iOS版本
            hook_config_path: 钩子配置路径
            stream_config: 流媒体配置
            export_config: 导出配置
        """
        # 初始化父类
        super().__init__(app_bundle_id, device_id, device_type, ios_version, hook_config_path)

        # 流媒体配置
        self.stream_config = stream_config or StreamConfig()
        self.export_config = export_config or ExportConfig()

        # 性能监控
        self.performance_metrics = PerformanceMetrics()
        self.metrics_history = deque(maxlen=3600)  # 1小时历史
        self.metrics_lock = threading.Lock()
        self.start_time = time.time()

        # 实时流媒体
        self.stream_buffer = queue.Queue(maxsize=self.stream_config.buffer_size)
        self.websocket: Optional[websocket.WebSocket] = None
        self.stream_thread: Optional[threading.Thread] = None
        self.is_streaming = False

        # 数据缓存数据库
        self.db_path = os.path.join(self.cache_dir, f"monitor_cache_{self.session_id}.db")
        self._init_cache_db()

        # 事件过滤器
        self.event_filters: List[Callable] = []

        # 统一监控系统回调
        self.monitoring_callbacks: List[Callable] = []

        # 性能监控线程
        self.metrics_thread: Optional[threading.Thread] = None

        logger.info(
            "增强运行时监控器初始化完成",
            {
                "session_id": self.session_id,
                "app_bundle_id": app_bundle_id,
                "device_type": device_type.value,
            },
        )

    def _init_cache_db(self) -> None:
        """初始化缓存数据库"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # 创建事件表
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    data TEXT NOT NULL,
                    metadata TEXT,
                    INDEX idx_timestamp (timestamp),
                    INDEX idx_event_type (event_type)
                )
            """
            )

            # 创建性能指标表
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    metrics TEXT NOT NULL,
                    INDEX idx_timestamp (timestamp)
                )
            """
            )

            conn.commit()
            conn.close()

            logger.debug("缓存数据库初始化完成", {"db_path": self.db_path})

        except Exception as e:
            logger.error("初始化缓存数据库失败", error=e)
            raise IOSAnalysisError(
                f"无法初始化缓存数据库: {e}",
                severity=ErrorSeverity.ERROR,
                category=ErrorCategory.RUNTIME_MONITORING,
            )

    def start(self) -> bool:
        """
        启动增强监控会话

        Returns:
            bool: 是否成功启动
        """
        # 启动基础监控
        if not super().start():
            return False

        try:
            # 启动性能监控线程
            self.metrics_thread = threading.Thread(target=self._metrics_monitoring_loop)
            self.metrics_thread.daemon = True
            self.metrics_thread.start()

            # 启动实时流媒体(如果配置了)
            if self.stream_config.websocket_url:
                self.start_streaming()

            logger.info("增强监控功能已启动")
            return True

        except Exception as e:
            logger.error("启动增强监控功能失败", error=e)
            self.stop()
            return False

    def stop(self) -> None:
        """停止增强监控会话"""
        logger.info("正在停止增强监控功能...")

        # 停止流媒体
        if self.is_streaming:
            self.stop_streaming()

        # 停止性能监控
        if self.metrics_thread and self.metrics_thread.is_alive():
            self.stop_event.set()
            self.metrics_thread.join(timeout=5)

        # 停止基础监控
        super().stop()

        # 清理资源
        self._cleanup_enhanced()

        logger.info("增强监控功能已停止")

    def _cleanup_enhanced(self) -> None:
        """清理增强功能资源"""
        try:
            # 导出未保存的数据
            self._flush_cache()

            # 关闭数据库连接
            # (数据库连接在每次操作时打开和关闭)

            # 清理临时文件
            if os.path.exists(self.db_path):
                os.remove(self.db_path)

        except Exception as e:
            logger.error("清理增强资源时出错", error=e)

    def _on_message(self, message: Any, data: Any) -> None:
        """
        处理Frida消息(覆盖父类方法)

        增加了事件过滤、性能统计和流媒体支持
        """
        # 调用父类方法
        super()._on_message(message, data)

        try:
            if message["type"] == "send":
                payload = message["payload"]

                if isinstance(payload, dict) and payload.get("type") == "monitor_event":
                    event = payload.get("event", {})

                    # 更新性能指标
                    with self.metrics_lock:
                        self.performance_metrics.total_events += 1

                    # 应用事件过滤器
                    for filter_func in self.event_filters:
                        if not filter_func(event):
                            return  # 过滤掉事件

                    # 保存到缓存数据库
                    self._cache_event(event)

                    # 发送到流媒体缓冲区
                    if self.is_streaming:
                        try:
                            self.stream_buffer.put_nowait(event)
                        except queue.Full:
                            with self.metrics_lock:
                                self.performance_metrics.dropped_events += 1

                    # 触发监控回调
                    for callback in self.monitoring_callbacks:
                        try:
                            callback(event)
                        except Exception as e:
                            logger.error("监控回调执行失败", error=e)

        except Exception as e:
            logger.error("处理增强消息时出错", error=e)

    def _cache_event(self, event: Dict[str, Any]) -> None:
        """缓存事件到数据库"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute(
                """
                INSERT INTO events (timestamp, event_type, data, metadata)
                VALUES (?, ?, ?, ?)
            """,
                (
                    event.get("timestamp", time.time()),
                    event.get("type", "unknown"),
                    json.dumps(event),
                    json.dumps({"session_id": self.session_id}),
                ),
            )

            conn.commit()
            conn.close()

        except Exception as e:
            logger.error("缓存事件失败", error=e)

    def _metrics_monitoring_loop(self) -> None:
        """性能监控循环"""
        logger.info("性能监控线程已启动")

        while not self.stop_event.is_set():
            try:
                # 收集性能指标
                self._collect_performance_metrics()

                # 保存指标历史
                with self.metrics_lock:
                    self.metrics_history.append(asdict(self.performance_metrics))

                # 保存到数据库
                self._cache_metrics(self.performance_metrics)

                # 等待下一个收集间隔
                time.sleep(1)  # 每秒收集一次

            except Exception as e:
                logger.error("性能监控出错", error=e)
                time.sleep(5)  # 错误时等待5秒

        logger.info("性能监控线程已停止")

    def _collect_performance_metrics(self) -> None:
        """收集性能指标"""
        try:
            with self.metrics_lock:
                current_time = time.time()

                # 计算运行时间
                self.performance_metrics.uptime = current_time - self.start_time

                # 更新时间戳
                self.performance_metrics.timestamp = current_time

                # 计算事件处理率
                if self.performance_metrics.uptime > 0:
                    self.performance_metrics.event_processing_rate = (
                        self.performance_metrics.total_events / self.performance_metrics.uptime
                    )

                # 队列大小
                self.performance_metrics.queue_size = self.stream_buffer.qsize()

                # 错误率
                if self.performance_metrics.total_events > 0:
                    self.performance_metrics.error_rate = (
                        self.performance_metrics.dropped_events
                        / self.performance_metrics.total_events
                    )

                # 反欺骗止血: 原用 random.uniform 伪造 cpu/memory/disk/network 性能指标 (与真实
                # 设备无关), 缓存入库 + 上报 = 伪造。真实指标需经设备 instruments/frida 采集。
                # 实现前保持默认 0.0 + 标记未采集, 不伪造 (上方 error_rate 是真实计算, 保留)。
                self.performance_metrics.metrics_collected = False

        except Exception as e:
            logger.error("收集性能指标失败", error=e)

    def _cache_metrics(self, metrics: PerformanceMetrics) -> None:
        """缓存性能指标到数据库"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute(
                """
                INSERT INTO metrics (timestamp, metrics)
                VALUES (?, ?)
            """,
                (metrics.timestamp, json.dumps(asdict(metrics))),
            )

            conn.commit()
            conn.close()

        except Exception as e:
            logger.error("缓存性能指标失败", error=e)

    def start_streaming(self) -> None:
        """启动实时流媒体"""
        if self.is_streaming:
            logger.warning("流媒体已在运行中")
            return

        logger.info("启动实时流媒体...", {"url": self.stream_config.websocket_url})

        self.is_streaming = True
        self.stream_thread = threading.Thread(target=self._streaming_loop)
        self.stream_thread.daemon = True
        self.stream_thread.start()

    def stop_streaming(self) -> None:
        """停止实时流媒体"""
        if not self.is_streaming:
            return

        logger.info("停止实时流媒体...")

        self.is_streaming = False

        if self.stream_thread and self.stream_thread.is_alive():
            self.stream_thread.join(timeout=5)

        if self.websocket:
            try:
                self.websocket.close()
            except Exception:
                pass
            self.websocket = None

    def _streaming_loop(self) -> None:
        """流媒体发送循环"""
        logger.info("流媒体线程已启动")

        reconnect_attempts = 0
        batch = []
        last_flush_time = time.time()

        while self.is_streaming:
            try:
                # 连接WebSocket
                if not self.websocket:
                    self._connect_websocket()
                    reconnect_attempts = 0

                # 从缓冲区获取事件
                try:
                    event = self.stream_buffer.get(timeout=0.1)
                    batch.append(event)
                except queue.Empty:
                    pass

                # 检查是否需要发送批次
                current_time = time.time()
                should_flush = (
                    len(batch) >= self.stream_config.batch_size
                    or (current_time - last_flush_time) >= self.stream_config.flush_interval
                )

                if should_flush and batch:
                    self._send_batch(batch)
                    batch = []
                    last_flush_time = current_time

                # 发送心跳
                if (current_time - last_flush_time) >= self.stream_config.heartbeat_interval:
                    self._send_heartbeat()
                    last_flush_time = current_time

            except Exception as e:
                logger.error("流媒体循环出错", error=e)

                if self.websocket:
                    try:
                        self.websocket.close()
                    except Exception:
                        pass
                    self.websocket = None

                # 重连逻辑
                reconnect_attempts += 1
                if reconnect_attempts >= self.stream_config.max_reconnect_attempts:
                    logger.error("超过最大重连次数，停止流媒体")
                    break

                # 指数退避
                delay = min(
                    self.stream_config.retry_delay * (2**reconnect_attempts),
                    60,  # 最大延迟60秒
                )
                logger.info(f"等待{delay}秒后重连...")
                time.sleep(delay)

        # 发送剩余的批次
        if batch:
            try:
                self._send_batch(batch)
            except Exception:
                pass

        logger.info("流媒体线程已停止")

    def _connect_websocket(self) -> None:
        """连接WebSocket"""
        logger.info("连接WebSocket...", {"url": self.stream_config.websocket_url})

        self.websocket = websocket.create_connection(self.stream_config.websocket_url, timeout=30)

        # 发送认证信息
        auth_message = {
            "type": "auth",
            "session_id": self.session_id,
            "app_bundle_id": self.app_bundle_id,
            "device_type": self.device_type.value,
            "timestamp": time.time(),
        }

        self.websocket.send(json.dumps(auth_message))
        logger.info("WebSocket已连接并认证")

    def _send_batch(self, batch: List[Dict]) -> None:
        """发送事件批次"""
        if not self.websocket:
            raise Exception("WebSocket未连接")

        message = {
            "type": "event_batch",
            "session_id": self.session_id,
            "timestamp": time.time(),
            "events": batch,
        }

        # 压缩数据(如果启用)
        if self.stream_config.compression:
            data = gzip.compress(json.dumps(message).encode())
            self.websocket.send_binary(data)
        else:
            self.websocket.send(json.dumps(message))

        logger.debug(f"发送了{len(batch)}个事件")

    def _send_heartbeat(self) -> None:
        """发送心跳消息"""
        if not self.websocket:
            return

        heartbeat = {
            "type": "heartbeat",
            "session_id": self.session_id,
            "timestamp": time.time(),
            "metrics": asdict(self.performance_metrics),
        }

        try:
            self.websocket.send(json.dumps(heartbeat))
        except Exception as e:
            logger.error("发送心跳失败", error=e)
            raise

    def add_event_filter(self, filter_func: Callable[[Dict], bool]) -> None:
        """
        添加事件过滤器

        Args:
            filter_func: 过滤函数，返回True表示保留事件
        """
        self.event_filters.append(filter_func)
        logger.debug("添加了事件过滤器", {"filters_count": len(self.event_filters)})

    def remove_event_filter(self, filter_func: Callable[[Dict], bool]) -> None:
        """移除事件过滤器"""
        if filter_func in self.event_filters:
            self.event_filters.remove(filter_func)
            logger.debug("移除了事件过滤器", {"filters_count": len(self.event_filters)})

    def add_monitoring_callback(self, callback: Callable[[Dict], None]) -> None:
        """
        添加监控回调

        Args:
            callback: 接收事件的回调函数
        """
        self.monitoring_callbacks.append(callback)
        logger.debug("添加了监控回调", {"callbacks_count": len(self.monitoring_callbacks)})

    def remove_monitoring_callback(self, callback: Callable[[Dict], None]) -> None:
        """移除监控回调"""
        if callback in self.monitoring_callbacks:
            self.monitoring_callbacks.remove(callback)
            logger.debug("移除了监控回调", {"callbacks_count": len(self.monitoring_callbacks)})

    def get_performance_metrics(self) -> PerformanceMetrics:
        """获取当前性能指标"""
        with self.metrics_lock:
            return PerformanceMetrics(**asdict(self.performance_metrics))

    def get_metrics_history(
        self, time_range: Optional[tuple] = None, max_points: int = 3600
    ) -> List[Dict]:
        """
        获取性能指标历史

        Args:
            time_range: 时间范围(start_time, end_time)
            max_points: 最大数据点数

        Returns:
            指标历史列表
        """
        with self.metrics_lock:
            history = list(self.metrics_history)

        # 应用时间范围过滤
        if time_range:
            start_time, end_time = time_range
            history = [m for m in history if start_time <= m["timestamp"] <= end_time]

        # 限制数据点数
        if len(history) > max_points:
            # 采样以减少数据点
            step = len(history) // max_points
            history = history[::step]

        return history

    def export_session_data(self, output_path: str, config: Optional[ExportConfig] = None) -> bool:
        """
        导出会话数据(高级版本)

        Args:
            output_path: 输出路径
            config: 导出配置

        Returns:
            是否成功导出
        """
        config = config or self.export_config

        try:
            logger.info("开始导出会话数据", {"output_path": output_path, "format": config.format})

            # 根据格式选择导出器
            if config.format == "json":
                return self._export_json(output_path, config)
            if config.format == "csv":
                return self._export_csv(output_path, config)
            if config.format == "sql":
                return self._export_sql(output_path, config)
            if config.format == "parquet":
                return self._export_parquet(output_path, config)
            raise ValueError(f"不支持的导出格式: {config.format}")

        except Exception as e:
            logger.error("导出会话数据失败", error=e)
            return False

    def _export_json(self, output_path: str, config: ExportConfig) -> bool:
        """导出为JSON格式"""
        try:
            # 获取数据
            data = self._get_export_data(config)

            # 写入文件
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            # 压缩(如果启用)
            if config.compression:
                with open(output_path, "rb") as f_in:
                    with gzip.open(f"{output_path}.gz", "wb") as f_out:
                        f_out.write(f_in.read())
                os.remove(output_path)
                output_path += ".gz"

            logger.info(f"数据已导出到: {output_path}")
            return True

        except Exception as e:
            logger.error("JSON导出失败", error=e)
            return False

    def _export_csv(self, output_path: str, config: ExportConfig) -> bool:
        """导出为CSV格式"""
        try:
            import csv

            # 获取数据
            data = self._get_export_data(config)

            # 写入CSV文件
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                # 写入事件数据
                if data["events"]:
                    writer = csv.DictWriter(f, fieldnames=data["events"][0].keys())
                    writer.writeheader()
                    writer.writerows(data["events"])

            logger.info(f"数据已导出到: {output_path}")
            return True

        except Exception as e:
            logger.error("CSV导出失败", error=e)
            return False

    def _export_sql(self, output_path: str, config: ExportConfig) -> bool:
        """导出为SQL格式"""
        try:
            # 复制数据库文件
            import shutil

            shutil.copy2(self.db_path, output_path)

            logger.info(f"数据库已导出到: {output_path}")
            return True

        except Exception as e:
            logger.error("SQL导出失败", error=e)
            return False

    def _export_parquet(self, output_path: str, config: ExportConfig) -> bool:
        """导出为Parquet格式"""
        try:
            import pandas as pd
            import pyarrow as pa
            import pyarrow.parquet as pq

            # 获取数据
            data = self._get_export_data(config)

            # 转换为DataFrame
            df = pd.DataFrame(data["events"])

            # 写入Parquet文件
            table = pa.Table.from_pandas(df)
            pq.write_table(table, output_path, compression="snappy" if config.compression else None)

            logger.info(f"数据已导出到: {output_path}")
            return True

        except Exception as e:
            logger.error("Parquet导出失败", error=e)
            return False

    def _get_export_data(self, config: ExportConfig) -> Dict:
        """获取要导出的数据"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # 构建查询
            query = "SELECT * FROM events WHERE 1=1"
            params = []

            # 应用时间范围过滤
            if config.time_range:
                start_time, end_time = config.time_range
                query += " AND timestamp >= ? AND timestamp <= ?"
                params.extend([start_time, end_time])

            # 应用事件类型过滤
            if config.event_types:
                placeholders = ",".join("?" * len(config.event_types))
                query += f" AND event_type IN ({placeholders})"
                params.extend(config.event_types)

            # 应用最大记录数限制
            if config.max_records:
                query += f" LIMIT {config.max_records}"

            # 执行查询
            cursor.execute(query, params)

            # 获取事件数据
            events = []
            for row in cursor:
                event = json.loads(row["data"])
                if config.include_metadata:
                    event["_metadata"] = {
                        "id": row["id"],
                        "timestamp": row["timestamp"],
                        "event_type": row["event_type"],
                    }
                events.append(event)

            # 获取性能指标
            cursor.execute("SELECT * FROM metrics ORDER BY timestamp DESC LIMIT 1000")
            metrics = [json.loads(row["metrics"]) for row in cursor]

            conn.close()

            # 构建导出数据
            export_data = {
                "session_id": self.session_id,
                "app_bundle_id": self.app_bundle_id,
                "device_type": self.device_type.value,
                "ios_version": self.ios_version.value if self.ios_version else "unknown",
                "export_time": datetime.now().isoformat(),
                "events": events,
                "metrics": metrics,
                "summary": {
                    "total_events": len(events),
                    "event_types": list(set(e.get("type") for e in events)),
                },
            }

            return export_data

        except Exception as e:
            logger.error("获取导出数据失败", error=e)
            raise

    def _flush_cache(self) -> None:
        """刷新缓存到持久化存储"""
        try:
            # 获取缓冲区中的剩余事件
            remaining_events = []
            while not self.stream_buffer.empty():
                try:
                    event = self.stream_buffer.get_nowait()
                    remaining_events.append(event)
                except queue.Empty:
                    break

            # 保存到数据库
            if remaining_events:
                logger.info(f"保存{len(remaining_events)}个缓冲区事件")
                for event in remaining_events:
                    self._cache_event(event)

        except Exception as e:
            logger.error("刷新缓存失败", error=e)

    async def stream_events(self) -> AsyncGenerator[Dict]:
        """
        异步生成器，用于流式传输事件

        Yields:
            事件字典
        """
        while self.is_running:
            try:
                # 从队列获取事件
                event = await asyncio.get_running_loop().run_in_executor(
                    None, self.stream_buffer.get, True, 1.0
                )
                yield event
            except queue.Empty:
                await asyncio.sleep(0.1)
            except Exception as e:
                logger.error("流式传输事件出错", error=e)
                break

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取监控统计信息

        Returns:
            统计信息字典
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # 获取事件统计
            cursor.execute(
                """
                SELECT event_type, COUNT(*) as count
                FROM events
                GROUP BY event_type
                ORDER BY count DESC
            """
            )
            event_counts = dict(cursor.fetchall())

            # 获取总事件数
            cursor.execute("SELECT COUNT(*) FROM events")
            total_events = cursor.fetchone()[0]

            # 获取时间范围
            cursor.execute("SELECT MIN(timestamp), MAX(timestamp) FROM events")
            time_range = cursor.fetchone()

            conn.close()

            # 构建统计信息
            with self.metrics_lock:
                current_metrics = asdict(self.performance_metrics)

            statistics = {
                "session_id": self.session_id,
                "app_bundle_id": self.app_bundle_id,
                "uptime": current_metrics["uptime"],
                "total_events": total_events,
                "event_types": event_counts,
                "time_range": {
                    "start": time_range[0] if time_range[0] else None,
                    "end": time_range[1] if time_range[1] else None,
                },
                "performance": {
                    "event_rate": current_metrics["event_processing_rate"],
                    "error_rate": current_metrics["error_rate"],
                    "dropped_events": current_metrics["dropped_events"],
                },
                "resource_usage": {
                    "cpu": current_metrics["cpu_usage"],
                    "memory": current_metrics["memory_usage"],
                    "disk": current_metrics["disk_usage"],
                    "network_latency": current_metrics["network_latency"],
                },
            }

            return statistics

        except Exception as e:
            logger.error("获取统计信息失败", error=e)
            return {}

    def create_event_filter(
        self,
        event_types: Optional[List[str]] = None,
        class_names: Optional[List[str]] = None,
        method_names: Optional[List[str]] = None,
        min_duration: Optional[float] = None,
    ) -> Callable:
        """
        创建事件过滤器

        Args:
            event_types: 允许的事件类型
            class_names: 允许的类名
            method_names: 允许的方法名
            min_duration: 最小持续时间(毫秒)

        Returns:
            过滤器函数
        """

        def event_filter(event: Dict) -> bool:
            # 事件类型过滤
            if event_types and event.get("type") not in event_types:
                return False

            # 类名过滤
            if class_names and event.get("class_name") not in class_names:
                return False

            # 方法名过滤
            if method_names and event.get("method_name") not in method_names:
                return False

            # 持续时间过滤
            if min_duration and event.get("duration_ms", 0) < min_duration:
                return False

            return True

        return event_filter


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 配置流媒体
    stream_config = StreamConfig(
        websocket_url="ws://localhost:8080/monitor", batch_size=50, flush_interval=3.0
    )

    # 配置导出
    export_config = ExportConfig(format="json", compression=True, include_metadata=True)

    # 创建增强监控器
    monitor = EnhancedRuntimeMonitor(
        app_bundle_id="com.example.app",
        device_type=DeviceType.SIMULATOR,
        stream_config=stream_config,
        export_config=export_config,
    )

    # 添加事件过滤器
    monitor.add_event_filter(
        monitor.create_event_filter(event_types=["method_entry", "method_exit"], min_duration=10.0)
    )

    # 添加监控回调
    def on_event(event: Any) -> None:
        print(f"事件: {event.get('type')} - {event.get('method_name', '')}")

    monitor.add_monitoring_callback(on_event)

    try:
        # 启动监控
        if monitor.start():
            print("增强监控已启动...")

            # 运行一段时间
            time.sleep(60)

            # 获取性能指标
            metrics = monitor.get_performance_metrics()
            print(f"性能指标: {asdict(metrics)}")

            # 获取统计信息
            stats = monitor.get_statistics()
            print(f"统计信息: {stats}")

            # 导出数据
            monitor.export_session_data("session_export.json")

    except KeyboardInterrupt:
        print("用户中断...")
    finally:
        monitor.stop()
