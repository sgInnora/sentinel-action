#!/usr/bin/env python3
"""
实时沙盒监控模块

提供iOS应用沙盒的实时监控能力，包括：
- 文件系统变化监控
- 实时安全事件检测
- 动态行为分析
- 警报和通知系统

作者: Claude
日期: 2025-07-16
版本: 1.0.0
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
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import aiofiles
import aionotify

from .custom_rule_engine import CustomRuleEngine

# 导入其他模块
from .enhanced_sandbox_analyzer import EnhancedSandboxAnalyzer
from .ml_anomaly_detector import BehaviorPattern, FileFeatures, MLAnomalyDetector


# 配置日志
logger = logging.getLogger(__name__)


class MonitorEventType(Enum):
    """监控事件类型"""

    FILE_CREATED = "file_created"
    FILE_MODIFIED = "file_modified"
    FILE_DELETED = "file_deleted"
    FILE_MOVED = "file_moved"
    PERMISSION_CHANGED = "permission_changed"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    SECURITY_VIOLATION = "security_violation"
    ANOMALY_DETECTED = "anomaly_detected"
    RULE_MATCHED = "rule_matched"


@dataclass
class MonitorEvent:
    """监控事件数据类"""

    event_id: str
    event_type: MonitorEventType
    timestamp: float
    path: str
    details: Dict[str, Any] = field(default_factory=dict)
    severity: str = "info"
    source: str = "filesystem"

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "timestamp": self.timestamp,
            "path": self.path,
            "details": self.details,
            "severity": self.severity,
            "source": self.source,
        }


class RealtimeMonitor:
    """实时监控器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化实时监控器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 监控路径
        self.monitor_paths: Set[str] = set()

        # 事件队列
        self.event_queue: queue.Queue = queue.Queue(maxsize=10000)

        # 分析器
        self.sandbox_analyzer = EnhancedSandboxAnalyzer(config)
        self.ml_detector = MLAnomalyDetector(config)
        self.rule_engine = CustomRuleEngine(config)

        # 事件处理器
        self.event_handlers: Dict[MonitorEventType, List[Callable]] = defaultdict(list)

        # 监控状态
        self.is_running = False
        self.monitor_thread: Optional[threading.Thread] = None
        self.processor_thread: Optional[threading.Thread] = None

        # 统计信息
        self.stats = {
            "events_processed": 0,
            "alerts_generated": 0,
            "anomalies_detected": 0,
            "rules_matched": 0,
            "start_time": None,
            "last_event_time": None,
        }

        # 文件系统状态缓存
        self.fs_state_cache: Dict[str, Dict[str, Any]] = {}

        # 行为历史
        self.behavior_history: List[BehaviorPattern] = []

        # 警报阈值
        self.alert_thresholds = {
            "high_activity": self.config.get("high_activity_threshold", 100),
            "anomaly_rate": self.config.get("anomaly_rate_threshold", 0.1),
            "rule_match_rate": self.config.get("rule_match_rate_threshold", 0.05),
        }

        # 初始化默认事件处理器
        self._init_default_handlers()

    def add_monitor_path(self, path: str) -> None:
        """
        添加监控路径

        参数:
            path: 要监控的路径
        """
        if os.path.exists(path):
            self.monitor_paths.add(path)
            logger.info(f"添加监控路径: {path}")
        else:
            logger.warning(f"路径不存在: {path}")

    def remove_monitor_path(self, path: str) -> None:
        """
        移除监控路径

        参数:
            path: 要移除的路径
        """
        self.monitor_paths.discard(path)
        logger.info(f"移除监控路径: {path}")

    def register_event_handler(self, event_type: MonitorEventType, handler: Callable) -> None:
        """
        注册事件处理器

        参数:
            event_type: 事件类型
            handler: 处理函数
        """
        self.event_handlers[event_type].append(handler)
        logger.info(f"注册事件处理器: {event_type.value}")

    def start(self) -> None:
        """启动监控"""
        if self.is_running:
            logger.warning("监控器已在运行")
            return

        self.is_running = True
        self.stats["start_time"] = datetime.now()

        # 启动监控线程
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()

        # 启动事件处理线程
        self.processor_thread = threading.Thread(target=self._process_events, daemon=True)
        self.processor_thread.start()

        logger.info("实时监控器已启动")

    def stop(self) -> None:
        """停止监控"""
        if not self.is_running:
            return

        self.is_running = False

        # 等待线程结束
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)

        if self.processor_thread:
            self.processor_thread.join(timeout=5)

        logger.info("实时监控器已停止")

    def get_statistics(self) -> Dict[str, Any]:
        """获取监控统计信息"""
        runtime = 0
        if self.stats["start_time"]:
            runtime = (datetime.now() - self.stats["start_time"]).total_seconds()

        return {
            **self.stats,
            "runtime_seconds": runtime,
            "events_per_second": self.stats["events_processed"] / runtime if runtime > 0 else 0,
            "monitor_paths": list(self.monitor_paths),
            "queue_size": self.event_queue.qsize(),
        }

    def _init_default_handlers(self) -> None:
        """初始化默认事件处理器"""
        # 文件创建处理
        self.register_event_handler(MonitorEventType.FILE_CREATED, self._handle_file_created)

        # 文件修改处理
        self.register_event_handler(MonitorEventType.FILE_MODIFIED, self._handle_file_modified)

        # 安全违规处理
        self.register_event_handler(
            MonitorEventType.SECURITY_VIOLATION, self._handle_security_violation
        )

        # 异常检测处理
        self.register_event_handler(
            MonitorEventType.ANOMALY_DETECTED, self._handle_anomaly_detected
        )

    def _monitor_loop(self) -> None:
        """监控循环"""
        # 使用异步IO进行文件系统监控
        asyncio.run(self._async_monitor())

    async def _async_monitor(self) -> None:
        """异步监控实现"""
        # 创建监控器
        watcher = aionotify.Watcher()

        # 添加监控路径
        for path in self.monitor_paths:
            watcher.watch(
                path=path,
                flags=aionotify.Flags.CREATE
                | aionotify.Flags.MODIFY
                | aionotify.Flags.DELETE
                | aionotify.Flags.MOVED_FROM
                | aionotify.Flags.MOVED_TO,
            )

        # 准备监控
        await watcher.setup()

        try:
            # 监控事件
            while self.is_running:
                try:
                    # 等待事件（带超时）
                    event = await asyncio.wait_for(watcher.get_event(), timeout=1.0)

                    # 处理事件
                    monitor_event = self._convert_fs_event(event)
                    if monitor_event:
                        self.event_queue.put(monitor_event)

                except TimeoutError:
                    # 超时，继续循环
                    continue
                except Exception as e:
                    logger.error(f"监控事件处理错误: {e}")
        finally:
            # 清理
            watcher.close()

    def _convert_fs_event(self, fs_event: Any) -> Optional[MonitorEvent]:
        """
        转换文件系统事件为监控事件

        参数:
            fs_event: 文件系统事件

        返回:
            监控事件或None
        """
        try:
            event_type_map = {
                aionotify.Flags.CREATE: MonitorEventType.FILE_CREATED,
                aionotify.Flags.MODIFY: MonitorEventType.FILE_MODIFIED,
                aionotify.Flags.DELETE: MonitorEventType.FILE_DELETED,
                aionotify.Flags.MOVED_FROM: MonitorEventType.FILE_MOVED,
                aionotify.Flags.MOVED_TO: MonitorEventType.FILE_MOVED,
            }

            # 确定事件类型
            event_type = None
            for flag, monitor_type in event_type_map.items():
                if fs_event.flags & flag:
                    event_type = monitor_type
                    break

            if not event_type:
                return None

            # 创建监控事件
            event = MonitorEvent(
                event_id=f"evt_{int(time.time() * 1000000)}",
                event_type=event_type,
                timestamp=time.time(),
                path=str(fs_event.path),
                details={"name": fs_event.name, "flags": str(fs_event.flags)},
            )

            return event

        except Exception as e:
            logger.error(f"转换文件系统事件失败: {e}")
            return None

    def _process_events(self) -> None:
        """处理事件队列"""
        while self.is_running:
            try:
                # 从队列获取事件（带超时）
                event = self.event_queue.get(timeout=1.0)

                # 处理事件
                self._handle_event(event)

                # 更新统计
                self.stats["events_processed"] += 1
                self.stats["last_event_time"] = datetime.now()

            except queue.Empty:
                # 队列为空，继续循环
                continue
            except Exception as e:
                logger.error(f"事件处理错误: {e}")

    def _handle_event(self, event: MonitorEvent) -> None:
        """
        处理单个事件

        参数:
            event: 监控事件
        """
        try:
            # 记录事件
            logger.debug(f"处理事件: {event.event_type.value} - {event.path}")

            # 执行注册的处理器
            handlers = self.event_handlers.get(event.event_type, [])
            for handler in handlers:
                try:
                    handler(event)
                except Exception as e:
                    logger.error(f"事件处理器执行失败: {e}")

            # 分析事件
            self._analyze_event(event)

            # 检查是否需要发送警报
            self._check_alert_conditions(event)

        except Exception as e:
            logger.error(f"处理事件时出错: {e}")

    def _analyze_event(self, event: MonitorEvent) -> None:
        """
        分析事件

        参数:
            event: 监控事件
        """
        # 创建分析上下文
        context = {
            "file_path": event.path,
            "event_type": event.event_type.value,
            "timestamp": event.timestamp,
            **event.details,
        }

        # 文件特征提取
        if os.path.exists(event.path):
            try:
                stat = os.stat(event.path)
                file_features = FileFeatures(
                    path=event.path,
                    size=stat.st_size,
                    permissions=stat.st_mode,
                    extension=os.path.splitext(event.path)[1],
                    content_hash="",  # 实时监控中暂不计算
                    created_time=stat.st_ctime,
                    modified_time=stat.st_mtime,
                    accessed_time=stat.st_atime,
                    entropy=0.0,  # 实时监控中暂不计算
                    has_sensitive_data=False,
                    is_encrypted=False,
                    file_type="unknown",
                    protection_class="unknown",
                )

                # ML异常检测
                ml_result = self.ml_detector.detect_file_anomaly(file_features)
                if ml_result["is_anomaly"]:
                    self._create_anomaly_event(event, ml_result)
                    self.stats["anomalies_detected"] += 1

            except Exception as e:
                logger.warning(f"提取文件特征失败: {e}")

        # 规则引擎检测
        rule_results = self.rule_engine.execute_rules(context)
        for result in rule_results:
            if result.matched:
                self._create_rule_event(event, result)
                self.stats["rules_matched"] += 1

        # 行为模式分析
        behavior = BehaviorPattern(
            pattern_id=f"bhv_{int(time.time() * 1000000)}",
            timestamp=event.timestamp,
            action_type=event.event_type.value,
            target=event.path,
            source="filesystem_monitor",
            context=context,
        )

        self.behavior_history.append(behavior)

        # 保持历史记录在合理范围内
        if len(self.behavior_history) > 10000:
            self.behavior_history = self.behavior_history[-5000:]

    def _create_anomaly_event(
        self, original_event: MonitorEvent, ml_result: Dict[str, Any]
    ) -> None:
        """创建异常检测事件"""
        anomaly_event = MonitorEvent(
            event_id=f"anomaly_{int(time.time() * 1000000)}",
            event_type=MonitorEventType.ANOMALY_DETECTED,
            timestamp=time.time(),
            path=original_event.path,
            details={
                "original_event": original_event.to_dict(),
                "ml_result": ml_result,
                "anomaly_score": ml_result.get("anomaly_score", 0),
                "risk_level": ml_result.get("risk_level", "unknown"),
            },
            severity="high" if ml_result.get("risk_level") in ["high", "critical"] else "medium",
            source="ml_detector",
        )

        self.event_queue.put(anomaly_event)

    def _create_rule_event(self, original_event: MonitorEvent, rule_result: Any) -> None:
        """创建规则匹配事件"""
        rule_event = MonitorEvent(
            event_id=f"rule_{int(time.time() * 1000000)}",
            event_type=MonitorEventType.RULE_MATCHED,
            timestamp=time.time(),
            path=original_event.path,
            details={
                "original_event": original_event.to_dict(),
                "rule_id": rule_result.rule_id,
                "rule_message": rule_result.message,
                "rule_severity": rule_result.severity.value,
                "remediation": rule_result.remediation_suggestion,
            },
            severity=rule_result.severity.value,
            source="rule_engine",
        )

        self.event_queue.put(rule_event)

    def _check_alert_conditions(self, event: MonitorEvent) -> None:
        """检查警报条件"""
        # 检查事件严重性
        if event.severity in ["high", "critical"]:
            self._send_alert(event)
            self.stats["alerts_generated"] += 1

        # 检查活动频率
        recent_events = self._get_recent_events(60)  # 最近1分钟的事件
        if len(recent_events) > self.alert_thresholds["high_activity"]:
            self._send_activity_alert(recent_events)

        # 检查异常率
        if self.stats["events_processed"] > 100:
            anomaly_rate = self.stats["anomalies_detected"] / self.stats["events_processed"]
            if anomaly_rate > self.alert_thresholds["anomaly_rate"]:
                self._send_anomaly_rate_alert(anomaly_rate)

    def _get_recent_events(self, seconds: int) -> List[MonitorEvent]:
        """获取最近的事件"""
        current_time = time.time()
        recent_events = []

        # 这里应该维护一个时间有序的事件列表
        # 简化实现：返回空列表
        return recent_events

    def _send_alert(self, event: MonitorEvent) -> None:
        """发送警报"""
        alert_message = f"""
        安全警报
        --------
        时间: {datetime.fromtimestamp(event.timestamp)}
        类型: {event.event_type.value}
        严重性: {event.severity}
        路径: {event.path}
        详情: {json.dumps(event.details, indent=2)}
        """

        logger.warning(alert_message)

        # 这里可以集成其他通知方式
        # 如：邮件、短信、webhook等

    def _send_activity_alert(self, events: List[MonitorEvent]) -> None:
        """发送高活动警报"""
        alert_message = f"""
        高活动警报
        ----------
        时间: {datetime.now()}
        事件数量: {len(events)}
        阈值: {self.alert_thresholds["high_activity"]}
        """

        logger.warning(alert_message)

    def _send_anomaly_rate_alert(self, anomaly_rate: float) -> None:
        """发送异常率警报"""
        alert_message = f"""
        异常率警报
        ----------
        时间: {datetime.now()}
        异常率: {anomaly_rate:.2%}
        阈值: {self.alert_thresholds["anomaly_rate"]:.2%}
        """

        logger.warning(alert_message)

    # 默认事件处理器

    def _handle_file_created(self, event: MonitorEvent) -> None:
        """处理文件创建事件"""
        logger.info(f"文件创建: {event.path}")

        # 快速安全检查
        if event.path.endswith((".key", ".pem", ".p12", ".keystore")):
            security_event = MonitorEvent(
                event_id=f"sec_{int(time.time() * 1000000)}",
                event_type=MonitorEventType.SECURITY_VIOLATION,
                timestamp=time.time(),
                path=event.path,
                details={"violation": "sensitive_file_created", "file_type": "key_file"},
                severity="high",
                source="security_check",
            )
            self.event_queue.put(security_event)

    def _handle_file_modified(self, event: MonitorEvent) -> None:
        """处理文件修改事件"""
        logger.debug(f"文件修改: {event.path}")

        # 检查是否是配置文件
        if event.path.endswith((".conf", ".config", ".ini", ".plist")):
            # 标记为需要重新分析
            event.details["needs_reanalysis"] = True

    def _handle_security_violation(self, event: MonitorEvent) -> None:
        """处理安全违规事件"""
        logger.error(f"安全违规: {event.path} - {event.details.get('violation', 'unknown')}")

        # 立即发送警报
        self._send_alert(event)

    def _handle_anomaly_detected(self, event: MonitorEvent) -> None:
        """处理异常检测事件"""
        logger.warning(f"检测到异常: {event.path} - 分数: {event.details.get('anomaly_score', 0)}")

        # 根据风险级别处理
        risk_level = event.details.get("risk_level", "unknown")
        if risk_level in ["high", "critical"]:
            self._send_alert(event)


# WebSocket服务器（用于实时推送）
class MonitorWebSocketServer:
    """监控WebSocket服务器"""

    def __init__(self, monitor: RealtimeMonitor, host: str = "0.0.0.0", port: int = 8765) -> None:
        """
        初始化WebSocket服务器

        参数:
            monitor: 实时监控器实例
            host: 服务器地址
            port: 服务器端口
        """
        self.monitor = monitor
        self.host = host
        self.port = port
        self.clients = set()
        self.server = None

    async def handler(self, websocket: Any, path: Any) -> None:
        """WebSocket连接处理器"""
        # 注册客户端
        self.clients.add(websocket)

        try:
            # 发送欢迎消息
            await websocket.send(
                json.dumps(
                    {
                        "type": "welcome",
                        "message": "连接到iOS沙盒实时监控器",
                        "timestamp": time.time(),
                    }
                )
            )

            # 保持连接
            await websocket.wait_closed()

        finally:
            # 清理断开的连接
            self.clients.remove(websocket)

    async def broadcast_event(self, event: MonitorEvent) -> None:
        """广播事件到所有客户端"""
        if not self.clients:
            return

        message = json.dumps(
            {"type": "monitor_event", "event": event.to_dict(), "timestamp": time.time()}
        )

        # 发送给所有连接的客户端
        disconnected = set()
        for client in self.clients:
            try:
                await client.send(message)
            except Exception:
                disconnected.add(client)

        # 移除断开的连接
        self.clients -= disconnected

    async def start_server(self) -> None:
        """启动WebSocket服务器"""
        import websockets

        self.server = await websockets.serve(self.handler, self.host, self.port)

        logger.info(f"WebSocket服务器启动在 {self.host}:{self.port}")

    async def stop_server(self) -> None:
        """停止WebSocket服务器"""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            logger.info("WebSocket服务器已停止")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    # 创建监控器
    config = {
        "high_activity_threshold": 50,
        "anomaly_rate_threshold": 0.15,
        "rule_match_rate_threshold": 0.1,
    }

    monitor = RealtimeMonitor(config)

    # 添加监控路径
    monitor.add_monitor_path("/var/mobile/Containers/Data/Application")

    # 自定义事件处理器
    def custom_handler(event: MonitorEvent) -> None:
        if event.severity == "critical":
            print(f"[CRITICAL] {event.event_type.value}: {event.path}")

    # 注册自定义处理器
    monitor.register_event_handler(MonitorEventType.SECURITY_VIOLATION, custom_handler)

    try:
        # 启动监控
        monitor.start()
        print("实时监控已启动，按Ctrl+C停止...")

        # 主循环
        while True:
            # 显示统计信息
            stats = monitor.get_statistics()
            print(
                f"\r事件: {stats['events_processed']} | "
                f"警报: {stats['alerts_generated']} | "
                f"异常: {stats['anomalies_detected']} | "
                f"规则: {stats['rules_matched']}",
                end="",
            )

            time.sleep(1)

    except KeyboardInterrupt:
        print("\n正在停止监控...")
        monitor.stop()
        print("监控已停止")

    # 显示最终统计
    final_stats = monitor.get_statistics()
    print("\n最终统计:")
    print(f"  总事件数: {final_stats['events_processed']}")
    print(f"  总警报数: {final_stats['alerts_generated']}")
    print(f"  异常检测: {final_stats['anomalies_detected']}")
    print(f"  规则匹配: {final_stats['rules_matched']}")
    print(f"  运行时间: {final_stats['runtime_seconds']:.2f}秒")
