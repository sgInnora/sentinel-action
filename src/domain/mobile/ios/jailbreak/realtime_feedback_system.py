#!/usr/bin/env python3
"""
实时反馈系统

提供越狱检测的实时反馈和响应能力：
- 实时事件流处理
- 动态策略调整
- 威胁响应自动化
- 反馈收集和分析
- 自适应检测阈值
- 多渠道通知系统

作者: Claude
日期: 2025-07-17
版本: 1.0.0
"""

import asyncio
import json
import logging
import os
import queue
import socket
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import aiodns
import aiohttp
import websocket


# 配置日志
logger = logging.getLogger(__name__)


class EventType(Enum):
    """事件类型枚举"""

    JAILBREAK_DETECTED = "jailbreak_detected"
    BYPASS_ATTEMPT = "bypass_attempt"
    ANOMALY_DETECTED = "anomaly_detected"
    RISK_LEVEL_CHANGE = "risk_level_change"
    POLICY_UPDATE = "policy_update"
    SYSTEM_STATUS = "system_status"
    USER_ACTION = "user_action"
    ALERT_TRIGGERED = "alert_triggered"


class ResponseAction(Enum):
    """响应动作枚举"""

    BLOCK_ACCESS = "block_access"
    LIMIT_FUNCTIONALITY = "limit_functionality"
    ALERT_USER = "alert_user"
    LOG_EVENT = "log_event"
    NOTIFY_ADMIN = "notify_admin"
    UPDATE_POLICY = "update_policy"
    QUARANTINE = "quarantine"
    COLLECT_EVIDENCE = "collect_evidence"


class NotificationChannel(Enum):
    """通知渠道枚举"""

    EMAIL = "email"
    SMS = "sms"
    PUSH = "push"
    WEBHOOK = "webhook"
    SLACK = "slack"
    TEAMS = "teams"
    PAGERDUTY = "pagerduty"


@dataclass
class SecurityEvent:
    """安全事件"""

    event_id: str
    event_type: EventType
    timestamp: float
    severity: str  # low, medium, high, critical
    source: str
    details: Dict[str, Any]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ResponsePolicy:
    """响应策略"""

    policy_id: str
    name: str
    conditions: List[Dict[str, Any]]
    actions: List[ResponseAction]
    priority: int
    enabled: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FeedbackData:
    """反馈数据"""

    feedback_id: str
    event_id: str
    feedback_type: str  # positive, negative, neutral
    accuracy: Optional[float] = None
    response_time: Optional[float] = None
    user_satisfaction: Optional[int] = None  # 1-5
    comments: Optional[str] = None
    timestamp: float = field(default_factory=time.time)


class RealtimeFeedbackSystem:
    """实时反馈系统"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化实时反馈系统

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 事件队列
        self.event_queue = asyncio.Queue()
        self.feedback_queue = asyncio.Queue()

        # 响应策略
        self.policies = self._load_policies()

        # 通知配置
        self.notification_config = self._load_notification_config()

        # 统计信息
        self.stats = defaultdict(int)
        self.event_history = deque(maxlen=10000)
        self.feedback_history = deque(maxlen=1000)

        # 自适应阈值
        self.adaptive_thresholds = {
            "jailbreak_confidence": 0.7,
            "bypass_severity": 0.6,
            "anomaly_score": 0.5,
        }

        # WebSocket连接
        self.websocket_clients = set()

        # 事件处理器
        self.event_handlers = {
            EventType.JAILBREAK_DETECTED: self._handle_jailbreak,
            EventType.BYPASS_ATTEMPT: self._handle_bypass_attempt,
            EventType.ANOMALY_DETECTED: self._handle_anomaly,
            EventType.RISK_LEVEL_CHANGE: self._handle_risk_change,
        }

        # 响应执行器
        self.response_executors = {
            ResponseAction.BLOCK_ACCESS: self._execute_block_access,
            ResponseAction.LIMIT_FUNCTIONALITY: self._execute_limit_functionality,
            ResponseAction.ALERT_USER: self._execute_alert_user,
            ResponseAction.NOTIFY_ADMIN: self._execute_notify_admin,
            ResponseAction.COLLECT_EVIDENCE: self._execute_collect_evidence,
        }

        # 运行状态
        self.is_running = False
        self.event_loop = None
        self.worker_tasks = []

    def _load_policies(self) -> List[ResponsePolicy]:
        """加载响应策略"""
        policies = []

        # 默认策略
        policies.append(
            ResponsePolicy(
                policy_id="default_jailbreak",
                name="默认越狱响应",
                conditions=[{"event_type": "jailbreak_detected", "confidence": ">0.8"}],
                actions=[
                    ResponseAction.ALERT_USER,
                    ResponseAction.LOG_EVENT,
                    ResponseAction.NOTIFY_ADMIN,
                ],
                priority=1,
            )
        )

        policies.append(
            ResponsePolicy(
                policy_id="critical_bypass",
                name="严重绕过尝试",
                conditions=[{"event_type": "bypass_attempt", "complexity": "advanced"}],
                actions=[
                    ResponseAction.BLOCK_ACCESS,
                    ResponseAction.COLLECT_EVIDENCE,
                    ResponseAction.NOTIFY_ADMIN,
                ],
                priority=0,
            )
        )

        policies.append(
            ResponsePolicy(
                policy_id="anomaly_detection",
                name="异常检测响应",
                conditions=[{"event_type": "anomaly_detected", "score": ">0.7"}],
                actions=[ResponseAction.LOG_EVENT, ResponseAction.LIMIT_FUNCTIONALITY],
                priority=2,
            )
        )

        # 从配置文件加载自定义策略
        policy_file = self.config.get("policy_file")
        if policy_file and os.path.exists(policy_file):
            try:
                with open(policy_file, encoding="utf-8") as f:
                    custom_policies = json.load(f)
                    for policy_data in custom_policies:
                        policies.append(ResponsePolicy(**policy_data))
            except Exception as e:
                logger.warning(f"加载自定义策略失败: {e}")

        return sorted(policies, key=lambda p: p.priority)

    def _load_notification_config(self) -> Dict[str, Any]:
        """加载通知配置"""
        config = {
            NotificationChannel.EMAIL: {
                "enabled": True,
                "smtp_server": "smtp.example.com",
                "smtp_port": 587,
                "recipients": ["admin@example.com"],
            },
            NotificationChannel.WEBHOOK: {
                "enabled": True,
                "urls": ["https://hooks.example.com/security"],
            },
            NotificationChannel.SLACK: {
                "enabled": False,
                "webhook_url": "",
                "channel": "#security-alerts",
            },
        }

        # 从配置文件加载
        notification_file = self.config.get("notification_config")
        if notification_file and os.path.exists(notification_file):
            try:
                with open(notification_file, encoding="utf-8") as f:
                    custom_config = json.load(f)
                    config.update(custom_config)
            except Exception as e:
                logger.warning(f"加载通知配置失败: {e}")

        return config

    async def start(self) -> None:
        """启动实时反馈系统"""
        if self.is_running:
            logger.warning("实时反馈系统已经在运行")
            return

        self.is_running = True
        self.event_loop = asyncio.get_running_loop()

        # 启动工作任务
        self.worker_tasks = [
            asyncio.create_task(self._event_processor()),
            asyncio.create_task(self._feedback_processor()),
            asyncio.create_task(self._threshold_adjuster()),
            asyncio.create_task(self._metrics_collector()),
        ]

        # 启动WebSocket服务器
        asyncio.create_task(self._start_websocket_server())

        logger.info("实时反馈系统已启动")

    async def stop(self) -> None:
        """停止实时反馈系统"""
        if not self.is_running:
            logger.warning("实时反馈系统未运行")
            return

        self.is_running = False

        # 取消所有工作任务
        for task in self.worker_tasks:
            task.cancel()

        # 等待任务完成
        await asyncio.gather(*self.worker_tasks, return_exceptions=True)

        # 关闭WebSocket连接
        for client in self.websocket_clients:
            await client.close()

        logger.info("实时反馈系统已停止")

    async def process_event(self, event_data: Dict[str, Any]) -> None:
        """处理安全事件"""
        # 创建事件对象
        event = SecurityEvent(
            event_id=event_data.get("event_id", str(time.time())),
            event_type=EventType(event_data["event_type"]),
            timestamp=event_data.get("timestamp", time.time()),
            severity=event_data.get("severity", "medium"),
            source=event_data.get("source", "unknown"),
            details=event_data.get("details", {}),
            metadata=event_data.get("metadata", {}),
        )

        # 添加到事件队列
        await self.event_queue.put(event)

        # 更新统计
        self.stats[f"events_{event.event_type.value}"] += 1

        # 立即广播高优先级事件
        if event.severity in ["high", "critical"]:
            await self._broadcast_event(event)

    async def submit_feedback(self, feedback_data: Dict[str, Any]) -> None:
        """提交反馈"""
        feedback = FeedbackData(
            feedback_id=feedback_data.get("feedback_id", str(time.time())),
            event_id=feedback_data["event_id"],
            feedback_type=feedback_data["feedback_type"],
            accuracy=feedback_data.get("accuracy"),
            response_time=feedback_data.get("response_time"),
            user_satisfaction=feedback_data.get("user_satisfaction"),
            comments=feedback_data.get("comments"),
        )

        # 添加到反馈队列
        await self.feedback_queue.put(feedback)

        # 更新统计
        self.stats[f"feedback_{feedback.feedback_type}"] += 1

    async def _event_processor(self) -> None:
        """事件处理器"""
        while self.is_running:
            try:
                # 获取事件
                event = await asyncio.wait_for(self.event_queue.get(), timeout=1.0)

                # 记录历史
                self.event_history.append(event)

                # 匹配策略
                matched_policies = self._match_policies(event)

                # 执行响应
                for policy in matched_policies:
                    await self._execute_policy(policy, event)

                # 调用特定处理器
                if event.event_type in self.event_handlers:
                    handler = self.event_handlers[event.event_type]
                    await handler(event)

            except TimeoutError:
                continue
            except Exception as e:
                logger.error(f"事件处理失败: {e}")

    async def _feedback_processor(self) -> None:
        """反馈处理器"""
        while self.is_running:
            try:
                # 获取反馈
                feedback = await asyncio.wait_for(self.feedback_queue.get(), timeout=1.0)

                # 记录历史
                self.feedback_history.append(feedback)

                # 处理反馈
                await self._process_feedback(feedback)

            except TimeoutError:
                continue
            except Exception as e:
                logger.error(f"反馈处理失败: {e}")

    async def _threshold_adjuster(self) -> None:
        """阈值自适应调整器"""
        while self.is_running:
            try:
                # 每5分钟调整一次阈值
                await asyncio.sleep(300)

                # 根据反馈调整阈值
                self._adjust_thresholds()

            except Exception as e:
                logger.error(f"阈值调整失败: {e}")

    async def _metrics_collector(self) -> None:
        """指标收集器"""
        while self.is_running:
            try:
                # 每分钟收集一次指标
                await asyncio.sleep(60)

                # 收集系统指标
                metrics = self._collect_metrics()

                # 发送指标
                await self._send_metrics(metrics)

            except Exception as e:
                logger.error(f"指标收集失败: {e}")

    def _match_policies(self, event: SecurityEvent) -> List[ResponsePolicy]:
        """匹配响应策略"""
        matched = []

        for policy in self.policies:
            if not policy.enabled:
                continue

            # 检查所有条件
            all_conditions_met = True
            for condition in policy.conditions:
                if not self._evaluate_condition(condition, event):
                    all_conditions_met = False
                    break

            if all_conditions_met:
                matched.append(policy)

        return matched

    def _evaluate_condition(self, condition: Dict[str, Any], event: SecurityEvent) -> bool:
        """评估条件"""
        try:
            # 检查事件类型
            if "event_type" in condition:
                if event.event_type.value != condition["event_type"]:
                    return False

            # 检查严重性
            if "severity" in condition:
                severity_levels = ["low", "medium", "high", "critical"]
                event_level = severity_levels.index(event.severity)
                condition_level = severity_levels.index(condition["severity"])
                if event_level < condition_level:
                    return False

            # 检查数值条件
            for key, value in condition.items():
                if key in ["event_type", "severity"]:
                    continue

                if isinstance(value, str) and value.startswith(">"):
                    threshold = float(value[1:])
                    actual = event.details.get(key, 0)
                    if actual <= threshold:
                        return False
                elif isinstance(value, str) and value.startswith("<"):
                    threshold = float(value[1:])
                    actual = event.details.get(key, 0)
                    if actual >= threshold:
                        return False
                else:
                    if event.details.get(key) != value:
                        return False

            return True

        except Exception as e:
            logger.error(f"条件评估失败: {e}")
            return False

    async def _execute_policy(self, policy: ResponsePolicy, event: SecurityEvent) -> None:
        """执行响应策略"""
        try:
            logger.info(f"执行策略: {policy.name} for 事件: {event.event_id}")

            for action in policy.actions:
                if action in self.response_executors:
                    executor = self.response_executors[action]
                    await executor(event, policy)
                else:
                    logger.warning(f"未知的响应动作: {action}")

            # 记录执行
            self.stats[f"policy_executed_{policy.policy_id}"] += 1

        except Exception as e:
            logger.error(f"策略执行失败: {e}")

    async def _handle_jailbreak(self, event: SecurityEvent) -> None:
        """处理越狱检测事件"""
        try:
            confidence = event.details.get("confidence", 0)
            jailbreak_type = event.details.get("jailbreak_type", "unknown")

            logger.info(f"检测到越狱: 类型={jailbreak_type}, 置信度={confidence}")

            # 根据置信度调整响应
            if confidence > self.adaptive_thresholds["jailbreak_confidence"]:
                # 高置信度响应
                await self._high_confidence_response(event)
            else:
                # 低置信度响应
                await self._low_confidence_response(event)

        except Exception as e:
            logger.error(f"越狱事件处理失败: {e}")

    async def _handle_bypass_attempt(self, event: SecurityEvent) -> None:
        """处理绕过尝试事件"""
        try:
            technique = event.details.get("technique", "unknown")
            complexity = event.details.get("complexity", "low")

            logger.info(f"检测到绕过尝试: 技术={technique}, 复杂度={complexity}")

            # 收集详细信息
            evidence = await self._collect_bypass_evidence(event)
            event.details["evidence"] = evidence

            # 更新威胁情报
            await self._update_threat_intelligence(event)

        except Exception as e:
            logger.error(f"绕过尝试处理失败: {e}")

    async def _handle_anomaly(self, event: SecurityEvent) -> None:
        """处理异常检测事件"""
        try:
            anomaly_type = event.details.get("anomaly_type", "unknown")
            score = event.details.get("score", 0)

            logger.info(f"检测到异常: 类型={anomaly_type}, 分数={score}")

            # 关联分析
            related_events = self._find_related_events(event)
            if related_events:
                event.details["related_events"] = len(related_events)

        except Exception as e:
            logger.error(f"异常事件处理失败: {e}")

    async def _handle_risk_change(self, event: SecurityEvent) -> None:
        """处理风险级别变化事件"""
        try:
            old_level = event.details.get("old_level", "low")
            new_level = event.details.get("new_level", "medium")

            logger.info(f"风险级别变化: {old_level} -> {new_level}")

            # 调整防护策略
            if new_level in ["high", "critical"]:
                await self._enhance_protection(event)

        except Exception as e:
            logger.error(f"风险变化处理失败: {e}")

    # 响应执行器实现

    async def _execute_block_access(self, event: SecurityEvent, policy: ResponsePolicy) -> None:
        """执行阻止访问"""
        try:
            device_id = event.details.get("device_id")
            if device_id:
                # 实际的阻止逻辑
                logger.info(f"阻止设备访问: {device_id}")
                # 这里应该调用实际的API或服务

        except Exception as e:
            logger.error(f"阻止访问失败: {e}")

    async def _execute_limit_functionality(
        self, event: SecurityEvent, policy: ResponsePolicy
    ) -> None:
        """执行功能限制"""
        try:
            limitations = event.details.get("limitations", ["sensitive_data_access"])
            logger.info(f"限制功能: {limitations}")
            # 实际的限制逻辑

        except Exception as e:
            logger.error(f"功能限制失败: {e}")

    async def _execute_alert_user(self, event: SecurityEvent, policy: ResponsePolicy) -> None:
        """执行用户提醒"""
        try:
            message = self._generate_user_alert(event)
            await self._send_notification(NotificationChannel.PUSH, message)

        except Exception as e:
            logger.error(f"用户提醒失败: {e}")

    async def _execute_notify_admin(self, event: SecurityEvent, policy: ResponsePolicy) -> None:
        """执行管理员通知"""
        try:
            # 生成详细报告
            report = self._generate_admin_report(event)

            # 发送多渠道通知
            channels = [NotificationChannel.EMAIL, NotificationChannel.WEBHOOK]
            if event.severity == "critical":
                channels.append(NotificationChannel.SMS)

            for channel in channels:
                await self._send_notification(channel, report)

        except Exception as e:
            logger.error(f"管理员通知失败: {e}")

    async def _execute_collect_evidence(self, event: SecurityEvent, policy: ResponsePolicy) -> None:
        """执行证据收集"""
        try:
            evidence = {
                "timestamp": event.timestamp,
                "event_type": event.event_type.value,
                "details": event.details,
                "system_state": await self._capture_system_state(),
                "related_logs": self._collect_related_logs(event),
            }

            # 保存证据
            evidence_file = f"evidence_{event.event_id}.json"
            with open(evidence_file, "w", encoding="utf-8") as f:
                json.dump(evidence, f, indent=2)

            logger.info(f"证据已保存: {evidence_file}")

        except Exception as e:
            logger.error(f"证据收集失败: {e}")

    # 通知系统

    async def _send_notification(
        self, channel: NotificationChannel, message: Union[str, Dict[str, Any]]
    ):
        """发送通知"""
        try:
            config = self.notification_config.get(channel)
            if not config or not config.get("enabled"):
                return

            if channel == NotificationChannel.EMAIL:
                await self._send_email(config, message)
            elif channel == NotificationChannel.WEBHOOK:
                await self._send_webhook(config, message)
            elif channel == NotificationChannel.SLACK:
                await self._send_slack(config, message)
            elif channel == NotificationChannel.PUSH:
                await self._send_push_notification(config, message)

            self.stats[f"notifications_{channel.value}"] += 1

        except Exception as e:
            logger.error(f"通知发送失败 ({channel.value}): {e}")

    async def _send_email(
        self, config: Dict[str, Any], message: Union[str, Dict[str, Any]]
    ) -> None:
        """发送邮件通知"""
        # 实际的邮件发送逻辑
        pass

    async def _send_webhook(
        self, config: Dict[str, Any], message: Union[str, Dict[str, Any]]
    ) -> None:
        """发送Webhook通知"""
        async with aiohttp.ClientSession() as session:
            for url in config.get("urls", []):
                try:
                    payload = message if isinstance(message, dict) else {"message": message}
                    async with session.post(url, json=payload) as response:
                        if response.status != 200:
                            logger.warning(f"Webhook发送失败: {url}, 状态码: {response.status}")
                except Exception as e:
                    logger.error(f"Webhook发送异常: {url}, 错误: {e}")

    async def _send_slack(
        self, config: Dict[str, Any], message: Union[str, Dict[str, Any]]
    ) -> None:
        """发送Slack通知"""
        # 实际的Slack发送逻辑
        pass

    async def _send_push_notification(
        self, config: Dict[str, Any], message: Union[str, Dict[str, Any]]
    ):
        """发送推送通知"""
        # 实际的推送通知逻辑
        pass

    # WebSocket服务

    async def _start_websocket_server(self) -> None:
        """启动WebSocket服务器"""
        try:
            host = self.config.get("websocket_host", "localhost")
            port = self.config.get("websocket_port", 8765)

            async def handle_client(websocket: Any, path: Any) -> None:
                self.websocket_clients.add(websocket)
                try:
                    await websocket.wait_closed()
                finally:
                    self.websocket_clients.remove(websocket)

            # 启动服务器
            import websockets

            await websockets.serve(handle_client, host, port)
            logger.info(f"WebSocket服务器启动: {host}:{port}")

        except Exception as e:
            logger.error(f"WebSocket服务器启动失败: {e}")

    async def _broadcast_event(self, event: SecurityEvent) -> None:
        """广播事件到WebSocket客户端"""
        if not self.websocket_clients:
            return

        message = json.dumps(
            {
                "type": "event",
                "data": {
                    "event_id": event.event_id,
                    "event_type": event.event_type.value,
                    "severity": event.severity,
                    "timestamp": event.timestamp,
                    "details": event.details,
                },
            }
        )

        # 并发发送到所有客户端
        tasks = []
        for client in self.websocket_clients:
            tasks.append(client.send(message))

        await asyncio.gather(*tasks, return_exceptions=True)

    # 反馈处理

    async def _process_feedback(self, feedback: FeedbackData) -> None:
        """处理反馈数据"""
        try:
            # 更新模型准确率
            if feedback.accuracy is not None:
                await self._update_model_accuracy(feedback)

            # 调整检测阈值
            if feedback.feedback_type == "negative":
                await self._adjust_detection_sensitivity(feedback)

            # 更新统计
            self._update_feedback_stats(feedback)

        except Exception as e:
            logger.error(f"反馈处理失败: {e}")

    def _adjust_thresholds(self) -> None:
        """调整自适应阈值"""
        try:
            # 基于反馈历史调整
            recent_feedback = list(self.feedback_history)[-100:]

            if recent_feedback:
                # 计算误报率
                false_positives = sum(
                    1 for f in recent_feedback if f.feedback_type == "negative" and f.accuracy == 0
                )
                false_positive_rate = false_positives / len(recent_feedback)

                # 调整阈值
                if false_positive_rate > 0.2:
                    # 误报率高，提高阈值
                    for key in self.adaptive_thresholds:
                        self.adaptive_thresholds[key] = min(
                            self.adaptive_thresholds[key] + 0.05, 0.95
                        )
                elif false_positive_rate < 0.05:
                    # 误报率低，可以降低阈值
                    for key in self.adaptive_thresholds:
                        self.adaptive_thresholds[key] = max(
                            self.adaptive_thresholds[key] - 0.05, 0.5
                        )

                logger.info(f"阈值已调整: {self.adaptive_thresholds}")

        except Exception as e:
            logger.error(f"阈值调整失败: {e}")

    # 辅助方法

    def _generate_user_alert(self, event: SecurityEvent) -> str:
        """生成用户提醒消息"""
        if event.event_type == EventType.JAILBREAK_DETECTED:
            return "检测到设备越狱，部分功能可能受限"
        if event.event_type == EventType.BYPASS_ATTEMPT:
            return "检测到安全威胁，请谨慎操作"
        return "系统检测到异常活动"

    def _generate_admin_report(self, event: SecurityEvent) -> Dict[str, Any]:
        """生成管理员报告"""
        return {
            "title": f"安全事件: {event.event_type.value}",
            "event_id": event.event_id,
            "timestamp": datetime.fromtimestamp(event.timestamp).isoformat(),
            "severity": event.severity,
            "source": event.source,
            "details": event.details,
            "recent_events": len(self.event_history),
            "system_status": self._get_system_status(),
        }

    async def _capture_system_state(self) -> Dict[str, Any]:
        """捕获系统状态"""
        return {
            "timestamp": time.time(),
            "active_policies": len([p for p in self.policies if p.enabled]),
            "event_queue_size": self.event_queue.qsize(),
            "adaptive_thresholds": self.adaptive_thresholds.copy(),
            "stats": dict(self.stats),
        }

    def _collect_related_logs(self, event: SecurityEvent) -> List[str]:
        """收集相关日志"""
        # 实际实现应该从日志系统收集
        return []

    def _find_related_events(self, event: SecurityEvent) -> List[SecurityEvent]:
        """查找相关事件"""
        related = []

        for historical_event in self.event_history:
            # 时间窗口内的事件
            if abs(historical_event.timestamp - event.timestamp) < 300:  # 5分钟
                # 相同源的事件
                if historical_event.source == event.source:
                    related.append(historical_event)
                # 相似类型的事件
                elif historical_event.event_type == event.event_type:
                    related.append(historical_event)

        return related

    async def _high_confidence_response(self, event: SecurityEvent) -> None:
        """高置信度响应"""
        # 执行严格的安全措施
        pass

    async def _low_confidence_response(self, event: SecurityEvent) -> None:
        """低置信度响应"""
        # 执行保守的安全措施
        pass

    async def _collect_bypass_evidence(self, event: SecurityEvent) -> Dict[str, Any]:
        """收集绕过证据"""
        return {
            "technique": event.details.get("technique"),
            "timestamp": event.timestamp,
            "indicators": event.details.get("indicators", []),
        }

    async def _update_threat_intelligence(self, event: SecurityEvent) -> None:
        """更新威胁情报"""
        # 将新的威胁信息添加到情报库
        pass

    async def _enhance_protection(self, event: SecurityEvent) -> None:
        """增强保护措施"""
        # 根据风险级别调整保护策略
        pass

    def _collect_metrics(self) -> Dict[str, Any]:
        """收集系统指标"""
        return {
            "timestamp": time.time(),
            "events_processed": sum(v for k, v in self.stats.items() if k.startswith("events_")),
            "notifications_sent": sum(
                v for k, v in self.stats.items() if k.startswith("notifications_")
            ),
            "policies_executed": sum(
                v for k, v in self.stats.items() if k.startswith("policy_executed_")
            ),
            "feedback_received": len(self.feedback_history),
            "websocket_clients": len(self.websocket_clients),
            "adaptive_thresholds": self.adaptive_thresholds.copy(),
        }

    async def _send_metrics(self, metrics: Dict[str, Any]) -> None:
        """发送系统指标"""
        # 发送到监控系统
        pass

    async def _update_model_accuracy(self, feedback: FeedbackData) -> None:
        """更新模型准确率"""
        # 更新检测模型的准确率统计
        pass

    async def _adjust_detection_sensitivity(self, feedback: FeedbackData) -> None:
        """调整检测灵敏度"""
        # 根据负面反馈调整检测参数
        pass

    def _update_feedback_stats(self, feedback: FeedbackData) -> None:
        """更新反馈统计"""
        if feedback.accuracy is not None:
            self.stats["feedback_accuracy_sum"] += feedback.accuracy
            self.stats["feedback_accuracy_count"] += 1

        if feedback.user_satisfaction is not None:
            self.stats["feedback_satisfaction_sum"] += feedback.user_satisfaction
            self.stats["feedback_satisfaction_count"] += 1

    def _get_system_status(self) -> Dict[str, Any]:
        """获取系统状态"""
        return {
            "is_running": self.is_running,
            "uptime": time.time() - self.stats.get("start_time", time.time()),
            "active_workers": len([t for t in self.worker_tasks if not t.done()]),
        }

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            "stats": dict(self.stats),
            "event_history_size": len(self.event_history),
            "feedback_history_size": len(self.feedback_history),
            "active_policies": len([p for p in self.policies if p.enabled]),
            "adaptive_thresholds": self.adaptive_thresholds.copy(),
            "websocket_clients": len(self.websocket_clients),
        }

    async def update_policy(self, policy_id: str, updates: Dict[str, Any]) -> bool:
        """更新响应策略"""
        for policy in self.policies:
            if policy.policy_id == policy_id:
                for key, value in updates.items():
                    if hasattr(policy, key):
                        setattr(policy, key, value)
                logger.info(f"策略已更新: {policy_id}")
                return True
        return False

    async def add_policy(self, policy_data: Dict[str, Any]) -> None:
        """添加新策略"""
        policy = ResponsePolicy(**policy_data)
        self.policies.append(policy)
        self.policies.sort(key=lambda p: p.priority)
        logger.info(f"新策略已添加: {policy.policy_id}")

    def cleanup(self) -> None:
        """清理资源"""
        self.event_history.clear()
        self.feedback_history.clear()
        self.stats.clear()
        self.websocket_clients.clear()


# 使用示例
async def main() -> None:
    # 创建实时反馈系统
    feedback_system = RealtimeFeedbackSystem(
        {
            "policy_file": "policies.json",
            "notification_config": "notifications.json",
            "websocket_host": "0.0.0.0",
            "websocket_port": 8765,
        }
    )

    # 启动系统
    await feedback_system.start()

    # 模拟事件
    await feedback_system.process_event(
        {
            "event_type": "jailbreak_detected",
            "severity": "high",
            "source": "ios_app_1",
            "details": {"confidence": 0.85, "jailbreak_type": "rootless"},
        }
    )

    # 模拟反馈
    await feedback_system.submit_feedback(
        {
            "event_id": "evt_123",
            "feedback_type": "positive",
            "accuracy": 0.9,
            "user_satisfaction": 4,
        }
    )

    # 等待处理
    await asyncio.sleep(5)

    # 获取统计
    stats = feedback_system.get_statistics()
    print(f"系统统计: {stats}")

    # 停止系统
    await feedback_system.stop()


if __name__ == "__main__":
    asyncio.run(main())
