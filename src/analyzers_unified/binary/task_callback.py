#!/usr/bin/env python3

"""
任务结果回调通知模块 v0.3.8

支持Webhook方式在任务完成时主动推送结果。

作者: Claude
日期: 2026-02-17
版本: 0.3.8-beta
"""

import hashlib
import hmac
import json
import logging
import queue
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import requests


logger = logging.getLogger("binary_analysis.task_callback")


class CallbackEventType(Enum):
    """回调事件类型"""

    TASK_COMPLETED = "task.completed"
    TASK_FAILED = "task.failed"
    TASK_PROGRESS = "task.progress"
    TASK_CANCELLED = "task.cancelled"


@dataclass
class WebhookConfig:
    """Webhook配置"""

    url: str
    secret: Optional[str] = None
    enabled: bool = True
    retry_count: int = 3
    retry_delay: float = 1.0
    timeout: float = 30.0
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class CallbackEvent:
    """回调事件"""

    event_type: CallbackEventType
    task_id: str
    task_type: str
    status: str
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    progress: float = 0.0
    timestamp: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "event_type": self.event_type.value,
            "task_id": self.task_id,
            "task_type": self.task_type,
            "status": self.status,
            "result": self.result,
            "error": self.error,
            "progress": self.progress,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


class WebhookSender:
    """Webhook发送器"""

    def __init__(self, config: WebhookConfig) -> None:
        """初始化发送器"""
        self.config = config
        self._session = requests.Session()

    def _generate_signature(self, payload: str) -> str:
        """生成签名"""
        if not self.config.secret:
            return ""

        return hmac.new(
            self.config.secret.encode(),
            payload.encode(),
            hashlib.sha256,
        ).hexdigest()

    def send(self, event: CallbackEvent) -> bool:
        """
        发送回调

        Args:
            event: 回调事件

        Returns:
            bool: 是否成功
        """
        if not self.config.enabled:
            logger.debug(f"Webhook disabled, skipping: {event.task_id}")
            return False

        payload = json.dumps(event.to_dict(), ensure_ascii=False)
        headers = {
            "Content-Type": "application/json",
            "X-Webhook-Event": event.event_type.value,
            "X-Task-Id": event.task_id,
            "X-Timestamp": str(int(event.timestamp)),
        }

        # 添加签名
        if self.config.secret:
            signature = self._generate_signature(payload)
            headers["X-Webhook-Signature"] = signature

        # 合并自定义headers
        headers.update(self.config.headers)

        # 重试发送
        for attempt in range(self.config.retry_count):
            try:
                response = self._session.post(
                    self.config.url,
                    data=payload,
                    headers=headers,
                    timeout=self.config.timeout,
                )

                if response.status_code < 400:
                    logger.info(f"Webhook sent successfully: {event.task_id} -> {self.config.url}")
                    return True
                logger.warning(
                    f"Webhook failed ({response.status_code}): "
                    f"{event.task_id}, attempt {attempt + 1}"
                )

            except requests.RequestException as e:
                logger.warning(f"Webhook request error: {e}, attempt {attempt + 1}")

            # 等待重试
            if attempt < self.config.retry_count - 1:
                time.sleep(self.config.retry_delay * (attempt + 1))

        logger.error(f"Webhook delivery failed after {self.config.retry_count} attempts")
        return False


class CallbackDispatcher:
    """回调调度器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化调度器"""
        self.config = config or {}
        self._webhooks: Dict[str, WebhookSender] = {}
        self._callbacks: Dict[str, List[Callable]] = {}
        self._event_queue: queue.Queue = queue.Queue()
        self._dispatcher_thread: Optional[threading.Thread] = None
        self._running = False

        # 默认配置
        self._default_retry_count = self.config.get("retry_count", 3)
        self._default_retry_delay = self.config.get("retry_delay", 1.0)
        self._default_timeout = self.config.get("timeout", 30.0)

    def register_webhook(self, name: str, config: WebhookConfig) -> None:
        """
        注册Webhook

        Args:
            name: Webhook名称
            config: Webhook配置
        """
        self._webhooks[name] = WebhookSender(config)
        logger.info(f"Registered webhook: {name} -> {config.url}")

    def remove_webhook(self, name: str) -> None:
        """移除Webhook"""
        if name in self._webhooks:
            del self._webhooks[name]
            logger.info(f"Removed webhook: {name}")

    def register_callback(self, event_type: CallbackEventType, callback: Callable) -> None:
        """
        注册回调函数

        Args:
            event_type: 事件类型
            callback: 回调函数
        """
        key = event_type.value
        if key not in self._callbacks:
            self._callbacks[key] = []
        self._callbacks[key].append(callback)
        logger.info(f"Registered callback for: {key}")

    def dispatch(self, event: CallbackEvent) -> None:
        """
        分发事件

        Args:
            event: 回调事件
        """
        # 放入队列异步处理
        self._event_queue.put(event)

        # 直接执行本地回调
        key = event.event_type.value
        if key in self._callbacks:
            for callback in self._callbacks[key]:
                try:
                    callback(event)
                except Exception as e:
                    logger.error(f"Callback error: {e}")

    def start(self) -> None:
        """启动调度器"""
        if self._running:
            return

        self._running = True
        self._dispatcher_thread = threading.Thread(
            target=self._dispatch_loop,
            name="CallbackDispatcher",
            daemon=True,
        )
        self._dispatcher_thread.start()
        logger.info("CallbackDispatcher started")

    def stop(self) -> None:
        """停止调度器"""
        self._running = False
        if self._dispatcher_thread:
            self._dispatcher_thread.join(timeout=5.0)
        logger.info("CallbackDispatcher stopped")

    def _dispatch_loop(self) -> None:
        """分发循环"""
        while self._running:
            try:
                event = self._event_queue.get(timeout=1.0)
                self._send_to_webhooks(event)
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Dispatch error: {e}")

    def _send_to_webhooks(self, event: CallbackEvent) -> None:
        """发送到所有Webhooks"""
        for name, sender in self._webhooks.items():
            try:
                sender.send(event)
            except Exception as e:
                logger.error(f"Webhook {name} error: {e}")

    def get_webhook_names(self) -> List[str]:
        """获取已注册的Webhook名称"""
        return list(self._webhooks.keys())


class TaskCallbackService:
    """
    任务回调服务

    将TaskEngine与Webhook通知集成。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化服务"""
        self.config = config or {}
        self._dispatcher = CallbackDispatcher(config)
        self._webhook_configs: Dict[str, WebhookConfig] = {}

    def add_webhook(
        self,
        name: str,
        url: str,
        secret: Optional[str] = None,
        enabled: bool = True,
    ):
        """
        添加Webhook

        Args:
            name: Webhook名称
            url: Webhook URL
            secret: 签名密钥
            enabled: 是否启用
        """
        config = WebhookConfig(
            url=url,
            secret=secret,
            enabled=enabled,
            retry_count=self._dispatcher._default_retry_count,
            retry_delay=self._dispatcher._default_retry_delay,
            timeout=self._dispatcher._default_timeout,
        )
        self._webhook_configs[name] = config
        self._dispatcher.register_webhook(name, config)

    def remove_webhook(self, name: str) -> None:
        """移除Webhook"""
        if name in self._webhook_configs:
            del self._webhook_configs[name]
            self._dispatcher.remove_webhook(name)

    def on_task_complete(
        self,
        task_id: str,
        task_type: str,
        result: Dict[str, Any],
    ):
        """任务完成回调"""
        event = CallbackEvent(
            event_type=CallbackEventType.TASK_COMPLETED,
            task_id=task_id,
            task_type=task_type,
            status="completed",
            result=result,
            progress=100.0,
        )
        self._dispatcher.dispatch(event)

    def on_task_fail(
        self,
        task_id: str,
        task_type: str,
        error: str,
    ):
        """任务失败回调"""
        event = CallbackEvent(
            event_type=CallbackEventType.TASK_FAILED,
            task_id=task_id,
            task_type=task_type,
            status="failed",
            error=error,
        )
        self._dispatcher.dispatch(event)

    def on_task_progress(
        self,
        task_id: str,
        task_type: str,
        progress: float,
    ):
        """任务进度回调"""
        event = CallbackEvent(
            event_type=CallbackEventType.TASK_PROGRESS,
            task_id=task_id,
            task_type=task_type,
            status="processing",
            progress=progress,
        )
        self._dispatcher.dispatch(event)

    def on_task_cancel(self, task_id: str, task_type: str) -> None:
        """任务取消回调"""
        event = CallbackEvent(
            event_type=CallbackEventType.TASK_CANCELLED,
            task_id=task_id,
            task_type=task_type,
            status="cancelled",
        )
        self._dispatcher.dispatch(event)

    def start(self) -> None:
        """启动服务"""
        self._dispatcher.start()

    def stop(self) -> None:
        """停止服务"""
        self._dispatcher.stop()


# 便捷函数
def create_callback_service(config: Optional[Dict[str, Any]] = None) -> TaskCallbackService:
    """创建回调服务"""
    return TaskCallbackService(config)


def send_test_webhook(url: str, secret: Optional[str] = None) -> bool:
    """
    发送测试Webhook

    Args:
        url: Webhook URL
        secret: 签名密钥

    Returns:
        bool: 是否成功
    """
    config = WebhookConfig(url=url, secret=secret)
    sender = WebhookSender(config)

    event = CallbackEvent(
        event_type=CallbackEventType.TASK_COMPLETED,
        task_id="test-task-id",
        task_type="test",
        status="completed",
        result={"message": "This is a test webhook"},
    )

    return sender.send(event)
