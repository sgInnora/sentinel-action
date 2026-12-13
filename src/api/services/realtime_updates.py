"""
WebSocket实时更新服务
==================

提供实时分析进度推送。

功能:
- 实时进度推送
- 多客户端管理
- 心跳检测
- 自动重连
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class MessageType(Enum):
    """消息类型"""

    PROGRESS = "progress"
    RESULT = "result"
    ERROR = "error"
    HEARTBEAT = "heartbeat"
    SUBSCRIBE = "subscribe"
    UNSUBSCRIBE = "unsubscribe"


class ConnectionState(Enum):
    """连接状态"""

    CONNECTING = "connecting"
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    RECONNECTING = "reconnecting"


@dataclass
class ProgressMessage:
    """进度消息"""

    task_id: str
    progress: float  # 0-100
    status: str
    message: str
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class WSClient:
    """WebSocket客户端"""

    client_id: str
    websocket: Any
    subscriptions: List[str] = field(default_factory=list)
    state: ConnectionState = ConnectionState.CONNECTING
    last_heartbeat: datetime = field(default_factory=datetime.now)


class RealtimeManager:
    """实时更新管理器"""

    def __init__(self) -> None:
        self.clients: Dict[str, WSClient] = {}
        self.subscriptions: Dict[str, List[str]] = {}  # task_id -> [client_ids]
        self._heartbeat_task: Optional[asyncio.Task] = None

    async def connect(self, client_id: str, websocket: Any) -> None:
        """客户端连接"""
        client = WSClient(client_id=client_id, websocket=websocket, state=ConnectionState.CONNECTED)
        self.clients[client_id] = client
        self._start_heartbeat()

    async def disconnect(self, client_id: str) -> None:
        """客户端断开"""
        if client_id in self.clients:
            # 取消订阅
            for task_id in self.clients[client_id].subscriptions:
                if task_id in self.subscriptions:
                    self.subscriptions[task_id].remove(client_id)

            del self.clients[client_id]

    async def subscribe(self, client_id: str, task_id: str) -> None:
        """订阅任务进度"""
        if client_id in self.clients:
            self.clients[client_id].subscriptions.append(task_id)

            if task_id not in self.subscriptions:
                self.subscriptions[task_id] = []

            if client_id not in self.subscriptions[task_id]:
                self.subscriptions[task_id].append(client_id)

    async def unsubscribe(self, client_id: str, task_id: str) -> None:
        """取消订阅"""
        if client_id in self.clients:
            if task_id in self.clients[client_id].subscriptions:
                self.clients[client_id].subscriptions.remove(task_id)

            if task_id in self.subscriptions:
                if client_id in self.subscriptions[task_id]:
                    self.subscriptions[task_id].remove(client_id)

    async def broadcast_progress(
        self, task_id: str, progress: float, status: str, message: str
    ) -> None:
        """广播进度更新"""
        msg = {
            "type": MessageType.PROGRESS.value,
            "task_id": task_id,
            "progress": progress,
            "status": status,
            "message": message,
            "timestamp": datetime.now().isoformat(),
        }

        await self._broadcast(task_id, msg)

    async def broadcast_result(self, task_id: str, result: Dict) -> None:
        """广播结果"""
        msg = {
            "type": MessageType.RESULT.value,
            "task_id": task_id,
            "result": result,
            "timestamp": datetime.now().isoformat(),
        }

        await self._broadcast(task_id, msg)

    async def _broadcast(self, task_id: str, message: Dict) -> None:
        """向订阅者广播"""
        if task_id not in self.subscriptions:
            return

        client_ids = self.subscriptions.get(task_id, [])

        for client_id in client_ids:
            if client_id in self.clients:
                client = self.clients[client_id]
                try:
                    await client.websocket.send_json(message)
                except Exception:
                    # 连接断开
                    await self.disconnect(client_id)

    async def send_to_client(self, client_id: str, message: Dict) -> None:
        """发送消息给客户端"""
        if client_id in self.clients:
            try:
                await self.clients[client_id].websocket.send_json(message)
            except Exception:
                await self.disconnect(client_id)

    async def _heartbeat_loop(self) -> None:
        """心跳检测循环"""
        while True:
            await asyncio.sleep(30)  # 30秒心跳

            now = datetime.now()
            for client_id, client in list(self.clients.items()):
                # 检查最后一次心跳
                if (now - client.last_heartbeat).seconds > 60:
                    # 超时断开
                    await self.disconnect(client_id)

    def _start_heartbeat(self) -> None:
        """启动心跳"""
        if not self._heartbeat_task:
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())


# 全局单例
_realtime_manager: Optional[RealtimeManager] = None


def get_realtime_manager() -> RealtimeManager:
    """获取实时管理器"""
    global _realtime_manager
    if _realtime_manager is None:
        _realtime_manager = RealtimeManager()
    return _realtime_manager


async def send_progress(task_id: str, progress: float, status: str, message: str) -> None:
    """便捷函数: 发送进度"""
    manager = get_realtime_manager()
    await manager.broadcast_progress(task_id, progress, status, message)
