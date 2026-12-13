import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
WebSocket connection management for real-time updates
"""
import asyncio
import json
import logging
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Set

from fastapi import WebSocket, WebSocketDisconnect
from pydantic import BaseModel


logger = logging.getLogger(__name__)


class ConnectionStats(BaseModel):
    """WebSocket连接统计信息"""

    user_id: str
    client_info: dict
    connected_at: float
    last_ping: float
    last_activity: float
    message_count: int = 0
    reconnect_count: int = 0
    latency_ms: float = 0


class WebSocketMonitor:
    """WebSocket连接监控器"""

    def __init__(self) -> None:
        self.connections: Dict[str, ConnectionStats] = {}
        self.stats = {
            "total_connections": 0,
            "active_connections": 0,
            "dropped_connections": 0,
            "reconnections": 0,
            "avg_latency_ms": 0,
            "total_messages": 0,
        }
        self.lock = threading.RLock()
        self.start_background_monitor()

    def register_connection(self, user_id: str, client_info: dict) -> None:
        """注册新连接"""
        now = time.time()
        with self.lock:
            self.connections[user_id] = ConnectionStats(
                user_id=user_id,
                client_info=client_info,
                connected_at=now,
                last_ping=now,
                last_activity=now,
            )
            self.stats["total_connections"] += 1
            self.stats["active_connections"] += 1

    def update_connection(self, user_id: str, **kwargs: Any) -> None:
        """更新连接状态"""
        with self.lock:
            if user_id in self.connections:
                for key, value in kwargs.items():
                    if hasattr(self.connections[user_id], key):
                        setattr(self.connections[user_id], key, value)

    def record_ping(self, user_id: str, latency_ms: float) -> None:
        """记录ping响应"""
        with self.lock:
            if user_id in self.connections:
                self.connections[user_id].last_ping = time.time()
                self.connections[user_id].latency_ms = latency_ms

                # 更新平均延迟
                total_latency = sum(conn.latency_ms for conn in self.connections.values())
                self.stats["avg_latency_ms"] = (
                    total_latency / len(self.connections) if self.connections else 0
                )

    def record_message(self, user_id: str) -> None:
        """记录消息活动"""
        with self.lock:
            if user_id in self.connections:
                self.connections[user_id].message_count += 1
                self.connections[user_id].last_activity = time.time()
                self.stats["total_messages"] += 1

    def record_disconnect(self, user_id: str) -> None:
        """记录连接断开"""
        with self.lock:
            if user_id in self.connections:
                del self.connections[user_id]
                self.stats["active_connections"] -= 1
                self.stats["dropped_connections"] += 1

    def record_reconnect(self, user_id: str, client_info: dict) -> None:
        """记录重连"""
        with self.lock:
            now = time.time()
            if user_id in self.connections:
                self.connections[user_id].reconnect_count += 1
                self.connections[user_id].last_activity = now
                self.connections[user_id].last_ping = now
            else:
                self.register_connection(user_id, client_info)

            self.stats["reconnections"] += 1

    def get_connection_stats(self, user_id: str) -> Optional[ConnectionStats]:
        """获取连接统计信息"""
        with self.lock:
            return self.connections.get(user_id)

    def get_global_stats(self) -> dict:
        """获取全局统计信息"""
        with self.lock:
            return self.stats.copy()

    def get_inactive_connections(self, timeout_seconds: int = 60) -> List[str]:
        """获取非活动连接列表"""
        with self.lock:
            now = time.time()
            return [
                user_id
                for user_id, stats in self.connections.items()
                if now - stats.last_ping > timeout_seconds
            ]

    def start_background_monitor(self) -> None:
        """启动后台监控线程"""
        threading.Thread(target=self._monitor_loop, daemon=True).start()
        logger.info("WebSocket监控后台线程已启动")

    def _monitor_loop(self) -> None:
        """监控循环"""
        while True:
            try:
                # 检查非活动连接
                inactive_connections = self.get_inactive_connections(timeout_seconds=120)
                if inactive_connections:
                    logger.warning(f"检测到 {len(inactive_connections)} 个非活动连接")

                # 记录当前统计信息
                if self.stats["active_connections"] > 0:
                    logger.info(
                        f"WebSocket统计: 活动={self.stats['active_connections']}, "
                        f"平均延迟={self.stats['avg_latency_ms']:.2f}ms, "
                        f"消息总数={self.stats['total_messages']}"
                    )

                # 每30秒运行一次
                time.sleep(30)
            except Exception as e:
                logger.error(f"WebSocket监控线程错误: {e}")
                time.sleep(60)  # 错误后等待较长时间再重试


class ConnectionManager:
    """
    WebSocket连接管理器，提供以下功能:
    1. 连接管理：添加、移除和跟踪连接
    2. 用户消息广播：向特定用户或所有用户发送消息
    3. 分析进度更新：发送分析任务进度更新
    4. 比较进度更新：发送批量比较进度更新
    5. 协作消息：在多用户环境中同步协作操作
    6. 连接监控：跟踪连接状态和性能
    7. 心跳机制：保持连接活跃并监测连接健康状况
    """

    def __init__(self) -> None:
        """初始化连接管理器"""
        # 按用户ID分组的连接
        self.user_connections: Dict[str, Set[WebSocket]] = {}
        # 按分析ID分组的连接
        self.analysis_connections: Dict[int, Set[WebSocket]] = {}
        # 按比较批次ID分组的连接
        self.comparison_connections: Dict[str, Set[WebSocket]] = {}
        # 所有活跃连接的列表
        self.active_connections: List[WebSocket] = []
        # 连接对应的用户ID映射
        self.connection_to_user: Dict[WebSocket, str] = {}
        # 同步锁，防止并发修改
        self.lock = asyncio.Lock()
        # 心跳间隔 (秒)
        self.heartbeat_interval = 30
        # 连接监控
        self.monitor = WebSocketMonitor()

    async def connect(self, websocket: WebSocket, user_id: str) -> None:
        """
        注册新的WebSocket连接

        Args:
            websocket: WebSocket连接
            user_id: 用户ID
        """
        await websocket.accept()

        # 收集客户端信息
        client_info = {
            "user_agent": websocket.headers.get("user-agent", "unknown"),
            "ip": websocket.client.host,
            "port": websocket.client.port,
            "connection_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

        async with self.lock:
            # 添加到活跃连接
            self.active_connections.append(websocket)

            # 记录连接到用户的映射
            self.connection_to_user[websocket] = user_id

            # 按用户ID分组
            if user_id not in self.user_connections:
                self.user_connections[user_id] = set()
            self.user_connections[user_id].add(websocket)

            # 向监控器注册连接
            self.monitor.register_connection(user_id, client_info)

        # 启动心跳任务
        asyncio.create_task(self._heartbeat(websocket, user_id))

        logger.info(f"用户 {user_id} 建立WebSocket连接")

    async def disconnect(self, websocket: WebSocket, user_id: Optional[str] = None) -> None:
        """
        断开WebSocket连接并清理资源

        Args:
            websocket: WebSocket连接
            user_id: 用户ID (可选，如果未提供则从映射中查找)
        """
        # 如果未提供用户ID，从映射中查找
        if user_id is None and websocket in self.connection_to_user:
            user_id = self.connection_to_user[websocket]

        async with self.lock:
            # 从活跃连接中移除
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)

            # 从连接映射中移除
            if websocket in self.connection_to_user:
                del self.connection_to_user[websocket]

            # 从用户连接中移除
            if user_id and user_id in self.user_connections:
                if websocket in self.user_connections[user_id]:
                    self.user_connections[user_id].remove(websocket)
                if not self.user_connections[user_id]:
                    del self.user_connections[user_id]
                    # 记录到监控器
                    self.monitor.record_disconnect(user_id)

            # 从分析连接中移除
            for analysis_id, connections in list(self.analysis_connections.items()):
                if websocket in connections:
                    connections.remove(websocket)
                    if not connections:
                        del self.analysis_connections[analysis_id]

            # 从比较连接中移除
            for batch_id, connections in list(self.comparison_connections.items()):
                if websocket in connections:
                    connections.remove(websocket)
                    if not connections:
                        del self.comparison_connections[batch_id]

        logger.info(f"用户 {user_id if user_id else 'unknown'} 断开WebSocket连接")

    async def subscribe_to_analysis(self, websocket: WebSocket, analysis_id: int) -> None:
        """
        订阅特定分析的更新

        Args:
            websocket: WebSocket连接
            analysis_id: 分析ID
        """
        async with self.lock:
            if analysis_id not in self.analysis_connections:
                self.analysis_connections[analysis_id] = set()
            self.analysis_connections[analysis_id].add(websocket)

        logger.info(f"WebSocket连接订阅分析 {analysis_id}")

    async def unsubscribe_from_analysis(self, websocket: WebSocket, analysis_id: int) -> None:
        """
        取消订阅特定分析的更新

        Args:
            websocket: WebSocket连接
            analysis_id: 分析ID
        """
        async with self.lock:
            if analysis_id in self.analysis_connections:
                if websocket in self.analysis_connections[analysis_id]:
                    self.analysis_connections[analysis_id].remove(websocket)
                if not self.analysis_connections[analysis_id]:
                    del self.analysis_connections[analysis_id]

        logger.info(f"WebSocket连接取消订阅分析 {analysis_id}")

    async def subscribe_to_comparison(self, websocket: WebSocket, batch_id: str) -> None:
        """
        订阅特定批量比较的更新

        Args:
            websocket: WebSocket连接
            batch_id: 批量比较ID
        """
        async with self.lock:
            if batch_id not in self.comparison_connections:
                self.comparison_connections[batch_id] = set()
            self.comparison_connections[batch_id].add(websocket)

        logger.info(f"WebSocket连接订阅比较 {batch_id}")

    async def unsubscribe_from_comparison(self, websocket: WebSocket, batch_id: str) -> None:
        """
        取消订阅特定批量比较的更新

        Args:
            websocket: WebSocket连接
            batch_id: 批量比较ID
        """
        async with self.lock:
            if batch_id in self.comparison_connections:
                if websocket in self.comparison_connections[batch_id]:
                    self.comparison_connections[batch_id].remove(websocket)
                if not self.comparison_connections[batch_id]:
                    del self.comparison_connections[batch_id]

        logger.info(f"WebSocket连接取消订阅比较 {batch_id}")

    async def send_personal_message(self, message: Dict[str, Any], user_id: str) -> None:
        """
        向特定用户的所有连接发送消息

        Args:
            message: 要发送的消息
            user_id: 用户ID
        """
        if user_id not in self.user_connections:
            return

        disconnected = set()
        for connection in self.user_connections[user_id]:
            try:
                await connection.send_json(message)
                # 记录消息活动
                self.monitor.record_message(user_id)
            except Exception as e:
                logger.error(f"发送消息失败: {e!s}")
                disconnected.add(connection)

        # 移除断开的连接
        if disconnected:
            async with self.lock:
                for connection in disconnected:
                    if connection in self.user_connections[user_id]:
                        self.user_connections[user_id].remove(connection)
                    if connection in self.active_connections:
                        self.active_connections.remove(connection)
                    if connection in self.connection_to_user:
                        del self.connection_to_user[connection]

                if not self.user_connections[user_id]:
                    del self.user_connections[user_id]
                    # 记录到监控器
                    self.monitor.record_disconnect(user_id)

    async def broadcast_to_tenant(self, message: Dict[str, Any], tenant_id: str) -> int:
        """【c668 新增】向租户内全部用户推送消息（通知系统实时推送）。

        按 tenant_id 过滤活跃连接（connection_to_tenant 映射）——向租户内
        全部用户的连接推送消息。

        Args:
            message: 要发送的消息
            tenant_id: 租户 ID

        Returns:
            int: 成功推送的连接数
        """
        sent_count = 0
        disconnected = set()

        # 收集目标连接（tenant_id 匹配）
        target_connections = []
        if hasattr(self, "connection_to_tenant"):
            for ws, tid in self.connection_to_tenant.items():
                if tid == tenant_id:
                    target_connections.append(ws)

        # 向目标连接推送消息
        for ws in target_connections:
            try:
                await ws.send_json(message)
                sent_count += 1
                # 记录消息活动
                user_id = self.connection_to_user.get(ws)
                if user_id:
                    self.monitor.record_message(user_id)
            except Exception as e:
                logger.error(f"租户广播推送失败: {e!s}")
                disconnected.add(ws)

        # 清理断开的连接
        if disconnected:
            async with self.lock:
                for ws in disconnected:
                    if ws in self.active_connections:
                        self.active_connections.remove(ws)
                    user_id = self.connection_to_user.pop(ws, None)
                    if hasattr(self, "connection_to_tenant"):
                        self.connection_to_tenant.pop(ws, None)
                    if user_id and user_id in self.user_connections:
                        self.user_connections[user_id].discard(ws)
                        if not self.user_connections[user_id]:
                            del self.user_connections[user_id]
                            self.monitor.record_disconnect(user_id)

        return sent_count

    async def broadcast(self, message: Dict[str, Any]) -> None:
        """
        向所有连接广播消息

        Args:
            message: 要广播的消息
        """
        disconnected = []

        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.error(f"广播消息失败: {e!s}")
                disconnected.append(connection)

        # 移除断开的连接
        if disconnected:
            async with self.lock:
                for connection in disconnected:
                    if connection in self.active_connections:
                        self.active_connections.remove(connection)

                    # 从用户连接中移除
                    for user_id, connections in list(self.user_connections.items()):
                        if connection in connections:
                            connections.remove(connection)
                            if not connections:
                                del self.user_connections[user_id]

                    # 从分析连接中移除
                    for analysis_id, connections in list(self.analysis_connections.items()):
                        if connection in connections:
                            connections.remove(connection)
                            if not connections:
                                del self.analysis_connections[analysis_id]

    async def send_analysis_update(
        self, analysis_id: int, progress: int, status: str, message: Optional[str] = None
    ) -> None:
        """
        发送分析进度更新

        Args:
            analysis_id: 分析ID
            progress: 进度百分比(0-100)
            status: 分析状态
            message: 可选的状态消息
        """
        update_message = {
            "type": "analysis_progress",
            "data": {
                "analysis_id": analysis_id,
                "progress": progress,
                "status": status,
                "timestamp": int(asyncio.get_running_loop().time()),
            },
        }

        if message:
            update_message["data"]["message"] = message

        # 如果有订阅该分析的连接，只发送给它们
        if analysis_id in self.analysis_connections:
            disconnected = set()
            for connection in self.analysis_connections[analysis_id]:
                try:
                    await connection.send_json(update_message)
                except Exception as e:
                    logger.error(f"发送分析更新失败: {e!s}")
                    disconnected.add(connection)

            # 移除断开的连接
            if disconnected:
                async with self.lock:
                    for connection in disconnected:
                        self.analysis_connections[analysis_id].remove(connection)
                        if connection in self.active_connections:
                            self.active_connections.remove(connection)

                    if not self.analysis_connections[analysis_id]:
                        del self.analysis_connections[analysis_id]

    async def send_comparison_update(
        self, batch_id: str, data: Dict[str, Any], update_type: str = "update"
    ) -> None:
        """
        发送比较进度更新

        Args:
            batch_id: 批次比较ID
            data: 更新数据
            update_type: 更新类型 ("update", "started", "completed", "error")
        """
        update_message = {
            "type": f"batch_comparison_{update_type}",
            "data": {
                **data,
                "batch_id": batch_id,
                "timestamp": int(asyncio.get_running_loop().time()),
            },
        }

        # 如果有订阅该比较的连接，只发送给它们
        if batch_id in self.comparison_connections:
            disconnected = set()
            for connection in self.comparison_connections[batch_id]:
                try:
                    await connection.send_json(update_message)
                except Exception as e:
                    logger.error(f"发送比较更新失败: {e!s}")
                    disconnected.add(connection)

            # 移除断开的连接
            if disconnected:
                async with self.lock:
                    for connection in disconnected:
                        self.comparison_connections[batch_id].remove(connection)
                        if connection in self.active_connections:
                            self.active_connections.remove(connection)

                    if not self.comparison_connections[batch_id]:
                        del self.comparison_connections[batch_id]

    async def broadcast_collaboration_update(
        self, user_id: str, update_type: str, data: Dict[str, Any]
    ) -> None:
        """
        广播协作更新消息

        Args:
            user_id: 发送更新的用户ID
            update_type: 更新类型 (annotation, note, tag, etc.)
            data: 更新数据
        """
        message = {
            "type": "collaboration_update",
            "data": {
                "update_type": update_type,
                "user_id": user_id,
                "timestamp": int(asyncio.get_running_loop().time()),
                "content": data,
            },
        }

        # 向所有连接广播，除了发送者
        disconnected = []

        for connection in self.active_connections:
            # 检查是否是发送者
            is_sender = False
            for conn in self.user_connections.get(user_id, []):
                if conn == connection:
                    is_sender = True
                    break

            # 不发送给自己
            if not is_sender:
                try:
                    await connection.send_json(message)
                except Exception as e:
                    logger.error(f"广播协作更新失败: {e!s}")
                    disconnected.append(connection)

        # 移除断开的连接
        if disconnected:
            async with self.lock:
                for connection in disconnected:
                    if connection in self.active_connections:
                        self.active_connections.remove(connection)

                    # 从用户连接中移除
                    for uid, connections in list(self.user_connections.items()):
                        if connection in connections:
                            connections.remove(connection)
                            if not connections:
                                del self.user_connections[uid]

                    # 从分析连接中移除
                    for aid, connections in list(self.analysis_connections.items()):
                        if connection in connections:
                            connections.remove(connection)
                            if not connections:
                                del self.analysis_connections[aid]

    async def _heartbeat(self, websocket: WebSocket, user_id: str) -> None:
        """
        发送定期心跳消息以保持连接活跃

        Args:
            websocket: WebSocket连接
            user_id: 用户ID
        """
        try:
            while True:
                # 检查连接是否仍然存在
                if websocket not in self.active_connections:
                    break

                # 发送心跳消息
                ping_data = {"type": "ping", "timestamp": time.time()}

                start_time = time.time()
                try:
                    # 发送ping
                    await websocket.send_json(ping_data)

                    # 等待pong响应（最多5秒）
                    response = await asyncio.wait_for(websocket.receive_json(), timeout=5)

                    if response.get("type") == "pong":
                        # 计算延迟并记录ping
                        latency_ms = (time.time() - start_time) * 1000
                        self.monitor.record_ping(user_id, latency_ms)
                except TimeoutError:
                    logger.warning(f"用户 {user_id} 的心跳响应超时")
                except Exception as e:
                    logger.error(f"心跳处理错误: {e!s}")
                    # 连接可能已经断开
                    await self.disconnect(websocket, user_id)
                    break

                # 等待下一个心跳周期
                await asyncio.sleep(self.heartbeat_interval)

        except WebSocketDisconnect:
            await self.disconnect(websocket, user_id)
        except Exception as e:
            logger.error(f"心跳任务错误: {e!s}")
            await self.disconnect(websocket, user_id)

    def get_connection_status(self) -> dict:
        """
        获取连接状态统计信息

        Returns:
            dict: 连接状态统计
        """
        return {
            "global_stats": self.monitor.get_global_stats(),
            "active_connections": len(self.active_connections),
            "user_connections": {
                user_id: len(connections) for user_id, connections in self.user_connections.items()
            },
            "analysis_subscriptions": len(self.analysis_connections),
            "comparison_subscriptions": len(self.comparison_connections),
        }

    def get_inactive_users(self, timeout_seconds: int = 120) -> List[str]:
        """
        获取不活跃的用户列表

        Args:
            timeout_seconds: 不活跃的时间阈值(秒)

        Returns:
            List[str]: 不活跃用户的ID列表
        """
        return self.monitor.get_inactive_connections(timeout_seconds)


# 创建全局连接管理器实例
manager = ConnectionManager()
