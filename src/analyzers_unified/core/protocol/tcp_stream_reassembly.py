#!/usr/bin/env python3
"""
TCP流重组引擎
=============

实现TCP数据包重组为完整数据流的核心引擎。
支持乱序包处理、连接状态跟踪和流重建。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import asyncio
import hashlib
import logging
import struct
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


# 配置日志
logger = logging.getLogger(__name__)


class TCPState(Enum):
    """TCP连接状态枚举"""

    CLOSED = "closed"
    LISTEN = "listen"
    SYN_SENT = "syn_sent"
    SYN_RECEIVED = "syn_received"
    ESTABLISHED = "established"
    FIN_WAIT_1 = "fin_wait_1"
    FIN_WAIT_2 = "fin_wait_2"
    CLOSE_WAIT = "close_wait"
    CLOSING = "closing"
    LAST_ACK = "last_ack"
    TIME_WAIT = "time_wait"


@dataclass
class TCPPacket:
    """TCP数据包结构"""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    flags: int
    window: int
    data: bytes
    timestamp: float
    length: int = field(init=False)

    def __post_init__(self) -> None:
        self.length = len(self.data)

    @property
    def connection_id(self) -> str:
        """生成连接唯一标识"""
        # 使用排序后的地址对，确保双向流使用同一ID
        addr1 = f"{self.src_ip}:{self.src_port}"
        addr2 = f"{self.dst_ip}:{self.dst_port}"
        if addr1 < addr2:
            return f"{addr1}-{addr2}"
        return f"{addr2}-{addr1}"

    @property
    def flow_direction(self) -> str:
        """确定数据流方向"""
        addr1 = f"{self.src_ip}:{self.src_port}"
        addr2 = f"{self.dst_ip}:{self.dst_port}"
        return "forward" if addr1 < addr2 else "reverse"

    def has_flag(self, flag: str) -> bool:
        """检查TCP标志位"""
        flag_map = {
            "FIN": 0x01,
            "SYN": 0x02,
            "RST": 0x04,
            "PSH": 0x08,
            "ACK": 0x10,
            "URG": 0x20,
            "ECE": 0x40,
            "CWR": 0x80,
        }
        return bool(self.flags & flag_map.get(flag.upper(), 0))


@dataclass
class TCPStream:
    """TCP数据流"""

    connection_id: str
    direction: str
    packets: List[TCPPacket] = field(default_factory=list)
    data_segments: Dict[int, bytes] = field(default_factory=dict)
    next_seq: int = 0
    max_seq: int = 0
    reassembled_data: bytes = b""
    is_complete: bool = False
    start_time: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)

    def add_packet(self, packet: TCPPacket) -> None:
        """添加数据包到流中"""
        self.packets.append(packet)
        self.last_activity = time.time()

        # 如果有数据负载，存储数据段
        if packet.data:
            self.data_segments[packet.seq_num] = packet.data
            self.max_seq = max(self.max_seq, packet.seq_num + len(packet.data))

    def reassemble(self) -> bool:
        """重组数据流"""
        if not self.data_segments:
            return True

        # 如果还没有初始序列号，使用最小的序列号
        if self.next_seq == 0:
            self.next_seq = min(self.data_segments.keys())

        reassembled = b""
        current_seq = self.next_seq

        # 按序列号顺序重组数据
        while current_seq in self.data_segments:
            data = self.data_segments[current_seq]
            reassembled += data
            current_seq += len(data)

        if reassembled:
            self.reassembled_data += reassembled
            self.next_seq = current_seq

            # 清理已处理的数据段
            for seq in list(self.data_segments.keys()):
                if seq < current_seq:
                    del self.data_segments[seq]

            return True

        return False

    @property
    def total_bytes(self) -> int:
        """总字节数"""
        return len(self.reassembled_data)

    @property
    def packet_count(self) -> int:
        """数据包总数"""
        return len(self.packets)


@dataclass
class TCPConnection:
    """TCP连接状态管理"""

    connection_id: str
    src_addr: Tuple[str, int]
    dst_addr: Tuple[str, int]
    state: TCPState = TCPState.CLOSED
    forward_stream: TCPStream = field(init=False)
    reverse_stream: TCPStream = field(init=False)
    start_time: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        self.forward_stream = TCPStream(self.connection_id, "forward")
        self.reverse_stream = TCPStream(self.connection_id, "reverse")

    def update_state(self, packet: TCPPacket) -> None:
        """根据TCP包更新连接状态"""
        self.last_activity = time.time()

        if packet.has_flag("SYN") and not packet.has_flag("ACK"):
            self.state = TCPState.SYN_SENT
        elif packet.has_flag("SYN") and packet.has_flag("ACK"):
            self.state = TCPState.SYN_RECEIVED
        elif packet.has_flag("ACK") and self.state == TCPState.SYN_RECEIVED:
            self.state = TCPState.ESTABLISHED
        elif packet.has_flag("FIN"):
            if self.state == TCPState.ESTABLISHED:
                self.state = TCPState.FIN_WAIT_1
            elif self.state == TCPState.FIN_WAIT_1:
                self.state = TCPState.CLOSING
        elif packet.has_flag("RST"):
            self.state = TCPState.CLOSED

    def add_packet(self, packet: TCPPacket) -> None:
        """添加数据包到适当的流"""
        self.update_state(packet)

        # 根据流方向添加到相应的流
        if packet.flow_direction == "forward":
            self.forward_stream.add_packet(packet)
        else:
            self.reverse_stream.add_packet(packet)

    def reassemble_streams(self) -> Tuple[bool, bool]:
        """重组两个方向的数据流"""
        forward_ok = self.forward_stream.reassemble()
        reverse_ok = self.reverse_stream.reassemble()
        return forward_ok, reverse_ok

    @property
    def is_established(self) -> bool:
        """连接是否已建立"""
        return self.state == TCPState.ESTABLISHED

    @property
    def is_closed(self) -> bool:
        """连接是否已关闭"""
        return self.state in [TCPState.CLOSED, TCPState.TIME_WAIT]

    @property
    def total_bytes(self) -> int:
        """连接总字节数"""
        return self.forward_stream.total_bytes + self.reverse_stream.total_bytes


class TCPStreamReassembler:
    """TCP流重组引擎"""

    def __init__(self, max_connections: int = 1000, timeout: int = 300) -> None:
        """
        初始化TCP流重组引擎

        Args:
            max_connections: 最大连接数
            timeout: 连接超时时间(秒)
        """
        self.max_connections = max_connections
        self.timeout = timeout

        # 连接管理
        self.connections: Dict[str, TCPConnection] = {}
        self.connection_lock = threading.RLock()

        # 统计信息
        self.stats = {
            "total_packets": 0,
            "total_connections": 0,
            "active_connections": 0,
            "reassembled_streams": 0,
            "bytes_processed": 0,
        }

        # 回调函数
        self.callbacks = {
            "new_connection": [],
            "stream_data": [],
            "connection_closed": [],
            "reassembly_complete": [],
        }

        # 清理任务
        self.cleanup_task = None
        self.running = False

    def start(self) -> None:
        """启动重组引擎"""
        self.running = True
        # 启动清理任务
        try:
            loop = asyncio.get_running_loop()
            self.cleanup_task = loop.create_task(self._cleanup_connections())
        except RuntimeError:
            pass  # 非async上下文，跳过清理任务
        logger.info("TCP流重组引擎已启动")

    def stop(self) -> None:
        """停止重组引擎"""
        self.running = False
        if self.cleanup_task:
            self.cleanup_task.cancel()
        logger.info("TCP流重组引擎已停止")

    def register_callback(self, event: str, callback: Callable) -> None:
        """注册事件回调"""
        if event in self.callbacks:
            self.callbacks[event].append(callback)

    def _trigger_callbacks(self, event: str, *args: Any, **kwargs: Any) -> None:
        """触发事件回调"""
        for callback in self.callbacks.get(event, []):
            try:
                callback(*args, **kwargs)
            except Exception as e:
                logger.error(f"回调函数执行失败: {e}")

    async def _cleanup_connections(self) -> None:
        """定期清理超时连接"""
        while self.running:
            try:
                await asyncio.sleep(60)  # 每分钟清理一次
                await self._cleanup_timeout_connections()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"连接清理失败: {e}")

    async def _cleanup_timeout_connections(self) -> None:
        """清理超时连接"""
        current_time = time.time()
        to_remove = []

        with self.connection_lock:
            for conn_id, connection in self.connections.items():
                if (current_time - connection.last_activity) > self.timeout:
                    to_remove.append(conn_id)

            for conn_id in to_remove:
                connection = self.connections.pop(conn_id)
                self._trigger_callbacks("connection_closed", connection, "timeout")
                logger.debug(f"清理超时连接: {conn_id}")

        if to_remove:
            logger.info(f"清理了{len(to_remove)}个超时连接")

    def process_packet(self, packet: TCPPacket) -> Optional[TCPConnection]:
        """处理TCP数据包"""
        self.stats["total_packets"] += 1

        with self.connection_lock:
            # 获取或创建连接
            connection = self._get_or_create_connection(packet)

            if connection:
                # 添加数据包到连接
                connection.add_packet(packet)

                # 尝试重组数据流
                forward_ok, reverse_ok = connection.reassemble_streams()

                if forward_ok or reverse_ok:
                    self.stats["reassembled_streams"] += 1
                    self._trigger_callbacks("stream_data", connection)

                # 更新统计
                self.stats["bytes_processed"] += packet.length

                # 检查连接是否完成
                if connection.is_closed:
                    self._trigger_callbacks("connection_closed", connection, "normal")

                return connection

        return None

    def _get_or_create_connection(self, packet: TCPPacket) -> Optional[TCPConnection]:
        """获取或创建TCP连接"""
        conn_id = packet.connection_id

        if conn_id in self.connections:
            return self.connections[conn_id]

        # 检查连接数限制
        if len(self.connections) >= self.max_connections:
            # 移除最旧的连接
            oldest_conn_id = min(
                self.connections.keys(), key=lambda k: self.connections[k].last_activity
            )
            old_connection = self.connections.pop(oldest_conn_id)
            self._trigger_callbacks("connection_closed", old_connection, "evicted")
            logger.warning(f"连接数达到限制，移除最旧连接: {oldest_conn_id}")

        # 创建新连接
        connection = TCPConnection(
            connection_id=conn_id,
            src_addr=(packet.src_ip, packet.src_port),
            dst_addr=(packet.dst_ip, packet.dst_port),
        )

        self.connections[conn_id] = connection
        self.stats["total_connections"] += 1
        self.stats["active_connections"] = len(self.connections)

        self._trigger_callbacks("new_connection", connection)
        logger.debug(f"创建新TCP连接: {conn_id}")

        return connection

    def get_connection(self, connection_id: str) -> Optional[TCPConnection]:
        """获取指定连接"""
        with self.connection_lock:
            return self.connections.get(connection_id)

    def get_all_connections(self) -> List[TCPConnection]:
        """获取所有连接"""
        with self.connection_lock:
            return list(self.connections.values())

    def get_established_connections(self) -> List[TCPConnection]:
        """获取已建立的连接"""
        with self.connection_lock:
            return [conn for conn in self.connections.values() if conn.is_established]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.connection_lock:
            stats = self.stats.copy()
            stats["active_connections"] = len(self.connections)
            return stats

    def close_connection(self, connection_id: str) -> bool:
        """手动关闭连接"""
        with self.connection_lock:
            if connection_id in self.connections:
                connection = self.connections.pop(connection_id)
                self._trigger_callbacks("connection_closed", connection, "manual")
                return True
        return False

    def clear_all_connections(self) -> None:
        """清理所有连接"""
        with self.connection_lock:
            for connection in self.connections.values():
                self._trigger_callbacks("connection_closed", connection, "clear")
            self.connections.clear()
            self.stats["active_connections"] = 0
        logger.info("已清理所有TCP连接")


# 便利函数
def parse_tcp_packet_from_raw(raw_data: bytes, timestamp: float = None) -> Optional[TCPPacket]:
    """从原始数据包解析TCP包"""
    if timestamp is None:
        timestamp = time.time()

    try:
        # 简化的TCP包解析（实际实现需要更完整的IP和TCP头解析）
        # 这里假设已经有解析好的数据
        # 实际使用中应该集成scapy或其他包解析库
        return None
    except Exception as e:
        logger.error(f"TCP包解析失败: {e}")
        return None


if __name__ == "__main__":
    # 简单测试
    reassembler = TCPStreamReassembler()

    def on_new_connection(connection: Any) -> None:
        print(f"新连接: {connection.connection_id}")

    def on_stream_data(connection: Any) -> None:
        print(
            f"流数据更新: {connection.connection_id}, "
            f"forward: {connection.forward_stream.total_bytes}B, "
            f"reverse: {connection.reverse_stream.total_bytes}B"
        )

    reassembler.register_callback("new_connection", on_new_connection)
    reassembler.register_callback("stream_data", on_stream_data)

    # 创建测试数据包
    test_packet = TCPPacket(
        src_ip="192.168.1.100",
        dst_ip="192.168.1.1",
        src_port=12345,
        dst_port=80,
        seq_num=1000,
        ack_num=2000,
        flags=0x18,  # PSH+ACK
        window=8192,
        data=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        timestamp=time.time(),
    )

    reassembler.start()
    connection = reassembler.process_packet(test_packet)

    print(f"\n统计信息: {reassembler.get_stats()}")
    print(f"连接总数: {len(reassembler.get_all_connections())}")
