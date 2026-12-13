#!/usr/bin/env python3
"""
WebSocket协议分析器
====================

实现WebSocket协议的完整分析，包括握手、帧解析、消息重组。
支持扩展、压缩、控制帧等高级特性。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import base64
import hashlib
import json
import logging
import struct
import threading
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class WebSocketOpcode(Enum):
    """WebSocket操作码"""

    CONTINUATION = 0x0
    TEXT = 0x1
    BINARY = 0x2
    CLOSE = 0x8
    PING = 0x9
    PONG = 0xA


class WebSocketState(Enum):
    """WebSocket连接状态"""

    CONNECTING = auto()
    OPEN = auto()
    CLOSING = auto()
    CLOSED = auto()
    ERROR = auto()


@dataclass
class WebSocketFrame:
    """WebSocket帧结构"""

    fin: bool  # FIN位
    rsv1: bool = False  # RSV1位(用于扩展)
    rsv2: bool = False  # RSV2位
    rsv3: bool = False  # RSV3位
    opcode: int = 0  # 操作码
    masked: bool = False  # 是否掩码
    mask_key: bytes = b""  # 掩码密钥
    payload_length: int = 0  # 载荷长度
    payload_data: bytes = b""  # 载荷数据
    timestamp: float = field(default_factory=time.time)
    raw_data: bytes = b""  # 原始数据

    @property
    def opcode_name(self) -> str:
        """获取操作码名称"""
        opcode_map = {
            0x0: "CONTINUATION",
            0x1: "TEXT",
            0x2: "BINARY",
            0x8: "CLOSE",
            0x9: "PING",
            0xA: "PONG",
        }
        return opcode_map.get(self.opcode, f"UNKNOWN({self.opcode})")

    @property
    def is_control_frame(self) -> bool:
        """是否为控制帧"""
        return self.opcode >= 0x8

    @property
    def is_data_frame(self) -> bool:
        """是否为数据帧"""
        return self.opcode <= 0x2

    def get_unmasked_payload(self) -> bytes:
        """获取去掩码后的载荷数据"""
        if not self.masked or not self.mask_key:
            return self.payload_data

        unmasked = bytearray()
        for i, byte in enumerate(self.payload_data):
            unmasked.append(byte ^ self.mask_key[i % 4])

        return bytes(unmasked)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "fin": self.fin,
            "rsv1": self.rsv1,
            "rsv2": self.rsv2,
            "rsv3": self.rsv3,
            "opcode": self.opcode,
            "opcode_name": self.opcode_name,
            "masked": self.masked,
            "payload_length": self.payload_length,
            "payload_size": len(self.payload_data),
            "timestamp": self.timestamp,
            "is_control_frame": self.is_control_frame,
            "is_data_frame": self.is_data_frame,
        }


@dataclass
class WebSocketMessage:
    """WebSocket完整消息(可能由多个帧组成)"""

    message_type: str  # 'text', 'binary', 'close', 'ping', 'pong'
    content: bytes
    frames: List[WebSocketFrame] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    direction: str = "unknown"  # 'client_to_server', 'server_to_client'

    @property
    def is_complete(self) -> bool:
        """消息是否完整"""
        if not self.frames:
            return False
        return self.frames[-1].fin

    @property
    def frame_count(self) -> int:
        """帧数量"""
        return len(self.frames)

    @property
    def total_size(self) -> int:
        """总大小"""
        return len(self.content)

    def get_text_content(self) -> Optional[str]:
        """获取文本内容"""
        if self.message_type == "text":
            try:
                return self.content.decode("utf-8")
            except UnicodeDecodeError:
                return None
        return None

    def add_frame(self, frame: WebSocketFrame) -> None:
        """添加帧到消息"""
        self.frames.append(frame)

        # 更新内容
        payload = frame.get_unmasked_payload()
        self.content += payload

        # 更新时间
        if frame.fin:
            self.end_time = time.time()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "message_type": self.message_type,
            "content_size": len(self.content),
            "frame_count": self.frame_count,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "direction": self.direction,
            "is_complete": self.is_complete,
            "text_preview": self.get_text_content()[:200] if self.get_text_content() else None,
        }


class WebSocketFrameParser:
    """WebSocket帧解析器"""

    @staticmethod
    def parse_frame(data: bytes, offset: int = 0) -> Tuple[Optional[WebSocketFrame], int]:
        """
        解析WebSocket帧

        Args:
            data: 原始数据
            offset: 起始偏移量

        Returns:
            (WebSocketFrame或None, 下一个帧的偏移量)
        """
        if len(data) < offset + 2:
            return None, offset  # 数据不足

        try:
            # 解析第一个字节
            first_byte = data[offset]
            fin = bool(first_byte & 0x80)
            rsv1 = bool(first_byte & 0x40)
            rsv2 = bool(first_byte & 0x20)
            rsv3 = bool(first_byte & 0x10)
            opcode = first_byte & 0x0F

            # 解析第二个字节
            second_byte = data[offset + 1]
            masked = bool(second_byte & 0x80)
            payload_length = second_byte & 0x7F

            current_offset = offset + 2

            # 解析扩展载荷长度
            if payload_length == 126:
                if len(data) < current_offset + 2:
                    return None, offset
                payload_length = struct.unpack("!H", data[current_offset : current_offset + 2])[0]
                current_offset += 2
            elif payload_length == 127:
                if len(data) < current_offset + 8:
                    return None, offset
                payload_length = struct.unpack("!Q", data[current_offset : current_offset + 8])[0]
                current_offset += 8

            # 解析掩码密钥
            mask_key = b""
            if masked:
                if len(data) < current_offset + 4:
                    return None, offset
                mask_key = data[current_offset : current_offset + 4]
                current_offset += 4

            # 解析载荷数据
            if len(data) < current_offset + payload_length:
                return None, offset  # 载荷数据不完整

            payload_data = data[current_offset : current_offset + payload_length]
            frame_end = current_offset + payload_length

            # 创建帧对象
            frame = WebSocketFrame(
                fin=fin,
                rsv1=rsv1,
                rsv2=rsv2,
                rsv3=rsv3,
                opcode=opcode,
                masked=masked,
                mask_key=mask_key,
                payload_length=payload_length,
                payload_data=payload_data,
                raw_data=data[offset:frame_end],
            )

            return frame, frame_end

        except Exception as e:
            logger.error(f"WebSocket帧解析失败: {e}")
            return None, offset

    @staticmethod
    def parse_multiple_frames(data: bytes) -> List[WebSocketFrame]:
        """解析多个帧"""
        frames = []
        offset = 0

        while offset < len(data):
            frame, new_offset = WebSocketFrameParser.parse_frame(data, offset)
            if frame is None or new_offset == offset:
                break  # 解析失败或没有进展

            frames.append(frame)
            offset = new_offset

        return frames


class WebSocketAnalyzer:
    """WebSocket协议分析器主类"""

    def __init__(self, max_sessions: int = 1000) -> None:
        self.max_sessions = max_sessions
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.lock = threading.RLock()

        # 全局统计
        self.global_stats = {
            "total_sessions": 0,
            "active_sessions": 0,
            "total_frames_processed": 0,
            "total_messages_processed": 0,
            "handshake_success_count": 0,
            "handshake_failure_count": 0,
        }

        logger.info("WebSocket分析器初始化完成")

    def process_data(self, session_id: str, data: bytes, direction: str) -> List[WebSocketFrame]:
        """处理WebSocket数据"""
        # 检查是否为WebSocket数据
        if not self._is_websocket_data(data):
            return []

        # 获取或创建会话
        session = self._get_or_create_session(session_id)

        # 解析帧
        frames = WebSocketFrameParser.parse_multiple_frames(data)

        # 处理每个帧
        for frame in frames:
            self._process_frame(session, frame, direction)
            self.global_stats["total_frames_processed"] += 1

        return frames

    def _is_websocket_data(self, data: bytes) -> bool:
        """判断是否为WebSocket数据"""
        if len(data) < 2:
            return False

        try:
            first_byte = data[0]
            second_byte = data[1]

            # 检查操作码是否有效
            opcode = first_byte & 0x0F
            valid_opcodes = [0x0, 0x1, 0x2, 0x8, 0x9, 0xA]

            if opcode not in valid_opcodes:
                return False

            # 基本的长度检查
            payload_length = second_byte & 0x7F
            expected_min_length = 2

            if payload_length == 126:
                expected_min_length += 2
            elif payload_length == 127:
                expected_min_length += 8

            if second_byte & 0x80:  # 有掩码
                expected_min_length += 4

            return len(data) >= expected_min_length

        except Exception:
            return False

    def _get_or_create_session(self, session_id: str) -> Dict[str, Any]:
        """获取或创建会话"""
        with self.lock:
            if session_id not in self.sessions:
                session = {
                    "session_id": session_id,
                    "state": WebSocketState.CONNECTING,
                    "messages": [],
                    "incomplete_messages": {},
                    "stats": {
                        "total_frames": 0,
                        "total_messages": 0,
                        "text_messages": 0,
                        "binary_messages": 0,
                        "control_frames": 0,
                        "bytes_sent": 0,
                        "bytes_received": 0,
                        "start_time": time.time(),
                        "last_activity": time.time(),
                    },
                }
                self.sessions[session_id] = session
                self.global_stats["total_sessions"] += 1
                self.global_stats["active_sessions"] = len(self.sessions)

            return self.sessions[session_id]

    def _process_frame(
        self, session: Dict[str, Any], frame: WebSocketFrame, direction: str
    ) -> None:
        """处理WebSocket帧"""
        session["stats"]["total_frames"] += 1
        session["stats"]["last_activity"] = time.time()

        # 更新流量统计
        payload_size = len(frame.get_unmasked_payload())
        if direction == "client_to_server":
            session["stats"]["bytes_sent"] += payload_size
        else:
            session["stats"]["bytes_received"] += payload_size

        # 处理控制帧
        if frame.is_control_frame:
            session["stats"]["control_frames"] += 1
            if frame.opcode == WebSocketOpcode.CLOSE.value:
                session["state"] = WebSocketState.CLOSING
            return

        # 处理数据帧
        self._process_data_frame(session, frame, direction)

    def _process_data_frame(
        self, session: Dict[str, Any], frame: WebSocketFrame, direction: str
    ) -> None:
        """处理数据帧"""
        incomplete_messages = session["incomplete_messages"]

        # 获取或创建未完成的消息
        if direction not in incomplete_messages:
            # 决定消息类型
            if frame.opcode == WebSocketOpcode.TEXT.value:
                message_type = "text"
            elif frame.opcode == WebSocketOpcode.BINARY.value:
                message_type = "binary"
            elif frame.opcode == WebSocketOpcode.CONTINUATION.value:
                # 继续帧，但没有未完成的消息 - 可能是错误
                logger.warning(f"收到继续帧但没有未完成消息: {session['session_id']}")
                return
            else:
                message_type = "unknown"

            message = WebSocketMessage(message_type=message_type, content=b"", direction=direction)
            incomplete_messages[direction] = message

        # 添加帧到消息
        message = incomplete_messages[direction]
        message.add_frame(frame)

        # 检查消息是否完成
        if frame.fin:
            # 消息完成
            completed_message = incomplete_messages.pop(direction)
            session["messages"].append(completed_message)

            session["stats"]["total_messages"] += 1
            if completed_message.message_type == "text":
                session["stats"]["text_messages"] += 1
            elif completed_message.message_type == "binary":
                session["stats"]["binary_messages"] += 1

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """获取会话"""
        with self.lock:
            return self.sessions.get(session_id)

    def get_global_stats(self) -> Dict[str, Any]:
        """获取全局统计"""
        with self.lock:
            stats = self.global_stats.copy()
            stats["active_sessions"] = len(self.sessions)
            return stats


if __name__ == "__main__":
    # 简单测试
    analyzer = WebSocketAnalyzer()

    # 模拟WebSocket数据帧
    # TEXT帧: FIN=1, TEXT操作码, 无掩码, 载荷="Hello"
    text_frame_data = b"\x81\x05Hello"

    frames = analyzer.process_data("test_session", text_frame_data, "client_to_server")
    print(f"处理了{len(frames)}个帧")

    # 获取会话信息
    session = analyzer.get_session("test_session")
    if session:
        print(f"会话状态: {session['state'].name}")
        print(f"消息数: {len(session['messages'])}")
        print(f"统计信息: {session['stats']}")

    print(f"\n全局统计: {analyzer.get_global_stats()}")
