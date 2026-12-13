#!/usr/bin/env python3
"""
gRPC协议分析器
===============

实现gRPC协议的深度分析，包括HTTP/2帧解析、Protocol Buffer消息解码、
服务发现、方法调用追踪等功能。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import base64
import gzip
import hashlib
import json
import logging
import re
import struct
import threading
import time
import zlib
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class HTTP2FrameType(Enum):
    """HTTP/2帧类型"""

    DATA = 0x0
    HEADERS = 0x1
    PRIORITY = 0x2
    RST_STREAM = 0x3
    SETTINGS = 0x4
    PUSH_PROMISE = 0x5
    PING = 0x6
    GOAWAY = 0x7
    WINDOW_UPDATE = 0x8
    CONTINUATION = 0x9


class HTTP2FrameFlags(Enum):
    """HTTP/2帧标志"""

    END_STREAM = 0x1
    END_HEADERS = 0x4
    PADDED = 0x8
    PRIORITY = 0x20


class GRPCMessageType(Enum):
    """gRPC消息类型"""

    REQUEST = "request"
    RESPONSE = "response"
    STREAM_START = "stream_start"
    STREAM_END = "stream_end"
    ERROR = "error"


class GRPCStatus(Enum):
    """gRPC状态码"""

    OK = 0
    CANCELLED = 1
    UNKNOWN = 2
    INVALID_ARGUMENT = 3
    DEADLINE_EXCEEDED = 4
    NOT_FOUND = 5
    ALREADY_EXISTS = 6
    PERMISSION_DENIED = 7
    RESOURCE_EXHAUSTED = 8
    FAILED_PRECONDITION = 9
    ABORTED = 10
    OUT_OF_RANGE = 11
    UNIMPLEMENTED = 12
    INTERNAL = 13
    UNAVAILABLE = 14
    DATA_LOSS = 15
    UNAUTHENTICATED = 16


@dataclass
class HTTP2Frame:
    """HTTP/2帧结构"""

    length: int
    frame_type: int
    flags: int
    stream_id: int
    payload: bytes
    timestamp: float = field(default_factory=time.time)

    @property
    def type_name(self) -> str:
        """获取帧类型名称"""
        type_map = {
            0x0: "DATA",
            0x1: "HEADERS",
            0x2: "PRIORITY",
            0x3: "RST_STREAM",
            0x4: "SETTINGS",
            0x5: "PUSH_PROMISE",
            0x6: "PING",
            0x7: "GOAWAY",
            0x8: "WINDOW_UPDATE",
            0x9: "CONTINUATION",
        }
        return type_map.get(self.frame_type, f"UNKNOWN({self.frame_type})")

    def has_flag(self, flag: int) -> bool:
        """检查是否有指定标志"""
        return bool(self.flags & flag)

    def is_end_stream(self) -> bool:
        """是否为流结束帧"""
        return self.has_flag(HTTP2FrameFlags.END_STREAM.value)

    def is_end_headers(self) -> bool:
        """是否为头部结束帧"""
        return self.has_flag(HTTP2FrameFlags.END_HEADERS.value)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "length": self.length,
            "frame_type": self.frame_type,
            "type_name": self.type_name,
            "flags": self.flags,
            "stream_id": self.stream_id,
            "payload_size": len(self.payload),
            "timestamp": self.timestamp,
            "is_end_stream": self.is_end_stream(),
            "is_end_headers": self.is_end_headers(),
        }


@dataclass
class GRPCMessage:
    """gRPC消息结构"""

    compressed: bool
    length: int
    data: bytes
    message_type: str = GRPCMessageType.REQUEST.value
    timestamp: float = field(default_factory=time.time)

    # 解码后的内容
    decoded_data: Optional[Dict[str, Any]] = None
    encoding: str = ""

    def decompress_if_needed(self) -> bytes:
        """如果需要，解压缩数据"""
        if not self.compressed:
            return self.data

        try:
            # 尝试gzip解压缩
            if self.encoding.lower() == "gzip":
                return gzip.decompress(self.data)
            if self.encoding.lower() == "deflate":
                return zlib.decompress(self.data)
            # 默认尝试gzip
            return gzip.decompress(self.data)
        except Exception as e:
            logger.warning(f"解压缩gRPC消息失败: {e}")
            return self.data

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "compressed": self.compressed,
            "length": self.length,
            "data_size": len(self.data),
            "message_type": self.message_type,
            "timestamp": self.timestamp,
            "encoding": self.encoding,
            "decoded_data": self.decoded_data,
            "data_preview": base64.b64encode(self.data[:100]).decode("ascii"),
        }


@dataclass
class GRPCCall:
    """gRPC调用"""

    stream_id: int
    service_name: str = ""
    method_name: str = ""
    path: str = ""
    content_type: str = ""
    user_agent: str = ""
    authority: str = ""
    scheme: str = ""
    encoding: str = ""
    accept_encoding: str = ""
    timeout: str = ""

    # 请求和响应消息
    request_messages: List[GRPCMessage] = field(default_factory=list)
    response_messages: List[GRPCMessage] = field(default_factory=list)

    # 状态信息
    status: Optional[int] = None
    status_message: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    trailers: Dict[str, str] = field(default_factory=dict)

    # 时间信息
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None

    def __post_init__(self) -> None:
        if self.path and not self.service_name and not self.method_name:
            self._parse_path()

    def _parse_path(self) -> None:
        """从路径解析服务名和方法名"""
        # gRPC路径格式: /package.service/method
        if self.path.startswith("/"):
            path_parts = self.path[1:].split("/")
            if len(path_parts) >= 2:
                service_parts = path_parts[0].split(".")
                if len(service_parts) >= 2:
                    self.service_name = service_parts[-1]  # 取最后一部分作为服务名
                else:
                    self.service_name = service_parts[0]
                self.method_name = path_parts[1]

    def add_request_message(self, message: GRPCMessage) -> None:
        """添加请求消息"""
        message.message_type = GRPCMessageType.REQUEST.value
        self.request_messages.append(message)

    def add_response_message(self, message: GRPCMessage) -> None:
        """添加响应消息"""
        message.message_type = GRPCMessageType.RESPONSE.value
        self.response_messages.append(message)

    def complete_call(self, status: int = 0, status_message: str = "") -> None:
        """完成调用"""
        self.status = status
        self.status_message = status_message
        self.end_time = time.time()

    def get_duration(self) -> Optional[float]:
        """获取调用持续时间"""
        if self.end_time:
            return self.end_time - self.start_time
        return None

    def is_unary(self) -> bool:
        """是否为一元调用"""
        return len(self.request_messages) <= 1 and len(self.response_messages) <= 1

    def is_streaming(self) -> bool:
        """是否为流式调用"""
        return not self.is_unary()

    def get_message_count(self) -> Dict[str, int]:
        """获取消息数量统计"""
        return {
            "request_messages": len(self.request_messages),
            "response_messages": len(self.response_messages),
            "total_messages": len(self.request_messages) + len(self.response_messages),
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "stream_id": self.stream_id,
            "service_name": self.service_name,
            "method_name": self.method_name,
            "path": self.path,
            "content_type": self.content_type,
            "user_agent": self.user_agent,
            "authority": self.authority,
            "encoding": self.encoding,
            "headers": self.headers,
            "trailers": self.trailers,
            "status": self.status,
            "status_message": self.status_message,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.get_duration(),
            "request_messages": [msg.to_dict() for msg in self.request_messages],
            "response_messages": [msg.to_dict() for msg in self.response_messages],
            "message_count": self.get_message_count(),
            "is_unary": self.is_unary(),
            "is_streaming": self.is_streaming(),
        }


class ProtocolBufferDecoder:
    """Protocol Buffer解码器"""

    # varint解码相关常量
    WIRE_TYPE_VARINT = 0
    WIRE_TYPE_64BIT = 1
    WIRE_TYPE_LENGTH_DELIMITED = 2
    WIRE_TYPE_START_GROUP = 3
    WIRE_TYPE_END_GROUP = 4
    WIRE_TYPE_32BIT = 5

    @staticmethod
    def decode_varint(data: bytes, offset: int = 0) -> Tuple[int, int]:
        """
        解码varint

        Returns:
            (值, 新的偏移量)
        """
        result = 0
        shift = 0

        while offset < len(data):
            byte = data[offset]
            offset += 1

            result |= (byte & 0x7F) << shift

            if (byte & 0x80) == 0:
                break

            shift += 7
            if shift >= 64:
                raise ValueError("varint过长")

        return result, offset

    @staticmethod
    def decode_zigzag(value: int) -> int:
        """解码ZigZag编码的有符号整数"""
        return (value >> 1) ^ (-(value & 1))

    @staticmethod
    def decode_fixed32(data: bytes, offset: int = 0) -> Tuple[int, int]:
        """解码32位固定长度整数"""
        if offset + 4 > len(data):
            raise ValueError("数据不足")

        value = struct.unpack("<I", data[offset : offset + 4])[0]
        return value, offset + 4

    @staticmethod
    def decode_fixed64(data: bytes, offset: int = 0) -> Tuple[int, int]:
        """解码64位固定长度整数"""
        if offset + 8 > len(data):
            raise ValueError("数据不足")

        value = struct.unpack("<Q", data[offset : offset + 8])[0]
        return value, offset + 8

    @staticmethod
    def decode_string(data: bytes, offset: int = 0) -> Tuple[str, int]:
        """解码字符串"""
        length, offset = ProtocolBufferDecoder.decode_varint(data, offset)

        if offset + length > len(data):
            raise ValueError("字符串数据不足")

        try:
            string_data = data[offset : offset + length]
            string_value = string_data.decode("utf-8")
            return string_value, offset + length
        except UnicodeDecodeError:
            # 如果不是有效的UTF-8，返回base64编码
            string_value = base64.b64encode(string_data).decode("ascii")
            return f"[base64]{string_value}", offset + length

    @classmethod
    def decode_message(cls, data: bytes) -> Dict[str, Any]:
        """
        解码Protocol Buffer消息

        Args:
            data: 原始数据

        Returns:
            解码后的字段字典
        """
        fields = {}
        offset = 0

        try:
            while offset < len(data):
                # 解码字段头
                if offset >= len(data):
                    break

                field_header, offset = cls.decode_varint(data, offset)
                field_number = field_header >> 3
                wire_type = field_header & 0x7

                field_name = f"field_{field_number}"

                if wire_type == cls.WIRE_TYPE_VARINT:
                    # varint类型
                    value, offset = cls.decode_varint(data, offset)
                    fields[field_name] = {
                        "type": "varint",
                        "value": value,
                        "field_number": field_number,
                    }

                elif wire_type == cls.WIRE_TYPE_64BIT:
                    # 64位固定长度
                    value, offset = cls.decode_fixed64(data, offset)
                    fields[field_name] = {
                        "type": "fixed64",
                        "value": value,
                        "field_number": field_number,
                    }

                elif wire_type == cls.WIRE_TYPE_LENGTH_DELIMITED:
                    # 长度分隔类型（字符串、字节、嵌套消息）
                    length, offset = cls.decode_varint(data, offset)

                    if offset + length > len(data):
                        break

                    field_data = data[offset : offset + length]
                    offset += length

                    # 尝试作为字符串解码
                    try:
                        string_value = field_data.decode("utf-8")
                        # 检查是否为有效的字符串（没有控制字符）
                        if all(ord(c) >= 32 or c in "\t\n\r" for c in string_value):
                            fields[field_name] = {
                                "type": "string",
                                "value": string_value,
                                "field_number": field_number,
                            }
                        else:
                            raise UnicodeDecodeError("", b"", 0, 0, "")
                    except UnicodeDecodeError:
                        # 尝试作为嵌套消息解码
                        try:
                            nested_fields = cls.decode_message(field_data)
                            if nested_fields:
                                fields[field_name] = {
                                    "type": "message",
                                    "value": nested_fields,
                                    "field_number": field_number,
                                }
                            else:
                                # 作为字节数据
                                fields[field_name] = {
                                    "type": "bytes",
                                    "value": base64.b64encode(field_data).decode("ascii"),
                                    "field_number": field_number,
                                    "length": len(field_data),
                                }
                        except Exception:
                            # 作为字节数据
                            fields[field_name] = {
                                "type": "bytes",
                                "value": base64.b64encode(field_data).decode("ascii"),
                                "field_number": field_number,
                                "length": len(field_data),
                            }

                elif wire_type == cls.WIRE_TYPE_32BIT:
                    # 32位固定长度
                    value, offset = cls.decode_fixed32(data, offset)
                    fields[field_name] = {
                        "type": "fixed32",
                        "value": value,
                        "field_number": field_number,
                    }

                else:
                    # 未知或不支持的wire type
                    logger.warning(f"未知的wire type: {wire_type}")
                    break

        except Exception as e:
            logger.error(f"Protocol Buffer解码失败: {e}")

        return fields


class HTTP2FrameParser:
    """HTTP/2帧解析器"""

    @staticmethod
    def parse_frame(data: bytes, offset: int = 0) -> Tuple[Optional[HTTP2Frame], int]:
        """
        解析HTTP/2帧

        Args:
            data: 原始数据
            offset: 起始偏移量

        Returns:
            (HTTP2Frame或None, 下一个帧的偏移量)
        """
        if len(data) < offset + 9:  # HTTP/2帧头最小长度
            return None, offset

        try:
            # 解析帧头 (9字节)
            frame_header = data[offset : offset + 9]

            # 长度 (24位，大端序)
            length = struct.unpack("!I", b"\x00" + frame_header[0:3])[0]

            # 类型 (8位)
            frame_type = frame_header[3]

            # 标志 (8位)
            flags = frame_header[4]

            # 流ID (31位，大端序，忽略R位)
            stream_id = struct.unpack("!I", frame_header[5:9])[0] & 0x7FFFFFFF

            # 检查载荷长度
            if len(data) < offset + 9 + length:
                return None, offset

            # 提取载荷
            payload = data[offset + 9 : offset + 9 + length]

            frame = HTTP2Frame(
                length=length,
                frame_type=frame_type,
                flags=flags,
                stream_id=stream_id,
                payload=payload,
            )

            return frame, offset + 9 + length

        except Exception as e:
            logger.error(f"HTTP/2帧解析失败: {e}")
            return None, offset

    @staticmethod
    def parse_multiple_frames(data: bytes) -> List[HTTP2Frame]:
        """解析多个HTTP/2帧"""
        frames = []
        offset = 0

        while offset < len(data):
            frame, new_offset = HTTP2FrameParser.parse_frame(data, offset)
            if frame is None or new_offset == offset:
                break

            frames.append(frame)
            offset = new_offset

        return frames


class GRPCMessageParser:
    """gRPC消息解析器"""

    @staticmethod
    def parse_grpc_message(data: bytes, offset: int = 0) -> Tuple[Optional[GRPCMessage], int]:
        """
        解析gRPC消息

        gRPC消息格式:
        - 压缩标志 (1字节): 0=未压缩, 1=压缩
        - 消息长度 (4字节, 大端序)
        - 消息数据 (变长)

        Args:
            data: 原始数据
            offset: 起始偏移量

        Returns:
            (GRPCMessage或None, 下一个消息的偏移量)
        """
        if len(data) < offset + 5:  # 至少需要5字节的头部
            return None, offset

        try:
            # 解析压缩标志
            compressed = data[offset] != 0

            # 解析消息长度
            length = struct.unpack("!I", data[offset + 1 : offset + 5])[0]

            # 检查数据长度
            if len(data) < offset + 5 + length:
                return None, offset

            # 提取消息数据
            message_data = data[offset + 5 : offset + 5 + length]

            message = GRPCMessage(compressed=compressed, length=length, data=message_data)

            return message, offset + 5 + length

        except Exception as e:
            logger.error(f"gRPC消息解析失败: {e}")
            return None, offset

    @staticmethod
    def parse_multiple_messages(data: bytes) -> List[GRPCMessage]:
        """解析多个gRPC消息"""
        messages = []
        offset = 0

        while offset < len(data):
            message, new_offset = GRPCMessageParser.parse_grpc_message(data, offset)
            if message is None or new_offset == offset:
                break

            messages.append(message)
            offset = new_offset

        return messages


class HeaderDecoder:
    """HTTP/2头部解码器（简化版HPACK）"""

    # 预定义的静态头部表（部分）
    STATIC_TABLE = {
        1: (":authority", ""),
        2: (":method", "GET"),
        3: (":method", "POST"),
        4: (":path", "/"),
        5: (":path", "/index.html"),
        6: (":scheme", "http"),
        7: (":scheme", "https"),
        8: (":status", "200"),
        9: (":status", "204"),
        10: (":status", "206"),
        15: ("accept-encoding", "gzip, deflate"),
        16: ("accept-language", ""),
        17: ("accept-ranges", "bytes"),
        24: ("content-encoding", "gzip"),
        25: ("content-length", ""),
        26: ("content-location", ""),
        27: ("content-range", ""),
        28: ("content-type", ""),
        29: ("content-type", "application/grpc"),
        31: ("date", ""),
        58: ("user-agent", ""),
        61: ("grpc-encoding", ""),
        62: ("grpc-message", ""),
        63: ("grpc-status", ""),
        64: ("grpc-timeout", ""),
    }

    @classmethod
    def decode_headers(cls, data: bytes) -> Dict[str, str]:
        """
        解码HTTP/2头部（简化实现）

        实际的HPACK解码非常复杂，这里提供一个简化版本
        """
        headers = {}
        offset = 0

        try:
            while offset < len(data):
                if offset >= len(data):
                    break

                # 读取第一个字节以确定编码类型
                first_byte = data[offset]

                if first_byte & 0x80:  # 索引头部字段
                    index = first_byte & 0x7F
                    if index in cls.STATIC_TABLE:
                        name, value = cls.STATIC_TABLE[index]
                        headers[name] = value
                    offset += 1

                elif first_byte & 0x40:  # 字面头部字段，增量索引
                    # 简化处理：跳过这种类型
                    offset += 1

                elif first_byte & 0x20:  # 动态表大小更新
                    # 简化处理：跳过
                    offset += 1

                else:  # 字面头部字段，不增量索引
                    # 简化处理：尝试解析名称和值
                    offset += 1

                    # 尝试解析字符串长度和内容
                    if offset < len(data):
                        length = data[offset] & 0x7F
                        offset += 1

                        if offset + length <= len(data):
                            try:
                                name = data[offset : offset + length].decode("utf-8")
                                offset += length

                                # 解析值
                                if offset < len(data):
                                    value_length = data[offset] & 0x7F
                                    offset += 1

                                    if offset + value_length <= len(data):
                                        value = data[offset : offset + value_length].decode("utf-8")
                                        headers[name] = value
                                        offset += value_length
                                    else:
                                        break
                                else:
                                    break
                            except UnicodeDecodeError:
                                break
                        else:
                            break
                    else:
                        break

        except Exception as e:
            logger.error(f"头部解码失败: {e}")

        return headers


class GRPCAnalyzer:
    """gRPC协议分析器主类"""

    def __init__(self, max_connections: int = 1000) -> None:
        """
        初始化gRPC分析器

        Args:
            max_connections: 最大连接数
        """
        self.max_connections = max_connections
        self.calls: Dict[int, GRPCCall] = {}  # stream_id -> GRPCCall
        self.connections: Dict[str, Dict[str, Any]] = {}  # connection_id -> connection_info
        self.lock = threading.RLock()

        # 统计信息
        self.stats = {
            "total_calls": 0,
            "active_calls": 0,
            "completed_calls": 0,
            "failed_calls": 0,
            "total_messages": 0,
            "total_frames_processed": 0,
            "services_discovered": set(),
            "methods_discovered": set(),
        }

        logger.info("gRPC分析器初始化完成")

    def process_http2_data(
        self, connection_id: str, data: bytes, direction: str = "unknown"
    ) -> List[HTTP2Frame]:
        """
        处理HTTP/2数据

        Args:
            connection_id: 连接ID
            data: HTTP/2数据
            direction: 数据方向

        Returns:
            解析的HTTP/2帧列表
        """
        # 解析HTTP/2帧
        frames = HTTP2FrameParser.parse_multiple_frames(data)

        if not frames:
            return []

        # 确保连接存在
        self._ensure_connection(connection_id)

        # 处理每个帧
        for frame in frames:
            self._process_frame(connection_id, frame, direction)
            self.stats["total_frames_processed"] += 1

        return frames

    def _ensure_connection(self, connection_id: str) -> None:
        """确保连接存在"""
        with self.lock:
            if connection_id not in self.connections:
                self.connections[connection_id] = {
                    "connection_id": connection_id,
                    "start_time": time.time(),
                    "streams": set(),
                    "settings": {},
                    "last_activity": time.time(),
                }

    def _process_frame(self, connection_id: str, frame: HTTP2Frame, direction: str) -> None:
        """处理HTTP/2帧"""
        with self.lock:
            connection = self.connections[connection_id]
            connection["last_activity"] = time.time()

            if frame.frame_type == HTTP2FrameType.HEADERS.value:
                self._process_headers_frame(connection_id, frame, direction)
            elif frame.frame_type == HTTP2FrameType.DATA.value:
                self._process_data_frame(connection_id, frame, direction)
            elif frame.frame_type == HTTP2FrameType.RST_STREAM.value:
                self._process_rst_stream_frame(connection_id, frame)
            elif frame.frame_type == HTTP2FrameType.SETTINGS.value:
                self._process_settings_frame(connection_id, frame)

    def _process_headers_frame(self, connection_id: str, frame: HTTP2Frame, direction: str) -> None:
        """处理HEADERS帧"""
        stream_id = frame.stream_id

        if stream_id == 0:  # 连接级别的帧
            return

        # 解码头部
        headers = HeaderDecoder.decode_headers(frame.payload)

        # 获取或创建gRPC调用
        call = self._get_or_create_call(stream_id)

        # 根据方向处理头部
        if direction == "client_to_server" or ":method" in headers:
            # 请求头部
            call.headers.update(headers)
            call.path = headers.get(":path", "")
            call.authority = headers.get(":authority", "")
            call.scheme = headers.get(":scheme", "")
            call.content_type = headers.get("content-type", "")
            call.user_agent = headers.get("user-agent", "")
            call.encoding = headers.get("grpc-encoding", "")
            call.accept_encoding = headers.get("grpc-accept-encoding", "")
            call.timeout = headers.get("grpc-timeout", "")

            # 解析服务和方法
            call._parse_path()

            # 更新统计
            if call.service_name:
                self.stats["services_discovered"].add(call.service_name)
            if call.method_name:
                method_full = f"{call.service_name}.{call.method_name}"
                self.stats["methods_discovered"].add(method_full)

        else:
            # 响应头部/尾部
            if frame.is_end_stream():
                # 这是尾部（trailers）
                call.trailers.update(headers)

                # 提取gRPC状态
                grpc_status = headers.get("grpc-status")
                if grpc_status:
                    try:
                        status_code = int(grpc_status)
                        status_message = headers.get("grpc-message", "")
                        call.complete_call(status_code, status_message)

                        if status_code != 0:
                            self.stats["failed_calls"] += 1
                        else:
                            self.stats["completed_calls"] += 1

                        logger.debug(f"gRPC调用完成: {stream_id}, 状态: {status_code}")
                    except ValueError:
                        pass
            else:
                # 响应头部
                call.headers.update(headers)

    def _process_data_frame(self, connection_id: str, frame: HTTP2Frame, direction: str) -> None:
        """处理DATA帧"""
        stream_id = frame.stream_id

        if stream_id == 0:
            return

        # 获取gRPC调用
        call = self.calls.get(stream_id)
        if not call:
            return

        # 解析gRPC消息
        messages = GRPCMessageParser.parse_multiple_messages(frame.payload)

        for message in messages:
            # 设置编码信息
            message.encoding = call.encoding

            # 尝试解码Protocol Buffer消息
            try:
                decompressed_data = message.decompress_if_needed()
                decoded_fields = ProtocolBufferDecoder.decode_message(decompressed_data)
                if decoded_fields:
                    message.decoded_data = decoded_fields
            except Exception as e:
                logger.debug(f"Protocol Buffer解码失败: {e}")

            # 根据方向添加到相应的消息列表
            if direction == "client_to_server":
                call.add_request_message(message)
            else:
                call.add_response_message(message)

            self.stats["total_messages"] += 1

            logger.debug(
                f"解析gRPC消息: stream {stream_id}, 方向: {direction}, 长度: {message.length}"
            )

    def _process_rst_stream_frame(self, connection_id: str, frame: HTTP2Frame) -> None:
        """处理RST_STREAM帧"""
        stream_id = frame.stream_id

        call = self.calls.get(stream_id)
        if call:
            # 解析错误码
            if len(frame.payload) >= 4:
                error_code = struct.unpack("!I", frame.payload[:4])[0]
                call.complete_call(
                    status=2, status_message=f"Stream reset with code {error_code}"
                )  # UNKNOWN
                self.stats["failed_calls"] += 1

                logger.warning(f"gRPC流重置: {stream_id}, 错误码: {error_code}")

    def _process_settings_frame(self, connection_id: str, frame: HTTP2Frame) -> None:
        """处理SETTINGS帧"""
        connection = self.connections[connection_id]

        # 解析设置参数
        offset = 0
        while offset + 6 <= len(frame.payload):
            setting_id = struct.unpack("!H", frame.payload[offset : offset + 2])[0]
            setting_value = struct.unpack("!I", frame.payload[offset + 2 : offset + 6])[0]

            connection["settings"][setting_id] = setting_value
            offset += 6

    def _get_or_create_call(self, stream_id: int) -> GRPCCall:
        """获取或创建gRPC调用"""
        with self.lock:
            if stream_id not in self.calls:
                call = GRPCCall(stream_id=stream_id)
                self.calls[stream_id] = call
                self.stats["total_calls"] += 1
                self.stats["active_calls"] = len(
                    [c for c in self.calls.values() if c.end_time is None]
                )

                logger.debug(f"创建gRPC调用: {stream_id}")

            return self.calls[stream_id]

    def get_call(self, stream_id: int) -> Optional[GRPCCall]:
        """获取指定的gRPC调用"""
        with self.lock:
            return self.calls.get(stream_id)

    def get_all_calls(self) -> List[GRPCCall]:
        """获取所有gRPC调用"""
        with self.lock:
            return list(self.calls.values())

    def get_completed_calls(self) -> List[GRPCCall]:
        """获取已完成的调用"""
        with self.lock:
            return [call for call in self.calls.values() if call.end_time is not None]

    def get_calls_by_service(self, service_name: str) -> List[GRPCCall]:
        """按服务名获取调用"""
        with self.lock:
            return [call for call in self.calls.values() if call.service_name == service_name]

    def get_calls_by_method(self, service_name: str, method_name: str) -> List[GRPCCall]:
        """按服务和方法获取调用"""
        with self.lock:
            return [
                call
                for call in self.calls.values()
                if call.service_name == service_name and call.method_name == method_name
            ]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.lock:
            stats = self.stats.copy()
            stats["active_calls"] = len([c for c in self.calls.values() if c.end_time is None])
            stats["services_discovered"] = list(self.stats["services_discovered"])
            stats["methods_discovered"] = list(self.stats["methods_discovered"])

            # 计算调用统计
            if self.calls:
                completed_calls = self.get_completed_calls()
                if completed_calls:
                    durations = [
                        call.get_duration() for call in completed_calls if call.get_duration()
                    ]
                    if durations:
                        stats["avg_call_duration"] = sum(durations) / len(durations)
                        stats["min_call_duration"] = min(durations)
                        stats["max_call_duration"] = max(durations)

                # 统计消息类型
                unary_calls = [call for call in self.calls.values() if call.is_unary()]
                streaming_calls = [call for call in self.calls.values() if call.is_streaming()]

                stats["unary_calls"] = len(unary_calls)
                stats["streaming_calls"] = len(streaming_calls)

            return stats

    def export_call_data(self, stream_id: int) -> Optional[Dict[str, Any]]:
        """导出调用数据"""
        call = self.get_call(stream_id)
        if call:
            return call.to_dict()
        return None

    def cleanup_old_calls(self, max_age: int = 3600) -> None:
        """清理旧调用"""
        current_time = time.time()
        to_remove = []

        with self.lock:
            for stream_id, call in self.calls.items():
                call_age = current_time - call.start_time
                if call_age > max_age and call.end_time is not None:
                    to_remove.append(stream_id)

            for stream_id in to_remove:
                del self.calls[stream_id]

        if to_remove:
            logger.info(f"清理了{len(to_remove)}个旧gRPC调用")


if __name__ == "__main__":
    # 简单测试
    analyzer = GRPCAnalyzer()

    # 模拟HTTP/2 HEADERS帧数据（简化）
    headers_frame_data = (
        b"\x00\x00\x20"  # 长度: 32字节
        b"\x01"  # 类型: HEADERS
        b"\x04"  # 标志: END_HEADERS
        b"\x00\x00\x00\x01" + b"\x00" * 32  # 流ID: 1
        # 简化的头部数据
    )

    frames = analyzer.process_http2_data("test_conn", headers_frame_data, "client_to_server")
    print(f"处理了{len(frames)}个HTTP/2帧")

    # 创建一个测试调用
    test_call = analyzer._get_or_create_call(1)
    test_call.path = "/helloworld.Greeter/SayHello"
    test_call._parse_path()

    print(f"服务名: {test_call.service_name}")
    print(f"方法名: {test_call.method_name}")

    print(f"\n统计信息: {analyzer.get_stats()}")
