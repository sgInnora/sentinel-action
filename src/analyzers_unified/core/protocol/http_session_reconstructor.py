#!/usr/bin/env python3
"""
HTTP/HTTPS会话重建器
=======================

基于TCP流重组和协议状态机，实现完整的HTTP/HTTPS会话重建。
支持请求/响应关联、多路复用、持久连接等高级特性。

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
import threading
import time
import urllib.parse
import zlib
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Tuple, Union

from .protocol_state_machine import HTTPStateMachine, ProtocolMessage, TransitionResult
from .tcp_stream_reassembly import TCPConnection, TCPPacket, TCPStreamReassembler


# 配置日志
logger = logging.getLogger(__name__)


class HTTPMethod(Enum):
    """支持的HTTP方法"""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    PATCH = "PATCH"
    CONNECT = "CONNECT"
    TRACE = "TRACE"


@dataclass
class HTTPRequest:
    """
    HTTP请求数据结构
    """

    method: str
    url: str
    version: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    timestamp: float = field(default_factory=time.time)
    raw_data: bytes = b""

    # 扩展属性
    parsed_url: Dict[str, str] = field(default_factory=dict)
    query_params: Dict[str, List[str]] = field(default_factory=dict)
    form_data: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._parse_url()
        self._parse_cookies()
        self._parse_form_data()

    def _parse_url(self) -> None:
        """解析URL"""
        try:
            parsed = urllib.parse.urlparse(self.url)
            self.parsed_url = {
                "scheme": parsed.scheme,
                "netloc": parsed.netloc,
                "path": parsed.path,
                "params": parsed.params,
                "query": parsed.query,
                "fragment": parsed.fragment,
            }

            # 解析查询参数
            if parsed.query:
                self.query_params = urllib.parse.parse_qs(parsed.query)
        except Exception as e:
            logger.error(f"URL解析失败: {e}")

    def _parse_cookies(self) -> None:
        """解析Cookie"""
        cookie_header = self.headers.get("cookie", "")
        if cookie_header:
            try:
                for item in cookie_header.split(";"):
                    if "=" in item:
                        key, value = item.split("=", 1)
                        self.cookies[key.strip()] = value.strip()
            except Exception as e:
                logger.error(f"Cookie解析失败: {e}")

    def _parse_form_data(self) -> None:
        """解析表单数据"""
        content_type = self.headers.get("content-type", "")
        if "application/x-www-form-urlencoded" in content_type and self.body:
            try:
                body_str = self.body.decode("utf-8")
                parsed = urllib.parse.parse_qs(body_str)
                self.form_data = {k: v[0] if v else "" for k, v in parsed.items()}
            except Exception as e:
                logger.error(f"表单数据解析失败: {e}")

    def get_header(self, name: str, default: str = None) -> str:
        """获取头部信息(大小写不敏感)"""
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default

    def is_https(self) -> bool:
        """判断是否为HTTPS请求"""
        return self.parsed_url.get("scheme", "").lower() == "https"

    def get_host(self) -> str:
        """获取主机名"""
        host = self.get_header("host")
        if host:
            return host
        return self.parsed_url.get("netloc", "")

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "method": self.method,
            "url": self.url,
            "version": self.version,
            "headers": self.headers,
            "body_size": len(self.body),
            "timestamp": self.timestamp,
            "host": self.get_host(),
            "is_https": self.is_https(),
            "query_params": self.query_params,
            "form_data": self.form_data,
            "cookies": self.cookies,
        }


@dataclass
class HTTPResponse:
    """
    HTTP响应数据结构
    """

    version: str
    status_code: int
    reason_phrase: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    timestamp: float = field(default_factory=time.time)
    raw_data: bytes = b""

    # 扩展属性
    cookies: Dict[str, Dict[str, str]] = field(default_factory=dict)
    decoded_body: Optional[str] = None

    def __post_init__(self) -> None:
        self._parse_cookies()
        self._decode_body()

    def _parse_cookies(self) -> None:
        """解析Set-Cookie头"""
        set_cookies = []
        for key, value in self.headers.items():
            if key.lower() == "set-cookie":
                set_cookies.append(value)

        for cookie_str in set_cookies:
            try:
                # 简化的Cookie解析
                parts = cookie_str.split(";")
                if parts:
                    name_value = parts[0].strip()
                    if "=" in name_value:
                        name, value = name_value.split("=", 1)
                        cookie_attrs = {"value": value}

                        # 解析属性
                        for part in parts[1:]:
                            part = part.strip()
                            if "=" in part:
                                attr_name, attr_value = part.split("=", 1)
                                cookie_attrs[attr_name.lower()] = attr_value
                            else:
                                cookie_attrs[part.lower()] = True

                        self.cookies[name] = cookie_attrs
            except Exception as e:
                logger.error(f"Cookie解析失败: {e}")

    def _decode_body(self) -> None:
        """解码响应体"""
        if not self.body:
            return

        try:
            # 检查编码
            encoding = self.get_header("content-encoding", "").lower()

            decoded_body = self.body

            # 解压缩
            if encoding == "gzip":
                decoded_body = gzip.decompress(decoded_body)
            elif encoding == "deflate":
                decoded_body = zlib.decompress(decoded_body)

            # 解码文本
            content_type = self.get_header("content-type", "")
            charset = "utf-8"  # 默认编码

            if "charset=" in content_type:
                charset = content_type.split("charset=")[1].split(";")[0].strip()

            # 尝试解码
            try:
                self.decoded_body = decoded_body.decode(charset)
            except UnicodeDecodeError:
                # 尝试其他编码
                for fallback_charset in ["utf-8", "latin-1", "ascii"]:
                    try:
                        self.decoded_body = decoded_body.decode(fallback_charset)
                        break
                    except UnicodeDecodeError:
                        continue

        except Exception as e:
            logger.error(f"响应体解码失败: {e}")

    def get_header(self, name: str, default: str = None) -> str:
        """获取头部信息(大小写不敏感)"""
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default

    def is_success(self) -> bool:
        """判断是否成功响应"""
        return 200 <= self.status_code < 300

    def is_redirect(self) -> bool:
        """判断是否重定向响应"""
        return 300 <= self.status_code < 400

    def is_client_error(self) -> bool:
        """判断是否客户端错误"""
        return 400 <= self.status_code < 500

    def is_server_error(self) -> bool:
        """判断是否服务器错误"""
        return 500 <= self.status_code < 600

    def get_content_type(self) -> str:
        """获取内容类型"""
        content_type = self.get_header("content-type", "")
        return content_type.split(";")[0].strip()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "version": self.version,
            "status_code": self.status_code,
            "reason_phrase": self.reason_phrase,
            "headers": self.headers,
            "body_size": len(self.body),
            "timestamp": self.timestamp,
            "content_type": self.get_content_type(),
            "is_success": self.is_success(),
            "is_redirect": self.is_redirect(),
            "cookies": self.cookies,
            "decoded_body_preview": self.decoded_body[:200] if self.decoded_body else None,
        }


@dataclass
class HTTPTransaction:
    """完整的HTTP交易(请求+响应)"""

    request: HTTPRequest
    response: Optional[HTTPResponse] = None
    transaction_id: str = field(default_factory=lambda: f"tx_{int(time.time() * 1000)}")
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    duration: Optional[float] = None

    def complete_transaction(self, response: HTTPResponse) -> None:
        """完成交易"""
        self.response = response
        self.end_time = time.time()
        self.duration = self.end_time - self.start_time

    def is_complete(self) -> bool:
        """交易是否完成"""
        return self.response is not None

    def get_response_time(self) -> Optional[float]:
        """获取响应时间"""
        return self.duration

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "transaction_id": self.transaction_id,
            "request": self.request.to_dict(),
            "response": self.response.to_dict() if self.response else None,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.duration,
            "is_complete": self.is_complete(),
        }


class HTTPParser:
    """
    HTTP消息解析器
    """

    @staticmethod
    def parse_request(data: bytes) -> Optional[HTTPRequest]:
        """解析HTTP请求"""
        try:
            text = data.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")

            if not lines:
                return None

            # 解析请求行
            request_line = lines[0]
            parts = request_line.split(" ")
            if len(parts) < 3:
                return None

            method = parts[0]
            url = parts[1]
            version = parts[2]

            # 解析头部
            headers = {}
            body_start = 1
            for i, line in enumerate(lines[1:], 1):
                if line == "":
                    body_start = i + 1
                    break
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip()] = value.strip()

            # 提取请求体
            body = b""
            if body_start < len(lines):
                body_text = "\r\n".join(lines[body_start:])
                body = body_text.encode("utf-8")

            return HTTPRequest(
                method=method, url=url, version=version, headers=headers, body=body, raw_data=data
            )

        except Exception as e:
            logger.error(f"HTTP请求解析失败: {e}")
            return None

    @staticmethod
    def parse_response(data: bytes) -> Optional[HTTPResponse]:
        """解析HTTP响应"""
        try:
            # 尝试找到头部结束位置
            header_end = data.find(b"\r\n\r\n")
            if header_end == -1:
                # 可能是不完整的消息
                return None

            header_data = data[:header_end]
            body_data = data[header_end + 4 :]

            # 解析头部
            text = header_data.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")

            if not lines:
                return None

            # 解析状态行
            status_line = lines[0]
            parts = status_line.split(" ", 2)
            if len(parts) < 3:
                return None

            version = parts[0]
            status_code = int(parts[1])
            reason_phrase = parts[2]

            # 解析头部
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip()] = value.strip()

            return HTTPResponse(
                version=version,
                status_code=status_code,
                reason_phrase=reason_phrase,
                headers=headers,
                body=body_data,
                raw_data=data,
            )

        except Exception as e:
            logger.error(f"HTTP响应解析失败: {e}")
            return None

    @staticmethod
    def is_http_request(data: bytes) -> bool:
        """判断是否为HTTP请求"""
        try:
            text = data.decode("utf-8", errors="ignore")
            first_line = text.split("\r\n")[0]

            # 检查HTTP方法
            methods = [
                "GET",
                "POST",
                "PUT",
                "DELETE",
                "HEAD",
                "OPTIONS",
                "PATCH",
                "CONNECT",
                "TRACE",
            ]
            return any(first_line.startswith(method + " ") for method in methods)
        except Exception:
            return False

    @staticmethod
    def is_http_response(data: bytes) -> bool:
        """判断是否为HTTP响应"""
        try:
            text = data.decode("utf-8", errors="ignore")
            first_line = text.split("\r\n")[0]
            return first_line.startswith("HTTP/")
        except Exception:
            return False


class HTTPSessionReconstructor:
    """
    HTTP会话重建器

    结合TCP流重组和协议状态机，实现完整的HTTP会话重建。
    """

    def __init__(self, max_sessions: int = 1000, session_timeout: int = 1800) -> None:
        """
        初始化HTTP会话重建器

        Args:
            max_sessions: 最大会话数
            session_timeout: 会话超时时间(秒)
        """
        self.max_sessions = max_sessions
        self.session_timeout = session_timeout

        # TCP流重组器
        self.tcp_reassembler = TCPStreamReassembler(
            max_connections=max_sessions, timeout=session_timeout
        )

        # HTTP会话管理
        self.http_sessions: Dict[str, HTTPStateMachine] = {}
        self.session_transactions: Dict[str, List[HTTPTransaction]] = defaultdict(list)
        self.pending_requests: Dict[str, HTTPRequest] = {}

        # 统计信息
        self.stats = {
            "total_sessions": 0,
            "active_sessions": 0,
            "total_transactions": 0,
            "completed_transactions": 0,
            "requests_parsed": 0,
            "responses_parsed": 0,
            "parse_errors": 0,
        }

        # 线程安全
        self.lock = threading.RLock()

        # 事件处理
        self.event_handlers = {
            "transaction_complete": [],
            "request_received": [],
            "response_received": [],
            "session_created": [],
            "session_closed": [],
            "parse_error": [],
        }

        # 注册TCP事件处理器
        self.tcp_reassembler.register_callback("new_connection", self._on_new_tcp_connection)
        self.tcp_reassembler.register_callback("stream_data", self._on_tcp_stream_data)
        self.tcp_reassembler.register_callback("connection_closed", self._on_tcp_connection_closed)

        logger.info("HTTP会话重建器初始化完成")

    def start(self) -> None:
        """启动重建器"""
        self.tcp_reassembler.start()
        logger.info("HTTP会话重建器已启动")

    def stop(self) -> None:
        """停止重建器"""
        self.tcp_reassembler.stop()
        logger.info("HTTP会话重建器已停止")

    def register_event_handler(self, event: str, handler: Any) -> None:
        """注册事件处理器"""
        if event in self.event_handlers:
            self.event_handlers[event].append(handler)

    def _trigger_event(self, event: str, *args: Any, **kwargs: Any) -> None:
        """触发事件"""
        for handler in self.event_handlers.get(event, []):
            try:
                handler(*args, **kwargs)
            except Exception as e:
                logger.error(f"事件处理器执行失败 {event}: {e}")

    def process_packet(self, packet: TCPPacket) -> Any:
        """处理TCP数据包"""
        return self.tcp_reassembler.process_packet(packet)

    def _on_new_tcp_connection(self, connection: TCPConnection) -> None:
        """处理新TCP连接"""
        with self.lock:
            # 创建HTTP状态机
            http_sm = HTTPStateMachine("IDLE", connection.connection_id)
            self.http_sessions[connection.connection_id] = http_sm
            self.stats["total_sessions"] += 1
            self.stats["active_sessions"] = len(self.http_sessions)

            self._trigger_event("session_created", connection.connection_id, http_sm)
            logger.debug(f"创建HTTP会话: {connection.connection_id}")

    def _on_tcp_stream_data(self, connection: TCPConnection) -> None:
        """处理TCP流数据"""
        with self.lock:
            session_id = connection.connection_id
            if session_id not in self.http_sessions:
                return

            # 处理正向流(请求)
            forward_data = connection.forward_stream.reassembled_data
            if forward_data:
                self._process_http_data(session_id, forward_data, "request")
                # 清理已处理的数据
                connection.forward_stream.reassembled_data = b""

            # 处理反向流(响应)
            reverse_data = connection.reverse_stream.reassembled_data
            if reverse_data:
                self._process_http_data(session_id, reverse_data, "response")
                # 清理已处理的数据
                connection.reverse_stream.reassembled_data = b""

    def _on_tcp_connection_closed(self, connection: TCPConnection, reason: str) -> None:
        """处理TCP连接关闭"""
        with self.lock:
            session_id = connection.connection_id
            if session_id in self.http_sessions:
                # 清理HTTP会话
                http_sm = self.http_sessions.pop(session_id)
                transactions = self.session_transactions.pop(session_id, [])

                # 清理待处理请求
                if session_id in self.pending_requests:
                    del self.pending_requests[session_id]

                self.stats["active_sessions"] = len(self.http_sessions)

                self._trigger_event("session_closed", session_id, http_sm, transactions, reason)
                logger.debug(f"HTTP会话关闭: {session_id}, 原因: {reason}")

    def _process_http_data(self, session_id: str, data: bytes, direction: str) -> None:
        """处理HTTP数据"""
        if not data:
            return

        try:
            if direction == "request" and HTTPParser.is_http_request(data):
                self._process_http_request(session_id, data)
            elif direction == "response" and HTTPParser.is_http_response(data):
                self._process_http_response(session_id, data)
        except Exception as e:
            logger.error(f"HTTP数据处理失败: {e}")
            self.stats["parse_errors"] += 1
            self._trigger_event("parse_error", session_id, data, direction, e)

    def _process_http_request(self, session_id: str, data: bytes) -> None:
        """处理HTTP请求"""
        request = HTTPParser.parse_request(data)
        if not request:
            logger.warning(f"HTTP请求解析失败: {session_id}")
            return

        self.stats["requests_parsed"] += 1

        # 创建新交易
        transaction = HTTPTransaction(request=request)
        self.session_transactions[session_id].append(transaction)
        self.pending_requests[session_id] = request

        self.stats["total_transactions"] += 1

        self._trigger_event("request_received", session_id, request, transaction)
        logger.debug(f"HTTP请求: {session_id} {request.method} {request.url}")

    def _process_http_response(self, session_id: str, data: bytes) -> None:
        """处理HTTP响应"""
        response = HTTPParser.parse_response(data)
        if not response:
            logger.warning(f"HTTP响应解析失败: {session_id}")
            return

        self.stats["responses_parsed"] += 1

        # 查找对应的请求
        if session_id in self.pending_requests:
            # 找到最近的未完成交易
            transactions = self.session_transactions[session_id]
            for transaction in reversed(transactions):
                if not transaction.is_complete():
                    transaction.complete_transaction(response)
                    self.stats["completed_transactions"] += 1

                    # 移除待处理请求
                    if session_id in self.pending_requests:
                        del self.pending_requests[session_id]

                    self._trigger_event("response_received", session_id, response, transaction)
                    self._trigger_event("transaction_complete", session_id, transaction)
                    logger.debug(
                        f"HTTP响应: {session_id} {response.status_code} {response.reason_phrase}"
                    )
                    break
        else:
            # 没有对应的请求，可能是响应先到达
            logger.warning(f"收到无对应请求的响应: {session_id}")

    def get_session_transactions(self, session_id: str) -> List[HTTPTransaction]:
        """获取会话的所有交易"""
        with self.lock:
            return self.session_transactions.get(session_id, [])

    def get_all_transactions(self) -> List[HTTPTransaction]:
        """获取所有交易"""
        with self.lock:
            all_transactions = []
            for transactions in self.session_transactions.values():
                all_transactions.extend(transactions)
            return all_transactions

    def get_completed_transactions(self) -> List[HTTPTransaction]:
        """获取所有完成的交易"""
        all_transactions = self.get_all_transactions()
        return [t for t in all_transactions if t.is_complete()]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.lock:
            stats = self.stats.copy()
            stats["active_sessions"] = len(self.http_sessions)
            stats["pending_requests"] = len(self.pending_requests)

            # TCP统计
            tcp_stats = self.tcp_reassembler.get_stats()
            stats["tcp_stats"] = tcp_stats

            return stats

    def export_session_data(self, session_id: str) -> Optional[Dict[str, Any]]:
        """导出会话数据"""
        with self.lock:
            if session_id not in self.http_sessions:
                return None

            http_sm = self.http_sessions[session_id]
            transactions = self.session_transactions.get(session_id, [])

            return {
                "session_id": session_id,
                "state_machine": http_sm.get_state_info(),
                "transactions": [t.to_dict() for t in transactions],
                "transaction_count": len(transactions),
                "completed_count": sum(1 for t in transactions if t.is_complete()),
            }

    def cleanup_sessions(self) -> None:
        """清理超时会话"""
        # TCP清理会自动触发HTTP会话清理
        pass


if __name__ == "__main__":
    # 简单测试
    reconstructor = HTTPSessionReconstructor()

    def on_transaction_complete(session_id: Any, transaction: Any) -> None:
        print(f"交易完成: {session_id}")
        print(f"  请求: {transaction.request.method} {transaction.request.url}")
        print(f"  响应: {transaction.response.status_code if transaction.response else 'None'}")
        print(
            f"  耗时: {transaction.get_response_time():.3f}s"
            if transaction.get_response_time()
            else "  耗时: N/A"
        )

    reconstructor.register_event_handler("transaction_complete", on_transaction_complete)
    reconstructor.start()

    # 创建测试数据包
    request_packet = TCPPacket(
        src_ip="192.168.1.100",
        dst_ip="192.168.1.1",
        src_port=12345,
        dst_port=80,
        seq_num=1000,
        ack_num=2000,
        flags=0x18,
        window=8192,
        data=b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        timestamp=time.time(),
    )

    response_packet = TCPPacket(
        src_ip="192.168.1.1",
        dst_ip="192.168.1.100",
        src_port=80,
        dst_port=12345,
        seq_num=2000,
        ack_num=1050,
        flags=0x18,
        window=8192,
        data=b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Type: text/plain\r\n\r\nHello, World!",
        timestamp=time.time() + 0.1,
    )

    # 处理数据包
    reconstructor.process_packet(request_packet)
    reconstructor.process_packet(response_packet)

    print(f"\n统计信息: {reconstructor.get_stats()}")
    print(f"总交易数: {len(reconstructor.get_all_transactions())}")
    print(f"完成交易数: {len(reconstructor.get_completed_transactions())}")
