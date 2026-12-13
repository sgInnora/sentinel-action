#!/usr/bin/env python3
"""
协议状态机框架
================

实现灵活的协议状态机框架，支持自定义协议状态转换和消息处理。
为HTTP、WebSocket、自定义协议等提供统一的状态管理基础。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import asyncio
import json
import logging
import re
import threading
import time
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class TransitionResult(Enum):
    """状态转换结果"""

    SUCCESS = auto()  # 成功转换
    FAILED = auto()  # 转换失败
    INVALID = auto()  # 无效转换
    PENDING = auto()  # 等待更多数据
    ERROR = auto()  # 错误状态


@dataclass
class ProtocolMessage:
    """协议消息"""

    data: bytes
    timestamp: float
    direction: str  # 'request' or 'response' or 'bidirectional'
    message_type: Optional[str] = None
    headers: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.timestamp == 0:
            self.timestamp = time.time()

    @property
    def size(self) -> int:
        """消息大小"""
        return len(self.data)

    def get_header(self, key: str, default: Optional[Any] = None) -> Any:
        """获取头部信息"""
        return self.headers.get(key, default)

    def set_header(self, key: str, value: Any) -> None:
        """设置头部信息"""
        self.headers[key] = value

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "data_size": len(self.data),
            "timestamp": self.timestamp,
            "direction": self.direction,
            "message_type": self.message_type,
            "headers": self.headers,
            "metadata": self.metadata,
        }


@dataclass
class StateTransition:
    """状态转换定义"""

    from_state: str
    to_state: str
    trigger: str  # 触发条件
    condition: Optional[Callable] = None  # 额外的条件检查函数
    action: Optional[Callable] = None  # 转换时执行的动作
    description: str = ""

    def can_transition(self, context: Dict[str, Any]) -> bool:
        """检查是否可以进行转换"""
        if self.condition:
            try:
                return self.condition(context)
            except Exception as e:
                logger.error(f"状态转换条件检查失败: {e}")
                return False
        return True

    def execute_action(self, context: Dict[str, Any]) -> Any:
        """执行转换动作"""
        if self.action:
            try:
                return self.action(context)
            except Exception as e:
                logger.error(f"状态转换动作执行失败: {e}")
                return None
        return None


class ProtocolStateMachine(ABC):
    """协议状态机基类"""

    def __init__(self, initial_state: str, session_id: str = None) -> None:
        """
        初始化状态机

        Args:
            initial_state: 初始状态
            session_id: 会话ID
        """
        self.current_state = initial_state
        self.initial_state = initial_state
        self.session_id = session_id or f"session_{int(time.time() * 1000)}"

        # 状态管理
        self.states: List[str] = []
        self.transitions: List[StateTransition] = []
        self.state_history: List[Tuple[str, float]] = [(initial_state, time.time())]

        # 消息缓冲
        self.message_buffer: deque = deque(maxlen=1000)
        self.pending_messages: List[ProtocolMessage] = []

        # 上下文数据
        self.context: Dict[str, Any] = {
            "session_id": self.session_id,
            "start_time": time.time(),
            "message_count": 0,
            "error_count": 0,
        }

        # 事件处理
        self.event_handlers: Dict[str, List[Callable]] = defaultdict(list)
        self.state_enter_handlers: Dict[str, List[Callable]] = defaultdict(list)
        self.state_exit_handlers: Dict[str, List[Callable]] = defaultdict(list)

        # 线程安全
        self.lock = threading.RLock()

        # 初始化状态机定义
        self._initialize_state_machine()

    @abstractmethod
    def _initialize_state_machine(self) -> None:
        """初始化状态机定义 - 子类必须实现"""
        pass

    @abstractmethod
    def parse_message(self, data: bytes) -> Optional[ProtocolMessage]:
        """解析协议消息 - 子类必须实现"""
        pass

    def add_state(self, state: str) -> None:
        """添加状态"""
        if state not in self.states:
            self.states.append(state)

    def add_transition(self, transition: StateTransition) -> None:
        """添加状态转换"""
        # 确保状态存在
        self.add_state(transition.from_state)
        self.add_state(transition.to_state)
        self.transitions.append(transition)

    def register_event_handler(self, event: str, handler: Callable) -> None:
        """注册事件处理器"""
        self.event_handlers[event].append(handler)

    def register_state_enter_handler(self, state: str, handler: Callable) -> None:
        """注册状态进入处理器"""
        self.state_enter_handlers[state].append(handler)

    def register_state_exit_handler(self, state: str, handler: Callable) -> None:
        """注册状态退出处理器"""
        self.state_exit_handlers[state].append(handler)

    def _trigger_event(self, event: str, *args: Any, **kwargs: Any) -> None:
        """触发事件"""
        for handler in self.event_handlers.get(event, []):
            try:
                handler(self, *args, **kwargs)
            except Exception as e:
                logger.error(f"事件处理器执行失败 {event}: {e}")

    def _enter_state(self, state: str) -> None:
        """进入状态"""
        for handler in self.state_enter_handlers.get(state, []):
            try:
                handler(self, state)
            except Exception as e:
                logger.error(f"状态进入处理器执行失败 {state}: {e}")

    def _exit_state(self, state: str) -> None:
        """退出状态"""
        for handler in self.state_exit_handlers.get(state, []):
            try:
                handler(self, state)
            except Exception as e:
                logger.error(f"状态退出处理器执行失败 {state}: {e}")

    def transition_to(self, trigger: str, message: ProtocolMessage = None) -> TransitionResult:
        """执行状态转换"""
        with self.lock:
            # 查找匹配的转换
            matching_transitions = [
                t
                for t in self.transitions
                if t.from_state == self.current_state and t.trigger == trigger
            ]

            if not matching_transitions:
                logger.warning(f"未找到匹配的状态转换: {self.current_state} -> {trigger}")
                return TransitionResult.INVALID

            # 准备转换上下文
            transition_context = self.context.copy()
            if message:
                transition_context["message"] = message
                transition_context["trigger_data"] = message.data

            # 尝试每个匹配的转换
            for transition in matching_transitions:
                if transition.can_transition(transition_context):
                    # 执行状态转换
                    old_state = self.current_state

                    # 退出当前状态
                    self._exit_state(old_state)

                    # 更新状态
                    self.current_state = transition.to_state
                    self.state_history.append((transition.to_state, time.time()))

                    # 执行转换动作
                    action_result = transition.execute_action(transition_context)

                    # 进入新状态
                    self._enter_state(transition.to_state)

                    # 触发事件
                    self._trigger_event("state_changed", old_state, transition.to_state, transition)

                    logger.debug(
                        f"状态转换成功: {old_state} -> {transition.to_state} (触发: {trigger})"
                    )
                    return TransitionResult.SUCCESS

            # 没有可用的转换
            logger.warning(f"状态转换条件不满足: {self.current_state} -> {trigger}")
            return TransitionResult.FAILED

    def process_message(self, data: bytes, direction: str = "bidirectional") -> TransitionResult:
        """处理协议消息"""
        with self.lock:
            try:
                # 解析消息
                message = self.parse_message(data)
                if not message:
                    logger.warning("消息解析失败")
                    return TransitionResult.ERROR

                message.direction = direction

                # 添加到消息缓冲
                self.message_buffer.append(message)
                self.context["message_count"] += 1

                # 更新上下文
                self.context["last_message"] = message
                self.context["last_activity"] = time.time()

                # 触发消息事件
                self._trigger_event("message_received", message)

                # 尝试状态转换
                if message.message_type:
                    result = self.transition_to(message.message_type, message)

                    if result == TransitionResult.SUCCESS:
                        # 处理待处理的消息
                        self._process_pending_messages()
                    elif result == TransitionResult.PENDING:
                        # 添加到待处理消息
                        self.pending_messages.append(message)

                    return result

                return TransitionResult.SUCCESS

            except Exception as e:
                logger.error(f"消息处理失败: {e}")
                self.context["error_count"] += 1
                return TransitionResult.ERROR

    def _process_pending_messages(self) -> None:
        """处理待处理的消息"""
        while self.pending_messages:
            message = self.pending_messages.pop(0)
            if message.message_type:
                result = self.transition_to(message.message_type, message)
                if result == TransitionResult.PENDING:
                    # 重新添加到待处理列表
                    self.pending_messages.insert(0, message)
                    break

    def reset(self) -> None:
        """重置状态机"""
        with self.lock:
            old_state = self.current_state
            self._exit_state(old_state)

            self.current_state = self.initial_state
            self.state_history = [(self.initial_state, time.time())]
            self.message_buffer.clear()
            self.pending_messages.clear()

            # 重置上下文（保留基本信息）
            session_id = self.context["session_id"]
            self.context = {
                "session_id": session_id,
                "start_time": time.time(),
                "message_count": 0,
                "error_count": 0,
            }

            self._enter_state(self.initial_state)
            self._trigger_event("state_machine_reset")

            logger.info(f"状态机已重置到初始状态: {self.initial_state}")

    def get_state_info(self) -> Dict[str, Any]:
        """获取状态信息"""
        with self.lock:
            return {
                "current_state": self.current_state,
                "session_id": self.session_id,
                "state_history": self.state_history,
                "message_count": len(self.message_buffer),
                "pending_count": len(self.pending_messages),
                "context": self.context.copy(),
                "uptime": time.time() - self.context.get("start_time", 0),
            }

    def get_recent_messages(self, count: int = 10) -> List[ProtocolMessage]:
        """获取最近的消息"""
        with self.lock:
            return list(self.message_buffer)[-count:]

    def can_transition_to(self, trigger: str) -> bool:
        """检查是否可以转换到指定状态"""
        with self.lock:
            for transition in self.transitions:
                if transition.from_state == self.current_state and transition.trigger == trigger:
                    return transition.can_transition(self.context)
            return False

    def get_available_transitions(self) -> List[str]:
        """获取当前可用的转换"""
        with self.lock:
            available = []
            for transition in self.transitions:
                if transition.from_state == self.current_state and transition.can_transition(
                    self.context
                ):
                    available.append(transition.trigger)
            return available

    def export_state_diagram(self) -> Dict[str, Any]:
        """导出状态图数据"""
        return {
            "states": self.states,
            "initial_state": self.initial_state,
            "transitions": [
                {
                    "from": t.from_state,
                    "to": t.to_state,
                    "trigger": t.trigger,
                    "description": t.description,
                }
                for t in self.transitions
            ],
        }


class HTTPStateMachine(ProtocolStateMachine):
    """HTTP协议状态机实现"""

    def _initialize_state_machine(self) -> None:
        """初始化HTTP状态机"""
        # 定义HTTP状态
        states = [
            "IDLE",  # 空闲
            "REQUEST_LINE",  # 请求行
            "REQUEST_HEADERS",  # 请求头
            "REQUEST_BODY",  # 请求体
            "RESPONSE_LINE",  # 响应行
            "RESPONSE_HEADERS",  # 响应头
            "RESPONSE_BODY",  # 响应体
            "COMPLETED",  # 完成
            "ERROR",  # 错误
        ]

        for state in states:
            self.add_state(state)

        # 定义状态转换
        transitions = [
            StateTransition("IDLE", "REQUEST_LINE", "http_request_start"),
            StateTransition("REQUEST_LINE", "REQUEST_HEADERS", "request_line_complete"),
            StateTransition("REQUEST_HEADERS", "REQUEST_BODY", "request_headers_complete"),
            StateTransition("REQUEST_HEADERS", "RESPONSE_LINE", "no_request_body"),
            StateTransition("REQUEST_BODY", "RESPONSE_LINE", "request_body_complete"),
            StateTransition("RESPONSE_LINE", "RESPONSE_HEADERS", "response_line_complete"),
            StateTransition("RESPONSE_HEADERS", "RESPONSE_BODY", "response_headers_complete"),
            StateTransition("RESPONSE_HEADERS", "COMPLETED", "no_response_body"),
            StateTransition("RESPONSE_BODY", "COMPLETED", "response_body_complete"),
            StateTransition("COMPLETED", "IDLE", "new_request"),
            # 错误转换
            StateTransition("*", "ERROR", "protocol_error"),
        ]

        for transition in transitions:
            self.add_transition(transition)

    def parse_message(self, data: bytes) -> Optional[ProtocolMessage]:
        """解析HTTP消息"""
        try:
            text = data.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")

            if not lines:
                return None

            first_line = lines[0]

            # 检测是请求还是响应
            if first_line.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ")):
                message_type = "http_request_start"
                direction = "request"
            elif first_line.startswith("HTTP/"):
                message_type = "http_response_start"
                direction = "response"
            else:
                # 可能是消息体或其他数据
                message_type = "http_data"
                direction = "bidirectional"

            # 解析头部
            headers = {}
            body_start = 0
            for i, line in enumerate(lines[1:], 1):
                if line == "":
                    body_start = i + 1
                    break
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()

            # 提取消息体
            body = "\r\n".join(lines[body_start:]) if body_start < len(lines) else ""

            message = ProtocolMessage(
                data=data, timestamp=time.time(), direction=direction, message_type=message_type
            )

            message.set_header("first_line", first_line)
            for key, value in headers.items():
                message.set_header(key, value)

            if body:
                message.metadata["body"] = body
                message.metadata["body_length"] = len(body.encode("utf-8"))

            return message

        except Exception as e:
            logger.error(f"HTTP消息解析失败: {e}")
            return None


class WebSocketStateMachine(ProtocolStateMachine):
    """WebSocket协议状态机实现"""

    def _initialize_state_machine(self) -> None:
        """初始化WebSocket状态机"""
        states = [
            "CONNECTING",  # 连接中
            "OPEN",  # 已打开
            "CLOSING",  # 关闭中
            "CLOSED",  # 已关闭
            "ERROR",  # 错误
        ]

        for state in states:
            self.add_state(state)

        transitions = [
            StateTransition("CONNECTING", "OPEN", "handshake_complete"),
            StateTransition("OPEN", "OPEN", "frame_received"),
            StateTransition("OPEN", "CLOSING", "close_frame"),
            StateTransition("CLOSING", "CLOSED", "close_complete"),
            StateTransition("*", "ERROR", "protocol_error"),
        ]

        for transition in transitions:
            self.add_transition(transition)

    def parse_message(self, data: bytes) -> Optional[ProtocolMessage]:
        """解析WebSocket消息"""
        try:
            # 简化的WebSocket帧解析
            if len(data) < 2:
                return None

            first_byte = data[0]
            second_byte = data[1]

            fin = (first_byte & 0x80) != 0
            opcode = first_byte & 0x0F
            masked = (second_byte & 0x80) != 0
            payload_length = second_byte & 0x7F

            # 确定消息类型
            opcode_map = {
                0x0: "continuation",
                0x1: "text",
                0x2: "binary",
                0x8: "close",
                0x9: "ping",
                0xA: "pong",
            }

            frame_type = opcode_map.get(opcode, "unknown")
            message_type = f"ws_{frame_type}_frame"

            message = ProtocolMessage(
                data=data,
                timestamp=time.time(),
                direction="bidirectional",
                message_type=message_type,
            )

            message.metadata.update(
                {
                    "fin": fin,
                    "opcode": opcode,
                    "masked": masked,
                    "payload_length": payload_length,
                    "frame_type": frame_type,
                }
            )

            return message

        except Exception as e:
            logger.error(f"WebSocket消息解析失败: {e}")
            return None


class ProtocolSessionManager:
    """协议会话管理器"""

    def __init__(self) -> None:
        self.sessions: Dict[str, ProtocolStateMachine] = {}
        self.session_lock = threading.RLock()
        self.stats = {"total_sessions": 0, "active_sessions": 0, "protocol_types": defaultdict(int)}

    def create_session(self, session_id: str, protocol_type: str) -> Optional[ProtocolStateMachine]:
        """创建协议会话"""
        with self.session_lock:
            if session_id in self.sessions:
                logger.warning(f"会话已存在: {session_id}")
                return self.sessions[session_id]

            # 根据协议类型创建状态机
            if protocol_type.lower() == "http":
                state_machine = HTTPStateMachine("IDLE", session_id)
            elif protocol_type.lower() == "websocket":
                state_machine = WebSocketStateMachine("CONNECTING", session_id)
            else:
                logger.error(f"不支持的协议类型: {protocol_type}")
                return None

            self.sessions[session_id] = state_machine
            self.stats["total_sessions"] += 1
            self.stats["active_sessions"] = len(self.sessions)
            self.stats["protocol_types"][protocol_type] += 1

            logger.info(f"创建{protocol_type}协议会话: {session_id}")
            return state_machine

    def get_session(self, session_id: str) -> Optional[ProtocolStateMachine]:
        """获取会话"""
        with self.session_lock:
            return self.sessions.get(session_id)

    def remove_session(self, session_id: str) -> bool:
        """移除会话"""
        with self.session_lock:
            if session_id in self.sessions:
                del self.sessions[session_id]
                self.stats["active_sessions"] = len(self.sessions)
                logger.info(f"移除会话: {session_id}")
                return True
            return False

    def get_all_sessions(self) -> List[ProtocolStateMachine]:
        """获取所有会话"""
        with self.session_lock:
            return list(self.sessions.values())

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.session_lock:
            stats = self.stats.copy()
            stats["active_sessions"] = len(self.sessions)
            return stats

    def cleanup_sessions(self, timeout: int = 3600) -> None:
        """清理超时会话"""
        current_time = time.time()
        to_remove = []

        with self.session_lock:
            for session_id, state_machine in self.sessions.items():
                last_activity = state_machine.context.get(
                    "last_activity", state_machine.context.get("start_time", 0)
                )
                if (current_time - last_activity) > timeout:
                    to_remove.append(session_id)

            for session_id in to_remove:
                self.remove_session(session_id)

        if to_remove:
            logger.info(f"清理了{len(to_remove)}个超时会话")


if __name__ == "__main__":
    # 测试HTTP状态机
    http_sm = HTTPStateMachine("IDLE")

    # 模拟HTTP请求
    request_data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    result = http_sm.process_message(request_data, "request")
    print(f"请求处理结果: {result}")
    print(f"当前状态: {http_sm.current_state}")

    # 模拟HTTP响应
    response_data = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
    result = http_sm.process_message(response_data, "response")
    print(f"响应处理结果: {result}")
    print(f"当前状态: {http_sm.current_state}")

    print(f"\n状态信息: {http_sm.get_state_info()}")
