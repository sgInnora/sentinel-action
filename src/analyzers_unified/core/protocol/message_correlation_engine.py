#!/usr/bin/env python3
"""
消息关联引擎
=============

实现跨协议消息关联和分析，包括请求-响应匹配、会话跟踪、
事务关联、性能分析等功能。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import hashlib
import json
import logging
import re
import statistics
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class CorrelationType(Enum):
    """关联类型"""

    REQUEST_RESPONSE = "request_response"
    SESSION_BASED = "session_based"
    TRANSACTION_ID = "transaction_id"
    TEMPORAL = "temporal"
    CONTENT_BASED = "content_based"
    FLOW_BASED = "flow_based"
    USER_BASED = "user_based"


class MessageDirection(Enum):
    """消息方向"""

    CLIENT_TO_SERVER = "client_to_server"
    SERVER_TO_CLIENT = "server_to_client"
    BIDIRECTIONAL = "bidirectional"
    UNKNOWN = "unknown"


class ProtocolType(Enum):
    """协议类型"""

    HTTP = "http"
    HTTPS = "https"
    HTTP2 = "http2"
    GRPC = "grpc"
    WEBSOCKET = "websocket"
    TCP = "tcp"
    UDP = "udp"
    TLS = "tls"
    CUSTOM = "custom"


@dataclass
class MessageIdentifier:
    """消息标识符"""

    protocol: str
    session_id: str
    message_id: str
    sequence_number: Optional[int] = None
    timestamp: float = field(default_factory=time.time)

    def __hash__(self) -> Any:
        return hash((self.protocol, self.session_id, self.message_id))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol": self.protocol,
            "session_id": self.session_id,
            "message_id": self.message_id,
            "sequence_number": self.sequence_number,
            "timestamp": self.timestamp,
        }


@dataclass
class CorrelatedMessage:
    """关联消息"""

    identifier: MessageIdentifier
    direction: str
    content: bytes
    headers: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    parsed_content: Optional[Dict[str, Any]] = None

    # 关联信息
    correlation_keys: Set[str] = field(default_factory=set)
    transaction_id: Optional[str] = None
    user_id: Optional[str] = None
    session_token: Optional[str] = None

    def add_correlation_key(self, key: str) -> None:
        """添加关联键"""
        self.correlation_keys.add(key)

    def get_content_hash(self) -> str:
        """获取内容哈希"""
        return hashlib.sha256(self.content).hexdigest()

    def get_header(self, name: str, default: str = None) -> str:
        """获取头部信息（大小写不敏感）"""
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default

    def extract_correlation_data(self) -> None:
        """提取关联数据"""
        # 从头部提取关联信息
        self.transaction_id = self.get_header("x-transaction-id") or self.get_header("x-trace-id")
        self.user_id = self.get_header("user-id") or self.get_header("x-user-id")
        self.session_token = self.get_header("authorization") or self.get_header("session-id")

        # 从内容中提取关联键
        if self.parsed_content:
            self._extract_keys_from_content(self.parsed_content)

    def _extract_keys_from_content(self, content: Dict[str, Any], prefix: str = "") -> None:
        """递归提取内容中的关联键"""
        for key, value in content.items():
            full_key = f"{prefix}.{key}" if prefix else key

            if isinstance(value, dict):
                self._extract_keys_from_content(value, full_key)
            elif isinstance(value, (str, int)):
                # 添加可能的关联键
                if any(
                    keyword in key.lower()
                    for keyword in ["id", "token", "session", "user", "trace"]
                ):
                    self.add_correlation_key(f"{full_key}:{value}")

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "identifier": self.identifier.to_dict(),
            "direction": self.direction,
            "content_size": len(self.content),
            "headers": self.headers,
            "metadata": self.metadata,
            "parsed_content": self.parsed_content,
            "correlation_keys": list(self.correlation_keys),
            "transaction_id": self.transaction_id,
            "user_id": self.user_id,
            "session_token": (
                self.session_token[:20] + "..."
                if self.session_token and len(self.session_token) > 20
                else self.session_token
            ),
            "content_hash": self.get_content_hash(),
        }


@dataclass
class MessageTransaction:
    """消息事务"""

    transaction_id: str
    messages: List[CorrelatedMessage] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    correlation_type: str = CorrelationType.REQUEST_RESPONSE.value

    # 事务属性
    protocol: Optional[str] = None
    session_id: Optional[str] = None
    user_id: Optional[str] = None
    operation: Optional[str] = None

    # 性能信息
    total_duration: Optional[float] = None
    request_count: int = 0
    response_count: int = 0
    error_count: int = 0

    # 状态
    is_complete: bool = False
    status: str = "in_progress"

    def add_message(self, message: CorrelatedMessage) -> None:
        """添加消息到事务"""
        self.messages.append(message)

        # 更新统计
        if message.direction == MessageDirection.CLIENT_TO_SERVER.value:
            self.request_count += 1
        elif message.direction == MessageDirection.SERVER_TO_CLIENT.value:
            self.response_count += 1

        # 更新事务信息
        if not self.protocol and message.identifier.protocol:
            self.protocol = message.identifier.protocol

        if not self.session_id and message.identifier.session_id:
            self.session_id = message.identifier.session_id

        if not self.user_id and message.user_id:
            self.user_id = message.user_id

        # 检查是否有错误状态
        error_indicators = ["error", "fail", "exception", "4xx", "5xx"]
        if any(indicator in str(message.metadata).lower() for indicator in error_indicators):
            self.error_count += 1

    def complete_transaction(self, status: str = "completed") -> None:
        """完成事务"""
        self.is_complete = True
        self.status = status
        self.end_time = time.time()
        self.total_duration = self.end_time - self.start_time

    def get_request_messages(self) -> List[CorrelatedMessage]:
        """获取请求消息"""
        return [
            msg for msg in self.messages if msg.direction == MessageDirection.CLIENT_TO_SERVER.value
        ]

    def get_response_messages(self) -> List[CorrelatedMessage]:
        """获取响应消息"""
        return [
            msg for msg in self.messages if msg.direction == MessageDirection.SERVER_TO_CLIENT.value
        ]

    def get_message_pairs(self) -> List[Tuple[CorrelatedMessage, CorrelatedMessage]]:
        """获取请求-响应消息对"""
        pairs = []
        requests = self.get_request_messages()
        responses = self.get_response_messages()

        # 简单的时间窗口匹配
        for req in requests:
            closest_resp = None
            min_time_diff = float("inf")

            for resp in responses:
                if resp.identifier.timestamp > req.identifier.timestamp:
                    time_diff = resp.identifier.timestamp - req.identifier.timestamp
                    if time_diff < min_time_diff:
                        min_time_diff = time_diff
                        closest_resp = resp

            if closest_resp:
                pairs.append((req, closest_resp))

        return pairs

    def get_performance_metrics(self) -> Dict[str, Any]:
        """获取性能指标"""
        if not self.messages:
            return {}

        # 计算响应时间
        pairs = self.get_message_pairs()
        response_times = []

        for req, resp in pairs:
            rt = resp.identifier.timestamp - req.identifier.timestamp
            response_times.append(rt)

        metrics = {
            "total_duration": self.total_duration,
            "message_count": len(self.messages),
            "request_count": self.request_count,
            "response_count": self.response_count,
            "error_count": self.error_count,
            "error_rate": self.error_count / max(1, len(self.messages)),
            "message_pairs": len(pairs),
        }

        if response_times:
            metrics.update(
                {
                    "avg_response_time": statistics.mean(response_times),
                    "min_response_time": min(response_times),
                    "max_response_time": max(response_times),
                    "p95_response_time": (
                        statistics.quantiles(response_times, n=20)[18]
                        if len(response_times) >= 20
                        else max(response_times)
                    ),
                    "p99_response_time": (
                        statistics.quantiles(response_times, n=100)[98]
                        if len(response_times) >= 100
                        else max(response_times)
                    ),
                }
            )

        return metrics

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "transaction_id": self.transaction_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "total_duration": self.total_duration,
            "correlation_type": self.correlation_type,
            "protocol": self.protocol,
            "session_id": self.session_id,
            "user_id": self.user_id,
            "operation": self.operation,
            "is_complete": self.is_complete,
            "status": self.status,
            "message_count": len(self.messages),
            "request_count": self.request_count,
            "response_count": self.response_count,
            "error_count": self.error_count,
            "performance_metrics": self.get_performance_metrics(),
            "messages": [msg.to_dict() for msg in self.messages],
        }


class CorrelationRule:
    """关联规则"""

    def __init__(
        self,
        rule_id: str,
        correlation_type: CorrelationType,
        condition: Callable[[CorrelatedMessage, CorrelatedMessage], bool],
        priority: int = 0,
        description: str = "",
    ):
        self.rule_id = rule_id
        self.correlation_type = correlation_type
        self.condition = condition
        self.priority = priority
        self.description = description
        self.match_count = 0
        self.last_used = time.time()

    def matches(self, msg1: CorrelatedMessage, msg2: CorrelatedMessage) -> bool:
        """检查两个消息是否匹配"""
        try:
            result = self.condition(msg1, msg2)
            if result:
                self.match_count += 1
                self.last_used = time.time()
            return result
        except Exception as e:
            logger.error(f"关联规则{self.rule_id}执行失败: {e}")
            return False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "rule_id": self.rule_id,
            "correlation_type": self.correlation_type.value,
            "priority": self.priority,
            "description": self.description,
            "match_count": self.match_count,
            "last_used": self.last_used,
        }


class MessageCorrelationEngine:
    """消息关联引擎主类"""

    def __init__(
        self, max_messages: int = 10000, max_transactions: int = 1000, correlation_window: int = 300
    ):
        """
        初始化消息关联引擎

        Args:
            max_messages: 最大消息数
            max_transactions: 最大事务数
            correlation_window: 关联时间窗口（秒）
        """
        self.max_messages = max_messages
        self.max_transactions = max_transactions
        self.correlation_window = correlation_window

        # 消息存储
        self.messages: Dict[str, CorrelatedMessage] = {}
        self.message_queue: deque = deque(maxlen=max_messages)

        # 事务管理
        self.transactions: Dict[str, MessageTransaction] = {}
        self.transaction_queue: deque = deque(maxlen=max_transactions)

        # 关联规则
        self.correlation_rules: List[CorrelationRule] = []

        # 索引
        self.session_index: Dict[str, Set[str]] = defaultdict(set)  # session_id -> message_ids
        self.transaction_index: Dict[str, Set[str]] = defaultdict(
            set
        )  # transaction_id -> message_ids
        self.correlation_index: Dict[str, Set[str]] = defaultdict(
            set
        )  # correlation_key -> message_ids
        self.temporal_index: Dict[int, Set[str]] = defaultdict(set)  # time_bucket -> message_ids

        # 统计信息
        self.stats = {
            "total_messages": 0,
            "total_transactions": 0,
            "active_transactions": 0,
            "correlation_matches": 0,
            "orphaned_messages": 0,
        }

        # 线程安全
        self.lock = threading.RLock()

        # 初始化默认关联规则
        self._initialize_default_rules()

        logger.info("消息关联引擎初始化完成")

    def _initialize_default_rules(self) -> Any:
        """初始化默认关联规则"""

        # HTTP请求-响应关联
        def http_request_response_rule(msg1: CorrelatedMessage, msg2: CorrelatedMessage) -> bool:
            return (
                msg1.identifier.protocol in ["http", "https"]
                and msg2.identifier.protocol in ["http", "https"]
                and msg1.identifier.session_id == msg2.identifier.session_id
                and msg1.direction == MessageDirection.CLIENT_TO_SERVER.value
                and msg2.direction == MessageDirection.SERVER_TO_CLIENT.value
                and abs(msg2.identifier.timestamp - msg1.identifier.timestamp) < 60
            )

        self.add_correlation_rule(
            rule_id="http_req_resp",
            correlation_type=CorrelationType.REQUEST_RESPONSE,
            condition=http_request_response_rule,
            priority=10,
            description="HTTP请求-响应关联",
        )

        # 事务ID关联
        def transaction_id_rule(msg1: CorrelatedMessage, msg2: CorrelatedMessage) -> bool:
            return (
                msg1.transaction_id
                and msg2.transaction_id
                and msg1.transaction_id == msg2.transaction_id
            )

        self.add_correlation_rule(
            rule_id="transaction_id",
            correlation_type=CorrelationType.TRANSACTION_ID,
            condition=transaction_id_rule,
            priority=20,
            description="事务ID关联",
        )

        # 会话关联
        def session_rule(msg1: CorrelatedMessage, msg2: CorrelatedMessage) -> bool:
            return (
                msg1.identifier.session_id == msg2.identifier.session_id
                and abs(msg2.identifier.timestamp - msg1.identifier.timestamp)
                < self.correlation_window
            )

        self.add_correlation_rule(
            rule_id="session_based",
            correlation_type=CorrelationType.SESSION_BASED,
            condition=session_rule,
            priority=5,
            description="会话关联",
        )

        # 用户关联
        def user_rule(msg1: CorrelatedMessage, msg2: CorrelatedMessage) -> bool:
            return (
                msg1.user_id
                and msg2.user_id
                and msg1.user_id == msg2.user_id
                and abs(msg2.identifier.timestamp - msg1.identifier.timestamp)
                < self.correlation_window
            )

        self.add_correlation_rule(
            rule_id="user_based",
            correlation_type=CorrelationType.USER_BASED,
            condition=user_rule,
            priority=15,
            description="用户关联",
        )

        # 内容关联
        def content_rule(msg1: CorrelatedMessage, msg2: CorrelatedMessage) -> bool:
            return bool(msg1.correlation_keys.intersection(msg2.correlation_keys))

        self.add_correlation_rule(
            rule_id="content_based",
            correlation_type=CorrelationType.CONTENT_BASED,
            condition=content_rule,
            priority=8,
            description="内容关联",
        )

    def add_correlation_rule(
        self,
        rule_id: str,
        correlation_type: CorrelationType,
        condition: Callable[[CorrelatedMessage, CorrelatedMessage], bool],
        priority: int = 0,
        description: str = "",
    ):
        """添加关联规则"""
        rule = CorrelationRule(rule_id, correlation_type, condition, priority, description)

        with self.lock:
            # 移除同ID的旧规则
            self.correlation_rules = [r for r in self.correlation_rules if r.rule_id != rule_id]
            self.correlation_rules.append(rule)
            # 按优先级排序
            self.correlation_rules.sort(key=lambda r: r.priority, reverse=True)

        logger.info(f"添加关联规则: {rule_id}, 优先级: {priority}")

    def add_message(
        self,
        identifier: MessageIdentifier,
        direction: str,
        content: bytes,
        headers: Dict[str, str] = None,
        metadata: Dict[str, Any] = None,
        parsed_content: Dict[str, Any] = None,
    ) -> CorrelatedMessage:
        """添加消息到关联引擎"""

        message = CorrelatedMessage(
            identifier=identifier,
            direction=direction,
            content=content,
            headers=headers or {},
            metadata=metadata or {},
            parsed_content=parsed_content,
        )

        # 提取关联数据
        message.extract_correlation_data()

        with self.lock:
            # 存储消息
            message_key = f"{identifier.protocol}_{identifier.session_id}_{identifier.message_id}"
            self.messages[message_key] = message
            self.message_queue.append(message_key)

            # 更新索引
            self._update_indexes(message_key, message)

            # 执行关联
            self._correlate_message(message_key, message)

            # 更新统计
            self.stats["total_messages"] += 1

            # 清理旧数据
            self._cleanup_old_data()

        logger.debug(f"添加消息: {message_key}")
        return message

    def _update_indexes(self, message_key: str, message: CorrelatedMessage) -> None:
        """更新索引"""
        # 会话索引
        self.session_index[message.identifier.session_id].add(message_key)

        # 事务索引
        if message.transaction_id:
            self.transaction_index[message.transaction_id].add(message_key)

        # 关联键索引
        for key in message.correlation_keys:
            self.correlation_index[key].add(message_key)

        # 时间索引（按分钟分桶）
        time_bucket = int(message.identifier.timestamp // 60)
        self.temporal_index[time_bucket].add(message_key)

    def _correlate_message(self, message_key: str, message: CorrelatedMessage) -> None:
        """关联消息"""
        correlated_messages = set()

        # 查找候选消息
        candidates = self._find_correlation_candidates(message)

        # 应用关联规则
        for candidate_key in candidates:
            if candidate_key == message_key:
                continue

            candidate = self.messages.get(candidate_key)
            if not candidate:
                continue

            for rule in self.correlation_rules:
                if rule.matches(message, candidate):
                    correlated_messages.add(candidate_key)
                    self.stats["correlation_matches"] += 1
                    break

        # 创建或更新事务
        if correlated_messages:
            self._create_or_update_transaction(message_key, correlated_messages)
        else:
            # 检查是否可以基于事务ID创建新事务
            if message.transaction_id:
                self._create_transaction_from_id(message_key, message)

    def _find_correlation_candidates(self, message: CorrelatedMessage) -> Set[str]:
        """查找关联候选消息"""
        candidates = set()

        # 基于会话的候选
        candidates.update(self.session_index[message.identifier.session_id])

        # 基于事务ID的候选
        if message.transaction_id:
            candidates.update(self.transaction_index[message.transaction_id])

        # 基于关联键的候选
        for key in message.correlation_keys:
            candidates.update(self.correlation_index[key])

        # 基于时间窗口的候选
        current_bucket = int(message.identifier.timestamp // 60)
        for bucket in range(current_bucket - 5, current_bucket + 6):  # ±5分钟
            candidates.update(self.temporal_index[bucket])

        return candidates

    def _create_or_update_transaction(self, message_key: str, correlated_keys: Set[str]) -> None:
        """创建或更新事务"""
        message = self.messages[message_key]

        # 查找现有事务
        existing_transaction = None
        for corr_key in correlated_keys:
            corr_msg = self.messages.get(corr_key)
            if corr_msg and corr_msg.transaction_id:
                existing_transaction = self.transactions.get(corr_msg.transaction_id)
                if existing_transaction:
                    break

        if existing_transaction:
            # 添加到现有事务
            existing_transaction.add_message(message)
            message.transaction_id = existing_transaction.transaction_id
        else:
            # 创建新事务
            transaction_id = message.transaction_id or f"tx_{uuid.uuid4().hex[:8]}"
            transaction = MessageTransaction(
                transaction_id=transaction_id,
                correlation_type=CorrelationType.REQUEST_RESPONSE.value,
            )

            # 添加消息到事务
            transaction.add_message(message)
            for corr_key in correlated_keys:
                corr_msg = self.messages.get(corr_key)
                if corr_msg:
                    transaction.add_message(corr_msg)
                    corr_msg.transaction_id = transaction_id

            self.transactions[transaction_id] = transaction
            self.transaction_queue.append(transaction_id)
            self.stats["total_transactions"] += 1

            logger.debug(f"创建事务: {transaction_id}, 消息数: {len(transaction.messages)}")

    def _create_transaction_from_id(self, message_key: str, message: CorrelatedMessage) -> None:
        """基于事务ID创建事务"""
        if not message.transaction_id or message.transaction_id in self.transactions:
            return

        transaction = MessageTransaction(
            transaction_id=message.transaction_id,
            correlation_type=CorrelationType.TRANSACTION_ID.value,
        )
        transaction.add_message(message)

        self.transactions[message.transaction_id] = transaction
        self.transaction_queue.append(message.transaction_id)
        self.stats["total_transactions"] += 1

        logger.debug(f"创建事务ID事务: {message.transaction_id}")

    def _cleanup_old_data(self) -> None:
        """清理旧数据"""
        current_time = time.time()
        cutoff_time = current_time - self.correlation_window * 2

        # 清理旧消息
        if len(self.message_queue) >= self.max_messages:
            # 移除最旧的消息
            while self.message_queue and len(self.messages) > self.max_messages * 0.8:
                old_key = self.message_queue.popleft()
                if old_key in self.messages:
                    old_msg = self.messages.pop(old_key)
                    self._remove_from_indexes(old_key, old_msg)

        # 清理旧事务
        if len(self.transaction_queue) >= self.max_transactions:
            while self.transaction_queue and len(self.transactions) > self.max_transactions * 0.8:
                old_tx_id = self.transaction_queue.popleft()
                if old_tx_id in self.transactions:
                    del self.transactions[old_tx_id]

        # 清理时间索引
        old_buckets = [bucket for bucket in self.temporal_index.keys() if bucket * 60 < cutoff_time]
        for bucket in old_buckets:
            del self.temporal_index[bucket]

    def _remove_from_indexes(self, message_key: str, message: CorrelatedMessage) -> None:
        """从索引中移除消息"""
        # 会话索引
        self.session_index[message.identifier.session_id].discard(message_key)

        # 事务索引
        if message.transaction_id:
            self.transaction_index[message.transaction_id].discard(message_key)

        # 关联键索引
        for key in message.correlation_keys:
            self.correlation_index[key].discard(message_key)

    def get_transaction(self, transaction_id: str) -> Optional[MessageTransaction]:
        """获取事务"""
        with self.lock:
            return self.transactions.get(transaction_id)

    def get_transactions_by_session(self, session_id: str) -> List[MessageTransaction]:
        """按会话获取事务"""
        with self.lock:
            return [tx for tx in self.transactions.values() if tx.session_id == session_id]

    def get_transactions_by_user(self, user_id: str) -> List[MessageTransaction]:
        """按用户获取事务"""
        with self.lock:
            return [tx for tx in self.transactions.values() if tx.user_id == user_id]

    def get_active_transactions(self) -> List[MessageTransaction]:
        """获取活跃事务"""
        with self.lock:
            return [tx for tx in self.transactions.values() if not tx.is_complete]

    def get_completed_transactions(self) -> List[MessageTransaction]:
        """获取已完成事务"""
        with self.lock:
            return [tx for tx in self.transactions.values() if tx.is_complete]

    def complete_transaction(self, transaction_id: str, status: str = "completed") -> None:
        """完成事务"""
        with self.lock:
            transaction = self.transactions.get(transaction_id)
            if transaction:
                transaction.complete_transaction(status)
                logger.debug(f"完成事务: {transaction_id}, 状态: {status}")

    def get_correlation_stats(self) -> Dict[str, Any]:
        """获取关联统计"""
        with self.lock:
            stats = self.stats.copy()
            stats["active_transactions"] = len(
                [tx for tx in self.transactions.values() if not tx.is_complete]
            )
            stats["rule_stats"] = [rule.to_dict() for rule in self.correlation_rules]

            # 协议分布
            protocol_dist = defaultdict(int)
            for msg in self.messages.values():
                protocol_dist[msg.identifier.protocol] += 1
            stats["protocol_distribution"] = dict(protocol_dist)

            # 事务类型分布
            tx_type_dist = defaultdict(int)
            for tx in self.transactions.values():
                tx_type_dist[tx.correlation_type] += 1
            stats["transaction_type_distribution"] = dict(tx_type_dist)

            return stats

    def get_performance_analysis(self) -> Dict[str, Any]:
        """获取性能分析"""
        completed_transactions = self.get_completed_transactions()

        if not completed_transactions:
            return {}

        # 计算总体性能指标
        durations = [tx.total_duration for tx in completed_transactions if tx.total_duration]
        response_times = []

        for tx in completed_transactions:
            pairs = tx.get_message_pairs()
            for req, resp in pairs:
                rt = resp.identifier.timestamp - req.identifier.timestamp
                response_times.append(rt)

        analysis = {
            "total_transactions": len(completed_transactions),
            "total_errors": sum(tx.error_count for tx in completed_transactions),
            "avg_error_rate": statistics.mean(
                [tx.error_count / max(1, len(tx.messages)) for tx in completed_transactions]
            ),
        }

        if durations:
            analysis.update(
                {
                    "avg_transaction_duration": statistics.mean(durations),
                    "min_transaction_duration": min(durations),
                    "max_transaction_duration": max(durations),
                }
            )

        if response_times:
            analysis.update(
                {
                    "avg_response_time": statistics.mean(response_times),
                    "min_response_time": min(response_times),
                    "max_response_time": max(response_times),
                    "p95_response_time": (
                        statistics.quantiles(response_times, n=20)[18]
                        if len(response_times) >= 20
                        else max(response_times)
                    ),
                    "p99_response_time": (
                        statistics.quantiles(response_times, n=100)[98]
                        if len(response_times) >= 100
                        else max(response_times)
                    ),
                }
            )

        return analysis

    def export_transaction_data(self, transaction_id: str) -> Optional[Dict[str, Any]]:
        """导出事务数据"""
        transaction = self.get_transaction(transaction_id)
        if transaction:
            return transaction.to_dict()
        return None

    def search_messages(self, query: Dict[str, Any]) -> List[CorrelatedMessage]:
        """搜索消息"""
        results = []

        with self.lock:
            for message in self.messages.values():
                if self._message_matches_query(message, query):
                    results.append(message)

        # 按时间排序
        results.sort(key=lambda m: m.identifier.timestamp)
        return results

    def _message_matches_query(self, message: CorrelatedMessage, query: Dict[str, Any]) -> bool:
        """检查消息是否匹配查询"""
        # 协议过滤
        if "protocol" in query and message.identifier.protocol != query["protocol"]:
            return False

        # 会话过滤
        if "session_id" in query and message.identifier.session_id != query["session_id"]:
            return False

        # 方向过滤
        if "direction" in query and message.direction != query["direction"]:
            return False

        # 用户过滤
        if "user_id" in query and message.user_id != query["user_id"]:
            return False

        # 时间范围过滤
        if "start_time" in query and message.identifier.timestamp < query["start_time"]:
            return False

        if "end_time" in query and message.identifier.timestamp > query["end_time"]:
            return False

        # 内容搜索
        if "content_search" in query:
            search_term = query["content_search"].lower()
            if search_term not in str(message.content).lower():
                return False

        return True


if __name__ == "__main__":
    # 简单测试
    engine = MessageCorrelationEngine()

    # 创建测试消息
    identifier1 = MessageIdentifier(protocol="http", session_id="session_123", message_id="req_1")

    identifier2 = MessageIdentifier(
        protocol="http", session_id="session_123", message_id="resp_1", timestamp=time.time() + 0.1
    )

    # 添加请求消息
    request_headers = {"Content-Type": "application/json", "X-Transaction-ID": "tx_456"}
    engine.add_message(
        identifier1,
        MessageDirection.CLIENT_TO_SERVER.value,
        b'{"action": "get_user", "user_id": 123}',
        headers=request_headers,
        parsed_content={"action": "get_user", "user_id": 123},
    )

    # 添加响应消息
    response_headers = {"Content-Type": "application/json", "X-Transaction-ID": "tx_456"}
    engine.add_message(
        identifier2,
        MessageDirection.SERVER_TO_CLIENT.value,
        b'{"status": "success", "user": {"id": 123, "name": "John"}}',
        headers=response_headers,
        parsed_content={"status": "success", "user": {"id": 123, "name": "John"}},
    )

    print(f"关联统计: {engine.get_correlation_stats()}")
    print(f"事务数量: {len(engine.transactions)}")

    # 获取事务详情
    for tx_id, tx in engine.transactions.items():
        print(f"\n事务 {tx_id}:")
        print(f"  消息数: {len(tx.messages)}")
        print(f"  请求数: {tx.request_count}")
        print(f"  响应数: {tx.response_count}")
        print(f"  性能指标: {tx.get_performance_metrics()}")
