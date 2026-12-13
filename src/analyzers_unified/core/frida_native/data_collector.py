"""
实时数据收集器
=============

提供Frida动态分析数据的实时收集、处理和存储功能。

主要功能:
- API调用数据收集和分类
- 网络请求监控和敏感数据检测
- 加密操作追踪和密钥提取
- 文件操作监控和权限分析
- 内存操作追踪和模式检测
- 实时风险评估和告警
"""

import asyncio
import hashlib
import json
import logging
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import RiskLevel


logger = logging.getLogger(__name__)


class DataEventType(Enum):
    """数据事件类型"""

    API_CALL = "api_call"
    NETWORK_REQUEST = "network_request"
    CRYPTO_OPERATION = "crypto_operation"
    FILE_OPERATION = "file_operation"
    MEMORY_OPERATION = "memory_operation"
    PERMISSION_ACCESS = "permission_access"
    SYSTEM_CALL = "system_call"


@dataclass
class DataEvent:
    """数据事件基类"""

    event_id: str
    event_type: DataEventType
    timestamp: datetime
    session_id: str
    thread_id: str
    raw_data: Dict[str, Any]
    processed_data: Dict[str, Any] = field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.LOW
    tags: Set[str] = field(default_factory=set)


@dataclass
class APICallEvent(DataEvent):
    """API调用事件"""

    class_name: str = ""
    method_name: str = ""
    arguments: List[Any] = field(default_factory=list)
    return_value: Any = None
    execution_time: float = 0.0
    stack_trace: List[str] = field(default_factory=list)
    is_native: bool = False


@dataclass
class NetworkEvent(DataEvent):
    """网络事件"""

    url: str = ""
    method: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    request_body: Optional[str] = None
    response_code: Optional[int] = None
    response_body: Optional[str] = None
    response_size: int = 0
    ssl_info: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CryptoEvent(DataEvent):
    """加密操作事件"""

    operation: str = ""  # encrypt, decrypt, hash, sign, verify
    algorithm: str = ""
    key_info: Dict[str, Any] = field(default_factory=dict)
    data_size: int = 0
    input_hash: str = ""
    output_hash: str = ""


@dataclass
class FileEvent(DataEvent):
    """文件操作事件"""

    operation: str = ""  # read, write, delete, create, move
    file_path: str = ""
    file_size: int = 0
    permissions: str = ""
    is_sensitive_location: bool = False
    content_hash: str = ""


@dataclass
class MemoryEvent(DataEvent):
    """内存操作事件"""

    operation: str = ""  # allocate, free, read, write
    address: str = ""
    size: int = 0
    content: Optional[bytes] = None
    protection: str = ""
    heap_info: Dict[str, Any] = field(default_factory=dict)


class RealtimeDataCollector:
    """实时数据收集器"""

    def __init__(self, session_id: str, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化实时数据收集器

        Args:
            session_id: 会话ID
            config: 收集器配置
        """
        self.session_id = session_id
        self.config = config or {}

        # 数据存储
        self.events: List[DataEvent] = []
        self.api_calls: List[APICallEvent] = []
        self.network_events: List[NetworkEvent] = []
        self.crypto_events: List[CryptoEvent] = []
        self.file_events: List[FileEvent] = []
        self.memory_events: List[MemoryEvent] = []

        # 统计信息
        self.stats = {
            "total_events": 0,
            "events_by_type": defaultdict(int),
            "events_by_risk": defaultdict(int),
            "start_time": datetime.now(),
            "last_event_time": None,
        }

        # 实时分析缓存
        self.api_frequency = Counter()
        self.network_domains = Counter()
        self.crypto_algorithms = Counter()
        self.file_access_patterns = defaultdict(list)

        # 风险检测规则
        self.risk_rules = self._initialize_risk_rules()

        # 敏感数据模式
        self.sensitive_patterns = self._initialize_sensitive_patterns()

        # 事件处理器
        self.event_handlers: Dict[str, List[Callable]] = defaultdict(list)

        # 配置限制
        self.max_events = self.config.get("max_events", 10000)
        self.max_event_age = timedelta(hours=self.config.get("max_event_age_hours", 24))

        logger.info(f"实时数据收集器初始化完成: {session_id}")

    def _initialize_risk_rules(self) -> Dict[str, Dict[str, Any]]:
        """初始化风险检测规则"""
        return {
            "api_calls": {
                "suspicious_methods": {
                    "getSystemService",
                    "checkCallingPermission",
                    "getPackageManager",
                    "getDeviceId",
                    "getSubscriberId",
                    "getSimSerialNumber",
                    "getLocation",
                    "requestLocationUpdates",
                    "getLastKnownLocation",
                },
                "anti_analysis": {
                    "isDebuggerConnected",
                    "checkDebugger",
                    "ptrace",
                    "kill",
                    "exit",
                    "Runtime.exec",
                    "ProcessBuilder",
                },
                "root_detection": {"su", "busybox", "getShell", "getRootAccess", "isRooted"},
            },
            "network": {
                "suspicious_domains": {
                    "raw.githubusercontent.com",
                    "pastebin.com",
                    "bit.ly",
                    "tinyurl.com",
                    "ngrok.io",
                    ".tk",
                    ".ml",
                },
                "http_methods": {"PUT", "PATCH", "DELETE"},
                "suspicious_headers": {"X-Forwarded-For", "X-Real-IP"},
            },
            "crypto": {
                "weak_algorithms": {"MD5", "SHA1", "DES", "RC4"},
                "hardcoded_keys": True,
                "custom_crypto": True,
            },
            "file": {
                "sensitive_paths": {
                    "/data/data",
                    "/system",
                    "/proc",
                    "/dev",
                    "/sdcard",
                    "/storage",
                    "/data/system",
                },
                "dangerous_operations": {"delete", "move", "chmod"},
            },
        }

    def _initialize_sensitive_patterns(self) -> Dict[str, re.Pattern]:
        """初始化敏感数据检测模式"""
        patterns = {
            "credit_card": re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"),
            "phone_number": re.compile(r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b"),
            "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
            "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            "api_key": re.compile(r"\b[A-Za-z0-9]{32,}\b"),
            "token": re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
            "url": re.compile(r'https?://[^\s<>"]+'),
            "ip_address": re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
        }
        return patterns

    async def handle_api_call(self, data: Dict[str, Any]) -> None:
        """
        处理API调用数据

        Args:
            data: API调用原始数据
        """
        try:
            # 创建API调用事件
            event = APICallEvent(
                event_id=self._generate_event_id(),
                event_type=DataEventType.API_CALL,
                timestamp=datetime.now(),
                session_id=self.session_id,
                thread_id=data.get("thread_id", "unknown"),
                raw_data=data,
                class_name=data.get("class_name", ""),
                method_name=data.get("method_name", ""),
                arguments=data.get("arguments", []),
                return_value=data.get("return_value"),
                execution_time=data.get("execution_time", 0.0),
                stack_trace=data.get("stack_trace", []),
                is_native=data.get("is_native", False),
            )

            # 风险评估
            await self._assess_api_call_risk(event)

            # 更新统计
            self.api_frequency[event.method_name] += 1

            # 存储事件
            self.api_calls.append(event)
            self.events.append(event)

            # 调用处理器
            await self._trigger_event_handlers("api_call", event)

            # 更新统计
            self._update_stats(event)

            logger.debug(f"处理API调用: {event.class_name}.{event.method_name}")

        except Exception as e:
            logger.error(f"处理API调用数据失败: {e}")

    async def _assess_api_call_risk(self, event: APICallEvent) -> None:
        """评估API调用风险"""
        risk_level = RiskLevel.LOW
        tags = set()

        rules = self.risk_rules["api_calls"]
        method_name = event.method_name.lower()

        # 检查可疑方法
        if any(suspicious in method_name for suspicious in rules["suspicious_methods"]):
            risk_level = RiskLevel.MEDIUM
            tags.add("suspicious_api")

        # 检查反分析技术
        if any(anti in method_name for anti in rules["anti_analysis"]):
            risk_level = RiskLevel.HIGH
            tags.add("anti_analysis")

        # 检查Root检测
        if any(root in method_name for root in rules["root_detection"]):
            risk_level = RiskLevel.MEDIUM
            tags.add("root_detection")

        # 检查频率异常
        if self.api_frequency[event.method_name] > 100:
            risk_level = max(risk_level, RiskLevel.MEDIUM)
            tags.add("high_frequency")

        # 检查参数中的敏感信息
        sensitive_args = await self._detect_sensitive_data_in_args(event.arguments)
        if sensitive_args:
            risk_level = max(risk_level, RiskLevel.HIGH)
            tags.update(sensitive_args)

        event.risk_level = risk_level
        event.tags = tags

    async def handle_network_request(self, data: Dict[str, Any]) -> None:
        """处理网络请求数据"""
        try:
            event = NetworkEvent(
                event_id=self._generate_event_id(),
                event_type=DataEventType.NETWORK_REQUEST,
                timestamp=datetime.now(),
                session_id=self.session_id,
                thread_id=data.get("thread_id", "unknown"),
                raw_data=data,
                url=data.get("url", ""),
                method=data.get("method", ""),
                headers=data.get("headers", {}),
                request_body=data.get("request_body"),
                response_code=data.get("response_code"),
                response_body=data.get("response_body"),
                response_size=data.get("response_size", 0),
                ssl_info=data.get("ssl_info", {}),
            )

            # 风险评估
            await self._assess_network_risk(event)

            # 更新统计
            from urllib.parse import urlparse

            try:
                domain = urlparse(event.url).netloc
                self.network_domains[domain] += 1
            except Exception:
                pass

            # 存储事件
            self.network_events.append(event)
            self.events.append(event)

            # 调用处理器
            await self._trigger_event_handlers("network_request", event)

            # 更新统计
            self._update_stats(event)

            logger.debug(f"处理网络请求: {event.method} {event.url}")

        except Exception as e:
            logger.error(f"处理网络请求数据失败: {e}")

    async def _assess_network_risk(self, event: NetworkEvent) -> None:
        """评估网络请求风险"""
        risk_level = RiskLevel.LOW
        tags = set()

        rules = self.risk_rules["network"]

        # 检查可疑域名
        from urllib.parse import urlparse

        try:
            domain = urlparse(event.url).netloc.lower()
            if any(suspicious in domain for suspicious in rules["suspicious_domains"]):
                risk_level = RiskLevel.HIGH
                tags.add("suspicious_domain")
        except Exception:
            pass

        # 检查HTTP方法
        if event.method.upper() in rules["http_methods"]:
            risk_level = max(risk_level, RiskLevel.MEDIUM)
            tags.add("unusual_method")

        # 检查请求头
        for header, value in event.headers.items():
            if header in rules["suspicious_headers"]:
                risk_level = max(risk_level, RiskLevel.MEDIUM)
                tags.add("suspicious_header")

        # 检查请求体中的敏感数据
        if event.request_body:
            sensitive_data = await self._detect_sensitive_data(event.request_body)
            if sensitive_data:
                risk_level = max(risk_level, RiskLevel.HIGH)
                tags.update(sensitive_data)

        # 检查响应体中的敏感数据
        if event.response_body:
            sensitive_data = await self._detect_sensitive_data(event.response_body)
            if sensitive_data:
                risk_level = max(risk_level, RiskLevel.MEDIUM)
                tags.update(sensitive_data)

        # 检查未加密传输
        if event.url.startswith("http://") and not event.url.startswith("https://"):
            risk_level = max(risk_level, RiskLevel.MEDIUM)
            tags.add("unencrypted_transmission")

        event.risk_level = risk_level
        event.tags = tags

    async def handle_crypto_operation(self, data: Dict[str, Any]) -> None:
        """处理加密操作数据"""
        try:
            event = CryptoEvent(
                event_id=self._generate_event_id(),
                event_type=DataEventType.CRYPTO_OPERATION,
                timestamp=datetime.now(),
                session_id=self.session_id,
                thread_id=data.get("thread_id", "unknown"),
                raw_data=data,
                operation=data.get("operation", ""),
                algorithm=data.get("algorithm", ""),
                key_info=data.get("key_info", {}),
                data_size=data.get("data_size", 0),
                input_hash=data.get("input_hash", ""),
                output_hash=data.get("output_hash", ""),
            )

            # 风险评估
            await self._assess_crypto_risk(event)

            # 更新统计
            self.crypto_algorithms[event.algorithm] += 1

            # 存储事件
            self.crypto_events.append(event)
            self.events.append(event)

            # 调用处理器
            await self._trigger_event_handlers("crypto_operation", event)

            # 更新统计
            self._update_stats(event)

            logger.debug(f"处理加密操作: {event.operation} {event.algorithm}")

        except Exception as e:
            logger.error(f"处理加密操作数据失败: {e}")

    async def _assess_crypto_risk(self, event: CryptoEvent) -> None:
        """评估加密操作风险"""
        risk_level = RiskLevel.LOW
        tags = set()

        rules = self.risk_rules["crypto"]

        # 检查弱加密算法
        if event.algorithm.upper() in rules["weak_algorithms"]:
            risk_level = RiskLevel.HIGH
            tags.add("weak_algorithm")

        # 检查硬编码密钥
        key_info = event.key_info
        if key_info.get("is_hardcoded", False):
            risk_level = max(risk_level, RiskLevel.HIGH)
            tags.add("hardcoded_key")

        # 检查密钥长度
        key_length = key_info.get("length", 0)
        if key_length > 0 and key_length < 128:
            risk_level = max(risk_level, RiskLevel.MEDIUM)
            tags.add("weak_key_length")

        # 检查自定义加密实现
        if event.algorithm.lower() in ["custom", "unknown", ""]:
            risk_level = max(risk_level, RiskLevel.MEDIUM)
            tags.add("custom_crypto")

        event.risk_level = risk_level
        event.tags = tags

    async def handle_file_operation(self, data: Dict[str, Any]) -> None:
        """处理文件操作数据"""
        try:
            event = FileEvent(
                event_id=self._generate_event_id(),
                event_type=DataEventType.FILE_OPERATION,
                timestamp=datetime.now(),
                session_id=self.session_id,
                thread_id=data.get("thread_id", "unknown"),
                raw_data=data,
                operation=data.get("operation", ""),
                file_path=data.get("file_path", ""),
                file_size=data.get("file_size", 0),
                permissions=data.get("permissions", ""),
                content_hash=data.get("content_hash", ""),
            )

            # 检查敏感位置
            event.is_sensitive_location = self._is_sensitive_file_location(event.file_path)

            # 风险评估
            await self._assess_file_risk(event)

            # 更新访问模式
            self.file_access_patterns[event.operation].append(
                {"path": event.file_path, "timestamp": event.timestamp, "size": event.file_size}
            )

            # 存储事件
            self.file_events.append(event)
            self.events.append(event)

            # 调用处理器
            await self._trigger_event_handlers("file_operation", event)

            # 更新统计
            self._update_stats(event)

            logger.debug(f"处理文件操作: {event.operation} {event.file_path}")

        except Exception as e:
            logger.error(f"处理文件操作数据失败: {e}")

    def _is_sensitive_file_location(self, file_path: str) -> bool:
        """检查是否为敏感文件位置"""
        sensitive_paths = self.risk_rules["file"]["sensitive_paths"]
        return any(sensitive in file_path for sensitive in sensitive_paths)

    async def _assess_file_risk(self, event: FileEvent) -> None:
        """评估文件操作风险"""
        risk_level = RiskLevel.LOW
        tags = set()

        rules = self.risk_rules["file"]

        # 检查敏感路径
        if event.is_sensitive_location:
            risk_level = RiskLevel.MEDIUM
            tags.add("sensitive_location")

        # 检查危险操作
        if event.operation in rules["dangerous_operations"]:
            risk_level = max(risk_level, RiskLevel.MEDIUM)
            tags.add("dangerous_operation")

        # 检查权限变更
        if "chmod" in event.operation or "777" in event.permissions:
            risk_level = max(risk_level, RiskLevel.HIGH)
            tags.add("permission_change")

        event.risk_level = risk_level
        event.tags = tags

    async def handle_memory_operation(self, data: Dict[str, Any]) -> None:
        """处理内存操作数据"""
        try:
            event = MemoryEvent(
                event_id=self._generate_event_id(),
                event_type=DataEventType.MEMORY_OPERATION,
                timestamp=datetime.now(),
                session_id=self.session_id,
                thread_id=data.get("thread_id", "unknown"),
                raw_data=data,
                operation=data.get("operation", ""),
                address=data.get("address", ""),
                size=data.get("size", 0),
                content=data.get("content"),
                protection=data.get("protection", ""),
                heap_info=data.get("heap_info", {}),
            )

            # 风险评估
            await self._assess_memory_risk(event)

            # 存储事件
            self.memory_events.append(event)
            self.events.append(event)

            # 调用处理器
            await self._trigger_event_handlers("memory_operation", event)

            # 更新统计
            self._update_stats(event)

            logger.debug(f"处理内存操作: {event.operation} {event.address}")

        except Exception as e:
            logger.error(f"处理内存操作数据失败: {e}")

    async def _assess_memory_risk(self, event: MemoryEvent) -> None:
        """评估内存操作风险"""
        risk_level = RiskLevel.LOW
        tags = set()

        # 检查可执行内存分配
        if event.operation == "allocate" and "x" in event.protection.lower():
            risk_level = RiskLevel.MEDIUM
            tags.add("executable_memory")

        # 检查大内存分配
        if event.size > 1024 * 1024:  # 1MB
            risk_level = max(risk_level, RiskLevel.MEDIUM)
            tags.add("large_allocation")

        # 检查内存内容中的敏感数据
        if event.content:
            try:
                content_str = event.content.decode("utf-8", errors="ignore")
                sensitive_data = await self._detect_sensitive_data(content_str)
                if sensitive_data:
                    risk_level = max(risk_level, RiskLevel.HIGH)
                    tags.update(sensitive_data)
            except Exception:
                pass

        event.risk_level = risk_level
        event.tags = tags

    async def _detect_sensitive_data(self, content: str) -> Set[str]:
        """检测敏感数据"""
        sensitive_tags = set()

        for pattern_name, pattern in self.sensitive_patterns.items():
            if pattern.search(content):
                sensitive_tags.add(f"sensitive_{pattern_name}")

        return sensitive_tags

    async def _detect_sensitive_data_in_args(self, arguments: List[Any]) -> Set[str]:
        """检测参数中的敏感数据"""
        sensitive_tags = set()

        for arg in arguments:
            if isinstance(arg, str):
                tags = await self._detect_sensitive_data(arg)
                sensitive_tags.update(tags)

        return sensitive_tags

    def _generate_event_id(self) -> str:
        """生成事件ID"""
        timestamp = datetime.now().isoformat()
        content = f"{self.session_id}_{timestamp}_{len(self.events)}"
        return hashlib.md5(content.encode()).hexdigest()[:16]  # nosec B324

    async def _trigger_event_handlers(self, event_type: str, event: DataEvent) -> None:
        """触发事件处理器"""
        handlers = self.event_handlers.get(event_type, [])
        for handler in handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(event)
                else:
                    handler(event)
            except Exception as e:
                logger.error(f"事件处理器执行失败: {e}")

    def _update_stats(self, event: DataEvent) -> None:
        """更新统计信息"""
        self.stats["total_events"] += 1
        self.stats["events_by_type"][event.event_type.value] += 1
        self.stats["events_by_risk"][event.risk_level.value] += 1
        self.stats["last_event_time"] = event.timestamp

        # 清理过期事件
        self._cleanup_old_events()

    def _cleanup_old_events(self) -> None:
        """清理过期事件"""
        if len(self.events) <= self.max_events:
            return

        # 按时间排序并保留最新的事件
        self.events.sort(key=lambda e: e.timestamp, reverse=True)
        removed_count = len(self.events) - self.max_events
        self.events = self.events[: self.max_events]

        # 同步清理分类事件
        self._sync_categorized_events()

        logger.debug(f"清理了 {removed_count} 个过期事件")

    def _sync_categorized_events(self) -> None:
        """同步分类事件列表"""
        valid_event_ids = {event.event_id for event in self.events}

        self.api_calls = [e for e in self.api_calls if e.event_id in valid_event_ids]
        self.network_events = [e for e in self.network_events if e.event_id in valid_event_ids]
        self.crypto_events = [e for e in self.crypto_events if e.event_id in valid_event_ids]
        self.file_events = [e for e in self.file_events if e.event_id in valid_event_ids]
        self.memory_events = [e for e in self.memory_events if e.event_id in valid_event_ids]

    def register_event_handler(self, event_type: str, handler: Callable) -> None:
        """注册事件处理器"""
        self.event_handlers[event_type].append(handler)

    def get_events_by_type(self, event_type: DataEventType) -> List[DataEvent]:
        """按类型获取事件"""
        return [event for event in self.events if event.event_type == event_type]

    def get_events_by_risk(self, risk_level: RiskLevel) -> List[DataEvent]:
        """按风险等级获取事件"""
        return [event for event in self.events if event.risk_level == risk_level]

    def get_events_summary(self) -> Dict[str, Any]:
        """获取事件摘要"""
        high_risk_events = len(self.get_events_by_risk(RiskLevel.HIGH))
        critical_events = len(self.get_events_by_risk(RiskLevel.CRITICAL))

        return {
            "session_id": self.session_id,
            "total_events": len(self.events),
            "high_risk_events": high_risk_events,
            "critical_events": critical_events,
            "api_calls": len(self.api_calls),
            "network_requests": len(self.network_events),
            "crypto_operations": len(self.crypto_events),
            "file_operations": len(self.file_events),
            "memory_operations": len(self.memory_events),
            "top_apis": dict(self.api_frequency.most_common(10)),
            "top_domains": dict(self.network_domains.most_common(5)),
            "crypto_algorithms": dict(self.crypto_algorithms),
            "collection_duration": (datetime.now() - self.stats["start_time"]).total_seconds(),
            "events_per_minute": self._calculate_events_per_minute(),
        }

    def _calculate_events_per_minute(self) -> float:
        """计算每分钟事件数"""
        duration = (datetime.now() - self.stats["start_time"]).total_seconds()
        if duration == 0:
            return 0.0
        return (len(self.events) / duration) * 60

    def export_events(self, format_type: str = "json") -> str:
        """导出事件数据"""
        if format_type == "json":
            export_data = {
                "metadata": {
                    "session_id": self.session_id,
                    "export_time": datetime.now().isoformat(),
                    "total_events": len(self.events),
                },
                "summary": self.get_events_summary(),
                "events": [
                    {
                        "event_id": event.event_id,
                        "event_type": event.event_type.value,
                        "timestamp": event.timestamp.isoformat(),
                        "risk_level": event.risk_level.value,
                        "tags": list(event.tags),
                        "processed_data": event.processed_data,
                        "raw_data": event.raw_data,
                    }
                    for event in self.events
                ],
            }
            return json.dumps(export_data, indent=2, default=str)
        raise ValueError(f"不支持的导出格式: {format_type}")

    def get_collector_stats(self) -> Dict[str, Any]:
        """获取收集器统计信息"""
        return {
            "session_id": self.session_id,
            "stats": self.stats.copy(),
            "memory_usage": {
                "total_events": len(self.events),
                "api_calls": len(self.api_calls),
                "network_events": len(self.network_events),
                "crypto_events": len(self.crypto_events),
                "file_events": len(self.file_events),
                "memory_events": len(self.memory_events),
            },
            "config": self.config,
        }
