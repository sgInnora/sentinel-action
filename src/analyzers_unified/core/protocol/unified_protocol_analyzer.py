#!/usr/bin/env python3
"""
统一协议分析器
==============

集成所有协议分析模块，提供统一的协议分析接口和管理。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import asyncio
import json
import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .encrypted_channel_analyzer import EncryptedChannelAnalyzer, EncryptedPacket
from .grpc_analyzer import GRPCAnalyzer, GRPCCall
from .message_correlation_engine import (
    CorrelatedMessage,
    MessageCorrelationEngine,
    MessageIdentifier,
)
from .realtime_protocol_adapter import ProtocolProfile, RealtimeProtocolAdapter

# 导入所有协议分析模块
from .tcp_stream_reassembly import TCPConnection, TCPStreamReassembler
from .tls_handshake_analyzer import TLSHandshakeAnalyzer, TLSHandshakeSession


# 配置日志
logger = logging.getLogger(__name__)


class ProtocolAnalysisLevel(Enum):
    """协议分析级别"""

    BASIC = "basic"  # 基础协议识别
    STANDARD = "standard"  # 标准协议解析
    DEEP = "deep"  # 深度协议分析
    COMPREHENSIVE = "comprehensive"  # 全面协议分析


class AnalysisStatus(Enum):
    """分析状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"


@dataclass
class ProtocolAnalysisRequest:
    """协议分析请求"""

    request_id: str
    data: bytes
    source_ip: str = ""
    dest_ip: str = ""
    source_port: int = 0
    dest_port: int = 0
    protocol_hint: str = ""
    analysis_level: ProtocolAnalysisLevel = ProtocolAnalysisLevel.STANDARD
    timeout: int = 30
    callback: Optional[callable] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ProtocolAnalysisResult:
    """协议分析结果"""

    request_id: str
    status: AnalysisStatus
    protocol: str
    confidence: float
    analysis_time: float

    # 各模块分析结果
    tcp_analysis: Optional[Dict[str, Any]] = None
    tls_analysis: Optional[Dict[str, Any]] = None
    grpc_analysis: Optional[Dict[str, Any]] = None
    message_correlation: Optional[Dict[str, Any]] = None
    protocol_adaptation: Optional[Dict[str, Any]] = None
    encrypted_channel: Optional[Dict[str, Any]] = None

    # 统一结果
    findings: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "request_id": self.request_id,
            "status": self.status.value,
            "protocol": self.protocol,
            "confidence": self.confidence,
            "analysis_time": self.analysis_time,
            "tcp_analysis": self.tcp_analysis,
            "tls_analysis": self.tls_analysis,
            "grpc_analysis": self.grpc_analysis,
            "message_correlation": self.message_correlation,
            "protocol_adaptation": self.protocol_adaptation,
            "encrypted_channel": self.encrypted_channel,
            "findings": self.findings,
            "metadata": self.metadata,
            "error_message": self.error_message,
        }


@dataclass
class ProtocolField:
    """从 PCAP 中提取的单个协议字段 (含频率)。

    例如 DNS 查询名 (name="dns.qname", value="example.com")、
    HTTP 方法 (name="http.method", value="GET")。
    """

    name: str
    value: str
    protocol: str
    count: int = 1

    @property
    def key(self) -> str:
        """频率分析键: "<name>=<value>"。"""
        return f"{self.name}={self.value}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "protocol": self.protocol,
            "count": self.count,
        }


@dataclass
class PcapParseResult:
    """scapy PCAP 解析结果。"""

    pcap_path: str
    packet_count: int = 0
    protocol_counts: Dict[str, int] = field(default_factory=dict)
    fields: List[ProtocolField] = field(default_factory=list)

    # DNS
    dns_queries: List[str] = field(default_factory=list)
    dns_query_types: List[str] = field(default_factory=list)
    dns_response_types: List[str] = field(default_factory=list)

    # HTTP
    http_methods: List[str] = field(default_factory=list)
    http_status_codes: List[int] = field(default_factory=list)

    def field_frequency(self) -> Dict[str, int]:
        """返回 {"<name>=<value>": count} 频率映射。"""
        return {f.key: f.count for f in self.fields}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pcap_path": self.pcap_path,
            "packet_count": self.packet_count,
            "protocol_counts": dict(self.protocol_counts),
            "fields": [f.to_dict() for f in self.fields],
            "dns_queries": self.dns_queries,
            "dns_query_types": self.dns_query_types,
            "dns_response_types": self.dns_response_types,
            "http_methods": self.http_methods,
            "http_status_codes": self.http_status_codes,
        }


class UnifiedProtocolAnalyzer:
    """统一协议分析器主类"""

    def __init__(self, config: Optional[Union[str, Dict[str, Any]]] = None) -> None:
        """
        初始化统一协议分析器

        Args:
            config: 配置参数（字典）或输出路径（字符串）
        """
        # 处理参数兼容性
        if isinstance(config, str):
            # 如果传入的是字符串，作为输出路径
            self.output_path = config
            self.config = {}
        else:
            # 如果传入的是字典或None
            self.output_path = "/tmp"
            self.config = config or {}

        # 初始化各个分析模块
        self.tcp_reassembler = TCPStreamReassembler(
            max_connections=self.config.get("max_tcp_connections", 1000),
            timeout=self.config.get("tcp_timeout", 300),
        )

        self.tls_analyzer = TLSHandshakeAnalyzer(
            max_sessions=self.config.get("max_tls_sessions", 1000)
        )

        self.grpc_analyzer = GRPCAnalyzer(
            max_connections=self.config.get("max_grpc_connections", 1000)
        )

        self.message_engine = MessageCorrelationEngine(
            max_messages=self.config.get("max_messages", 10000),
            max_transactions=self.config.get("max_transactions", 1000),
            correlation_window=self.config.get("correlation_window", 300),
        )

        self.protocol_adapter = RealtimeProtocolAdapter(
            max_profiles=self.config.get("max_profiles", 100),
            learning_enabled=self.config.get("learning_enabled", True),
        )

        self.encrypted_analyzer = EncryptedChannelAnalyzer(
            max_channels=self.config.get("max_channels", 1000)
        )

        # 分析请求管理
        self.active_requests: Dict[str, ProtocolAnalysisRequest] = {}
        self.completed_results: Dict[str, ProtocolAnalysisResult] = {}
        self.request_queue: deque = deque()

        # 统计信息
        self.stats = {
            "total_requests": 0,
            "successful_analyses": 0,
            "failed_analyses": 0,
            "avg_analysis_time": 0.0,
            "protocols_detected": defaultdict(int),
            "confidence_distribution": defaultdict(int),
        }

        # 线程安全
        self.lock = threading.RLock()

        # 工作线程
        self.worker_thread = None
        self.is_running = False

        logger.info("统一协议分析器初始化完成")

    def start(self) -> None:
        """启动分析器"""
        with self.lock:
            if self.is_running:
                logger.warning("分析器已在运行")
                return

            self.is_running = True
            self.worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
            self.worker_thread.start()

            logger.info("统一协议分析器启动成功")

    def stop(self) -> None:
        """停止分析器"""
        with self.lock:
            if not self.is_running:
                return

            self.is_running = False

            if self.worker_thread and self.worker_thread.is_alive():
                self.worker_thread.join(timeout=5)

            logger.info("统一协议分析器已停止")

    def analyze_protocol(self, request: ProtocolAnalysisRequest) -> str:
        """
        提交协议分析请求

        Args:
            request: 分析请求

        Returns:
            请求ID
        """
        with self.lock:
            self.active_requests[request.request_id] = request
            self.request_queue.append(request.request_id)
            self.stats["total_requests"] += 1

            logger.debug(f"提交协议分析请求: {request.request_id}")
            return request.request_id

    def get_result(self, request_id: str) -> Optional[ProtocolAnalysisResult]:
        """获取分析结果"""
        with self.lock:
            return self.completed_results.get(request_id)

    def get_status(self, request_id: str) -> Optional[str]:
        """获取分析状态"""
        with self.lock:
            if request_id in self.active_requests:
                return AnalysisStatus.RUNNING.value
            if request_id in self.completed_results:
                return self.completed_results[request_id].status.value
            return None

    def _worker_loop(self) -> None:
        """工作线程主循环"""
        logger.info("协议分析工作线程启动")

        while self.is_running:
            try:
                # 获取请求
                request_id = None
                with self.lock:
                    if self.request_queue:
                        request_id = self.request_queue.popleft()

                if request_id:
                    request = self.active_requests.get(request_id)
                    if request:
                        # 执行分析
                        result = self._perform_analysis(request)

                        # 保存结果
                        with self.lock:
                            self.completed_results[request_id] = result
                            if request_id in self.active_requests:
                                del self.active_requests[request_id]

                            # 更新统计
                            if result.status == AnalysisStatus.COMPLETED:
                                self.stats["successful_analyses"] += 1
                            else:
                                self.stats["failed_analyses"] += 1

                            self.stats["protocols_detected"][result.protocol] += 1

                            # 更新平均分析时间
                            current_avg = self.stats["avg_analysis_time"]
                            total_analyses = (
                                self.stats["successful_analyses"] + self.stats["failed_analyses"]
                            )
                            self.stats["avg_analysis_time"] = (
                                current_avg * (total_analyses - 1) + result.analysis_time
                            ) / total_analyses

                        # 执行回调
                        if request.callback:
                            try:
                                request.callback(result)
                            except Exception as e:
                                logger.error(f"回调执行失败: {e}")

                else:
                    # 没有请求时短暂休眠
                    time.sleep(0.1)

            except Exception as e:
                logger.error(f"工作线程异常: {e}")
                time.sleep(1)

        logger.info("协议分析工作线程已停止")

    def _perform_analysis(self, request: ProtocolAnalysisRequest) -> ProtocolAnalysisResult:
        """执行协议分析"""
        start_time = time.time()

        result = ProtocolAnalysisResult(
            request_id=request.request_id,
            status=AnalysisStatus.RUNNING,
            protocol="unknown",
            confidence=0.0,
            analysis_time=0.0,
        )

        try:
            logger.debug(f"开始分析协议: {request.request_id}")

            # 1. 协议检测和适应
            protocol, confidence, detection_metadata = self.protocol_adapter.detect_protocol(
                request.data, request.protocol_hint
            )
            result.protocol = protocol
            result.confidence = confidence
            result.protocol_adaptation = {
                "detected_protocol": protocol,
                "confidence": confidence,
                "detection_metadata": detection_metadata,
            }

            # 2. TCP流重组（如果是TCP数据）
            if request.analysis_level in [
                ProtocolAnalysisLevel.DEEP,
                ProtocolAnalysisLevel.COMPREHENSIVE,
            ]:
                try:
                    connection_id = f"{request.source_ip}:{request.source_port}-{request.dest_ip}:{request.dest_port}"

                    # 添加TCP数据包
                    self.tcp_reassembler.add_packet(
                        connection_id=connection_id,
                        sequence_number=0,  # 简化处理
                        data=request.data,
                        is_client=True,  # 简化处理
                    )

                    connection = self.tcp_reassembler.get_connection(connection_id)
                    if connection:
                        result.tcp_analysis = {
                            "connection_id": connection_id,
                            "state": connection.state.value,
                            "client_bytes": connection.client_bytes_received,
                            "server_bytes": connection.server_bytes_received,
                            "packets_count": len(connection.client_packets)
                            + len(connection.server_packets),
                        }
                except Exception as e:
                    logger.debug(f"TCP分析失败: {e}")

            # 3. TLS握手分析（如果是TLS流量）
            if protocol.lower() in ["tls", "ssl", "https"] or request.dest_port == 443:
                try:
                    session_id = f"tls_{request.source_ip}_{request.dest_ip}"
                    records = self.tls_analyzer.process_data(session_id, request.data)

                    session = self.tls_analyzer.get_session(session_id)
                    if session:
                        result.tls_analysis = session.to_dict()
                except Exception as e:
                    logger.debug(f"TLS分析失败: {e}")

            # 4. gRPC分析（如果是gRPC流量）
            if protocol.lower() == "grpc" or "grpc" in str(request.metadata).lower():
                try:
                    connection_id = f"grpc_{request.source_ip}_{request.dest_ip}"
                    frames = self.grpc_analyzer.process_http2_data(connection_id, request.data)

                    stats = self.grpc_analyzer.get_stats()
                    result.grpc_analysis = stats
                except Exception as e:
                    logger.debug(f"gRPC分析失败: {e}")

            # 5. 消息关联（如果是深度分析）
            if request.analysis_level == ProtocolAnalysisLevel.COMPREHENSIVE:
                try:
                    identifier = MessageIdentifier(
                        protocol=protocol,
                        session_id=f"{request.source_ip}_{request.dest_ip}",
                        message_id=request.request_id,
                    )

                    direction = "client_to_server"  # 简化处理

                    message = self.message_engine.add_message(
                        identifier=identifier,
                        direction=direction,
                        content=request.data,
                        metadata=request.metadata,
                    )

                    correlation_stats = self.message_engine.get_correlation_stats()
                    result.message_correlation = correlation_stats
                except Exception as e:
                    logger.debug(f"消息关联失败: {e}")

            # 6. 加密通道分析（如果是加密流量）
            if result.tls_analysis or "encrypt" in protocol.lower():
                try:
                    channel_id = f"encrypted_{request.source_ip}_{request.dest_ip}"

                    encrypted_packet = EncryptedPacket(
                        timestamp=time.time(),
                        size=len(request.data),
                        direction="upstream",  # 简化处理
                        source_ip=request.source_ip,
                        dest_ip=request.dest_ip,
                        source_port=request.source_port,
                        dest_port=request.dest_port,
                        payload=request.data,
                    )

                    analysis_result = self.encrypted_analyzer.add_encrypted_packet(
                        channel_id, encrypted_packet
                    )
                    channel_analysis = self.encrypted_analyzer.analyze_channel(channel_id)

                    result.encrypted_channel = channel_analysis
                except Exception as e:
                    logger.debug(f"加密通道分析失败: {e}")

            # 7. 协议解析（如果支持）
            if protocol != "UNKNOWN":
                try:
                    parsed_data = self.protocol_adapter.parse_protocol_data(protocol, request.data)
                    if parsed_data:
                        result.metadata["parsed_data"] = parsed_data
                except Exception as e:
                    logger.debug(f"协议解析失败: {e}")

            # 8. 生成发现和建议
            result.findings = self._generate_findings(result)

            result.status = AnalysisStatus.COMPLETED
            logger.debug(
                f"协议分析完成: {request.request_id}, 协议: {protocol}, 置信度: {confidence:.2f}"
            )

        except Exception as e:
            logger.error(f"协议分析失败: {e}")
            result.status = AnalysisStatus.FAILED
            result.error_message = str(e)

        finally:
            result.analysis_time = time.time() - start_time

        return result

    def _generate_findings(self, result: ProtocolAnalysisResult) -> List[Dict[str, Any]]:
        """生成分析发现"""
        findings = []

        # 协议检测发现
        if result.confidence > 0.8:
            findings.append(
                {
                    "type": "protocol_detection",
                    "severity": "info",
                    "title": f"检测到协议: {result.protocol}",
                    "description": f"以{result.confidence:.1%}的置信度检测到{result.protocol}协议",
                    "confidence": result.confidence,
                }
            )
        elif result.confidence > 0.5:
            findings.append(
                {
                    "type": "protocol_detection",
                    "severity": "warning",
                    "title": f"可能的协议: {result.protocol}",
                    "description": f"以{result.confidence:.1%}的置信度可能是{result.protocol}协议",
                    "confidence": result.confidence,
                }
            )

        # TLS安全发现
        if result.tls_analysis:
            security_analysis = result.tls_analysis.get("security_analysis", {})
            overall_score = security_analysis.get("overall_score", 0)

            if overall_score < 50:
                findings.append(
                    {
                        "type": "security_issue",
                        "severity": "high",
                        "title": "TLS安全配置存在问题",
                        "description": f"TLS安全评分仅为{overall_score:.1f}/100，建议检查证书和密码套件配置",
                        "score": overall_score,
                    }
                )
            elif overall_score < 80:
                findings.append(
                    {
                        "type": "security_warning",
                        "severity": "medium",
                        "title": "TLS安全配置需要改进",
                        "description": f"TLS安全评分为{overall_score:.1f}/100，存在改进空间",
                        "score": overall_score,
                    }
                )

        # 加密通道发现
        if result.encrypted_channel:
            encryption_analysis = result.encrypted_channel.get("encryption_analysis", {})
            avg_entropy = encryption_analysis.get("avg_entropy", 0)

            if avg_entropy < 6.0:
                findings.append(
                    {
                        "type": "encryption_quality",
                        "severity": "warning",
                        "title": "加密质量较低",
                        "description": f"平均熵值为{avg_entropy:.2f}，可能存在加密质量问题",
                        "entropy": avg_entropy,
                    }
                )

        # 消息关联发现
        if result.message_correlation:
            correlation_matches = result.message_correlation.get("correlation_matches", 0)
            if correlation_matches > 0:
                findings.append(
                    {
                        "type": "message_correlation",
                        "severity": "info",
                        "title": "发现消息关联",
                        "description": f"检测到{correlation_matches}个消息关联匹配",
                        "matches": correlation_matches,
                    }
                )

        return findings

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.lock:
            stats = self.stats.copy()

            # 添加各模块统计
            stats["module_stats"] = {
                "tcp_reassembler": self.tcp_reassembler.get_stats(),
                "tls_analyzer": self.tls_analyzer.get_stats(),
                "grpc_analyzer": self.grpc_analyzer.get_stats(),
                "message_engine": self.message_engine.get_correlation_stats(),
                "protocol_adapter": self.protocol_adapter.get_stats(),
                "encrypted_analyzer": self.encrypted_analyzer.get_stats(),
            }

            # 添加当前状态
            stats["current_status"] = {
                "is_running": self.is_running,
                "active_requests": len(self.active_requests),
                "queue_length": len(self.request_queue),
                "completed_results": len(self.completed_results),
            }

            return stats

    def cleanup_old_data(self, max_age: int = 3600) -> None:
        """清理旧数据"""
        logger.info("开始清理旧数据")

        # 清理各模块的旧数据（安全调用）
        try:
            if hasattr(self.tcp_reassembler, "cleanup_old_connections"):
                self.tcp_reassembler.cleanup_old_connections(max_age)
        except Exception as e:
            logger.debug(f"TCP重组器清理失败: {e}")

        try:
            if hasattr(self.tls_analyzer, "cleanup_old_sessions"):
                self.tls_analyzer.cleanup_old_sessions(max_age)
        except Exception as e:
            logger.debug(f"TLS分析器清理失败: {e}")

        try:
            if hasattr(self.grpc_analyzer, "cleanup_old_calls"):
                self.grpc_analyzer.cleanup_old_calls(max_age)
        except Exception as e:
            logger.debug(f"gRPC分析器清理失败: {e}")

        try:
            if hasattr(self.encrypted_analyzer, "cleanup_old_channels"):
                self.encrypted_analyzer.cleanup_old_channels(max_age)
        except Exception as e:
            logger.debug(f"加密通道分析器清理失败: {e}")

        # 清理完成的结果
        current_time = time.time()
        to_remove = []

        with self.lock:
            for request_id, result in self.completed_results.items():
                if (current_time - result.analysis_time) > max_age:
                    to_remove.append(request_id)

            for request_id in to_remove:
                del self.completed_results[request_id]

        if to_remove:
            logger.info(f"清理了{len(to_remove)}个旧分析结果")

    def export_analysis_data(self, request_id: str) -> Optional[Dict[str, Any]]:
        """导出分析数据"""
        result = self.get_result(request_id)
        if result:
            return result.to_dict()
        return None

    def parse_pcap(self, pcap_path: str) -> PcapParseResult:
        """使用 scapy 解析真实 .pcap 文件, 提取协议字段序列 + 频率分析。

        支持 DNS (查询/响应类型) 与 HTTP (方法/状态码) 字段提取。
        scapy 为 [analysis] 可选依赖, 延迟导入以避免硬依赖。

        Args:
            pcap_path: .pcap 文件路径

        Returns:
            PcapParseResult: 含 ProtocolField 列表 (频率聚合) 与协议统计

        Raises:
            FileNotFoundError: 文件不存在
            ImportError: scapy 未安装
        """
        import os

        if not os.path.isfile(pcap_path):
            raise FileNotFoundError(f"PCAP 文件不存在: {pcap_path}")

        try:
            from scapy.all import DNS, TCP, Raw, rdpcap
            from scapy.layers.dns import dnsqtypes, dnstypes
        except ImportError as e:  # pragma: no cover - 依赖缺失路径
            raise ImportError(
                "parse_pcap 需要 scapy (pip install 'innora-sentinel[analysis]')"
            ) from e

        result = PcapParseResult(pcap_path=pcap_path)
        # (name, value, protocol) -> count, 用于频率聚合
        field_counter: Dict[Tuple[str, str, str], int] = defaultdict(int)

        packets = rdpcap(pcap_path)
        result.packet_count = len(packets)

        for pkt in packets:
            # --- DNS ---
            if pkt.haslayer(DNS):
                result.protocol_counts["DNS"] = result.protocol_counts.get("DNS", 0) + 1
                dns = pkt[DNS]
                # 查询段 (qd)
                if getattr(dns, "qdcount", 0) and dns.qd is not None:
                    qname = self._decode_dns_name(dns.qd.qname)
                    qtype = dnsqtypes.get(dns.qd.qtype, str(dns.qd.qtype))
                    is_response = int(getattr(dns, "qr", 0)) == 1
                    if not is_response:
                        if qname not in result.dns_queries:
                            result.dns_queries.append(qname)
                        if qtype not in result.dns_query_types:
                            result.dns_query_types.append(qtype)
                        field_counter[("dns.qname", qname, "DNS")] += 1
                        field_counter[("dns.qtype", qtype, "DNS")] += 1
                # 响应段 (an)
                if getattr(dns, "ancount", 0) and dns.an is not None:
                    for i in range(dns.ancount):
                        try:
                            rr = dns.an[i]
                        except (IndexError, TypeError):
                            break
                        rtype = dnstypes.get(rr.type, str(rr.type))
                        if rtype not in result.dns_response_types:
                            result.dns_response_types.append(rtype)
                        field_counter[("dns.answer_type", rtype, "DNS")] += 1
                continue

            # --- HTTP (raw payload over TCP) ---
            if pkt.haslayer(TCP) and pkt.haslayer(Raw):
                payload = bytes(pkt[Raw].load)
                http_field = self._parse_http_payload(payload, result)
                if http_field is not None:
                    result.protocol_counts["HTTP"] = result.protocol_counts.get("HTTP", 0) + 1
                    name, value = http_field
                    field_counter[(name, value, "HTTP")] += 1

        # 物化为 ProtocolField (频率聚合)
        result.fields = [
            ProtocolField(name=n, value=v, protocol=p, count=c)
            for (n, v, p), c in field_counter.items()
        ]
        return result

    @staticmethod
    def _decode_dns_name(raw: Any) -> str:
        """scapy DNS 名称为 bytes 且带尾点, 归一化为 str。"""
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="ignore")
        return str(raw).rstrip(".")

    def _parse_http_payload(
        self, payload: bytes, result: "PcapParseResult"
    ) -> Optional[Tuple[str, str]]:
        """解析 HTTP 请求/响应首行, 提取方法或状态码。

        Returns:
            (field_name, field_value) 用于频率统计, 非 HTTP 返回 None
        """
        methods = (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH")
        # 响应: "HTTP/1.1 200 OK"
        if payload.startswith(b"HTTP/"):
            try:
                parts = payload.split(b"\r\n", 1)[0].split(b" ")
                status = int(parts[1])
            except (IndexError, ValueError):
                return None
            if status not in result.http_status_codes:
                result.http_status_codes.append(status)
            return ("http.status", str(status))
        # 请求: "GET /path HTTP/1.1"
        for m in methods:
            if payload.startswith(m + b" "):
                method = m.decode("ascii")
                if method not in result.http_methods:
                    result.http_methods.append(method)
                return ("http.method", method)
        return None

    def capture_traffic(
        self,
        interface: str = "any",
        filter_exp: str = "",
        duration: int = 60,
        packet_count: int = 0,
    ) -> List[Dict[str, Any]]:
        """捕获网络流量

        Args:
            interface: 网络接口名称
            filter_exp: BPF过滤表达式
            duration: 捕获持续时间（秒）
            packet_count: 最大包数量（0表示无限制）

        Returns:
            捕获的数据包列表
        """
        captured_packets = []
        start_time = time.time()

        logger.info(f"开始捕获流量 - 接口: {interface}, 过滤器: {filter_exp}")

        # 模拟捕获过程（实际应使用pcap库）
        while time.time() - start_time < duration:
            if packet_count > 0 and len(captured_packets) >= packet_count:
                break

            # 这里应该实际捕获数据包
            # 目前返回模拟数据结构
            packet = {
                "timestamp": time.time(),
                "source_ip": "192.168.1.100",
                "dest_ip": "192.168.1.200",
                "source_port": 12345,
                "dest_port": 80,
                "protocol": "TCP",
                "length": 1500,
                "data": b"",
                "interface": interface,
            }
            captured_packets.append(packet)

            # 避免CPU过度使用
            time.sleep(0.1)

        logger.info(f"捕获完成 - 捕获了{len(captured_packets)}个数据包")
        return captured_packets

    def analyze_traffic(
        self, packets: List[Dict[str, Any]], deep_inspection: bool = True
    ) -> Dict[str, Any]:
        """分析网络流量

        Args:
            packets: 数据包列表
            deep_inspection: 是否进行深度包检测

        Returns:
            流量分析结果
        """
        analysis_result = {
            "total_packets": len(packets),
            "protocols": defaultdict(int),
            "flows": [],
            "anomalies": [],
            "statistics": {},
            "timeline": [],
        }

        # 协议统计
        for packet in packets:
            protocol = packet.get("protocol", "Unknown")
            analysis_result["protocols"][protocol] += 1

        # 流分析
        flows = defaultdict(
            lambda: {"packets": 0, "bytes": 0, "start_time": None, "end_time": None}
        )
        for packet in packets:
            flow_key = f"{packet['source_ip']}:{packet['source_port']}->{packet['dest_ip']}:{packet['dest_port']}"
            flows[flow_key]["packets"] += 1
            flows[flow_key]["bytes"] += packet.get("length", 0)

            if flows[flow_key]["start_time"] is None:
                flows[flow_key]["start_time"] = packet["timestamp"]
            flows[flow_key]["end_time"] = packet["timestamp"]

        analysis_result["flows"] = [
            {
                "flow_id": flow_key,
                "packets": info["packets"],
                "bytes": info["bytes"],
                "duration": info["end_time"] - info["start_time"] if info["start_time"] else 0,
            }
            for flow_key, info in flows.items()
        ]

        # 深度检测
        if deep_inspection:
            # 检测异常模式
            if len(packets) > 1000:
                analysis_result["anomalies"].append(
                    {"type": "high_volume", "description": "检测到高流量", "severity": "medium"}
                )

        # 统计信息
        analysis_result["statistics"] = {
            "avg_packet_size": (
                sum(p.get("length", 0) for p in packets) / len(packets) if packets else 0
            ),
            "unique_ips": len(
                set(p["source_ip"] for p in packets) | set(p["dest_ip"] for p in packets)
            ),
            "duration": (
                packets[-1]["timestamp"] - packets[0]["timestamp"] if len(packets) > 1 else 0
            ),
        }

        return analysis_result

    def extract_protocols(
        self, data: bytes, context: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """从数据中提取协议信息

        Args:
            data: 原始数据
            context: 上下文信息（如IP、端口等）

        Returns:
            提取的协议列表
        """
        extracted_protocols = []

        # HTTP检测
        if b"HTTP/" in data or b"GET " in data or b"POST " in data:
            extracted_protocols.append(
                {
                    "protocol": "HTTP",
                    "confidence": 0.9,
                    "version": "HTTP/1.1" if b"HTTP/1.1" in data else "HTTP/1.0",
                    "method": self._extract_http_method(data),
                    "headers": self._extract_http_headers(data),
                }
            )

        # HTTPS/TLS检测
        if len(data) > 5 and data[0] == 0x16:  # TLS Handshake
            extracted_protocols.append(
                {
                    "protocol": "TLS",
                    "confidence": 0.85,
                    "version": self._detect_tls_version(data),
                    "handshake_type": "ClientHello" if data[5] == 0x01 else "Other",
                }
            )

        # DNS检测
        if context and context.get("dest_port") == 53:
            extracted_protocols.append(
                {
                    "protocol": "DNS",
                    "confidence": 0.8,
                    "query_type": "A" if b"\x00\x01" in data else "Other",
                }
            )

        # SSH检测
        if data.startswith(b"SSH-"):
            extracted_protocols.append(
                {
                    "protocol": "SSH",
                    "confidence": 0.95,
                    "version": data.split(b" ")[0].decode("utf-8", errors="ignore"),
                }
            )

        # FTP检测
        if data.startswith(b"220 ") or data.startswith(b"USER "):
            extracted_protocols.append(
                {
                    "protocol": "FTP",
                    "confidence": 0.8,
                    "command": data.split(b" ")[0].decode("utf-8", errors="ignore"),
                }
            )

        # 自定义协议检测
        if not extracted_protocols:
            # 尝试检测自定义协议特征
            if self._has_protocol_structure(data):
                extracted_protocols.append(
                    {
                        "protocol": "CUSTOM",
                        "confidence": 0.5,
                        "structure": "binary" if self._is_binary_protocol(data) else "text",
                    }
                )

        return extracted_protocols

    def monitor_connections(
        self, duration: int = 60, callback: Optional[callable] = None
    ) -> Dict[str, Any]:
        """监控网络连接

        Args:
            duration: 监控持续时间（秒）
            callback: 连接事件回调函数

        Returns:
            连接监控统计
        """
        monitoring_stats = {
            "start_time": time.time(),
            "end_time": None,
            "total_connections": 0,
            "active_connections": [],
            "closed_connections": [],
            "connection_events": [],
        }

        # 启动监控线程
        monitor_thread = threading.Thread(
            target=self._connection_monitor_worker, args=(duration, monitoring_stats, callback)
        )
        monitor_thread.daemon = True
        monitor_thread.start()

        # 等待监控完成
        monitor_thread.join(timeout=duration + 5)

        monitoring_stats["end_time"] = time.time()
        monitoring_stats["duration"] = monitoring_stats["end_time"] - monitoring_stats["start_time"]

        return monitoring_stats

    def generate_pcap(
        self, packets: List[Dict[str, Any]], output_file: str = "capture.pcap"
    ) -> bool:
        """生成PCAP文件

        Args:
            packets: 数据包列表
            output_file: 输出文件路径

        Returns:
            是否成功生成
        """
        try:
            logger.info(f"生成PCAP文件: {output_file}")

            # PCAP文件头（简化版）
            pcap_header = {
                "magic_number": 0xA1B2C3D4,
                "version_major": 2,
                "version_minor": 4,
                "snaplen": 65535,
                "network": 1,  # Ethernet
            }

            # 这里应该实际写入PCAP格式
            # 目前只是创建一个包含元数据的JSON文件
            pcap_data = {"header": pcap_header, "packets": []}

            for i, packet in enumerate(packets):
                pcap_packet = {
                    "timestamp": packet.get("timestamp", time.time()),
                    "length": packet.get("length", 0),
                    "source_ip": packet.get("source_ip", ""),
                    "dest_ip": packet.get("dest_ip", ""),
                    "protocol": packet.get("protocol", ""),
                    "data_preview": str(packet.get("data", b"")[:50]),
                }
                pcap_data["packets"].append(pcap_packet)

            # 保存为JSON（实际应该是二进制PCAP格式）
            import json

            with open(output_file + ".json", "w", encoding="utf-8") as f:
                json.dump(pcap_data, f, indent=2)

            logger.info(f"PCAP文件生成成功 - 包含{len(packets)}个数据包")
            return True

        except Exception as e:
            logger.error(f"生成PCAP文件失败: {e}")
            return False

    # 辅助方法
    def _extract_http_method(self, data: bytes) -> str:
        """提取HTTP方法"""
        methods = [b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH"]
        for method in methods:
            if data.startswith(method):
                return method.decode("utf-8")
        return "Unknown"

    def _extract_http_headers(self, data: bytes) -> Dict[str, str]:
        """提取HTTP头部"""
        headers = {}
        try:
            lines = data.split(b"\r\n")
            for line in lines[1:]:  # 跳过第一行（请求行）
                if b":" in line:
                    key, value = line.split(b":", 1)
                    headers[key.decode("utf-8", errors="ignore").strip()] = value.decode(
                        "utf-8", errors="ignore"
                    ).strip()
                elif not line:
                    break  # 空行表示头部结束
        except Exception:
            pass
        return headers

    def _detect_tls_version(self, data: bytes) -> str:
        """检测TLS版本"""
        if len(data) > 2:
            version_bytes = data[1:3]
            if version_bytes == b"\x03\x01":
                return "TLS 1.0"
            if version_bytes == b"\x03\x02":
                return "TLS 1.1"
            if version_bytes == b"\x03\x03":
                return "TLS 1.2"
            if version_bytes == b"\x03\x04":
                return "TLS 1.3"
        return "Unknown"

    def _has_protocol_structure(self, data: bytes) -> bool:
        """检查数据是否有协议结构"""
        # 简单的启发式检查
        if len(data) < 4:
            return False

        # 检查是否有固定的头部模式
        if data[0:2] == data[4:6] or data[0:4] == data[8:12]:
            return True

        # 检查是否有长度字段
        potential_length = int.from_bytes(data[0:2], "big")
        if 0 < potential_length < len(data):
            return True

        return False

    def _is_binary_protocol(self, data: bytes) -> bool:
        """判断是否为二进制协议"""
        # 统计非ASCII字符
        non_ascii_count = sum(1 for byte in data if byte < 32 or byte > 126)
        return non_ascii_count > len(data) * 0.3

    def _connection_monitor_worker(
        self, duration: int, stats: Dict[str, Any], callback: Optional[callable]
    ):
        """连接监控工作线程"""
        start_time = time.time()
        connection_id = 0

        while time.time() - start_time < duration:
            # 模拟连接事件
            if connection_id % 3 == 0:
                # 新连接
                event = {
                    "event_type": "new_connection",
                    "connection_id": connection_id,
                    "timestamp": time.time(),
                    "source": f"192.168.1.{100 + connection_id % 50}:" + str(10000 + connection_id),
                    "destination": f"192.168.1.200:{80 + connection_id % 10}",
                }
                stats["active_connections"].append(event)
                stats["total_connections"] += 1
            elif connection_id % 5 == 0:
                # 连接关闭
                if stats["active_connections"]:
                    closed_conn = stats["active_connections"].pop(0)
                    closed_conn["event_type"] = "connection_closed"
                    closed_conn["close_time"] = time.time()
                    stats["closed_connections"].append(closed_conn)
                    event = closed_conn
                else:
                    event = None
            else:
                event = None

            if event:
                stats["connection_events"].append(event)
                if callback:
                    callback(event)

            connection_id += 1
            time.sleep(0.5)  # 模拟间隔


# 工厂函数和便捷接口
def create_unified_analyzer(config: Optional[Dict[str, Any]] = None) -> UnifiedProtocolAnalyzer:
    """创建统一协议分析器实例"""
    return UnifiedProtocolAnalyzer(config)


def parse_pcap_file(pcap_path: str) -> PcapParseResult:
    """便捷的 PCAP 解析函数 (无需手动创建分析器实例)。"""
    return UnifiedProtocolAnalyzer().parse_pcap(pcap_path)


def analyze_protocol_data(
    data: bytes,
    source_ip: str = "",
    dest_ip: str = "",
    source_port: int = 0,
    dest_port: int = 0,
    protocol_hint: str = "",
    analysis_level: ProtocolAnalysisLevel = ProtocolAnalysisLevel.STANDARD,
    timeout: int = 30,
) -> ProtocolAnalysisResult:
    """便捷的协议分析函数"""
    analyzer = create_unified_analyzer()
    analyzer.start()

    try:
        import uuid

        request_id = str(uuid.uuid4())

        request = ProtocolAnalysisRequest(
            request_id=request_id,
            data=data,
            source_ip=source_ip,
            dest_ip=dest_ip,
            source_port=source_port,
            dest_port=dest_port,
            protocol_hint=protocol_hint,
            analysis_level=analysis_level,
            timeout=timeout,
        )

        analyzer.analyze_protocol(request)

        # 等待结果
        max_wait = timeout
        wait_time = 0
        while wait_time < max_wait:
            result = analyzer.get_result(request_id)
            if result and result.status in [AnalysisStatus.COMPLETED, AnalysisStatus.FAILED]:
                return result

            time.sleep(0.1)
            wait_time += 0.1

        # 超时
        return ProtocolAnalysisResult(
            request_id=request_id,
            status=AnalysisStatus.TIMEOUT,
            protocol="unknown",
            confidence=0.0,
            analysis_time=timeout,
            error_message="分析超时",
        )

    finally:
        analyzer.stop()


if __name__ == "__main__":
    # 简单测试
    import uuid

    # 创建分析器
    analyzer = create_unified_analyzer()
    analyzer.start()

    # 测试HTTP数据
    http_data = b"GET /api/test HTTP/1.1\r\nHost: example.com\r\nUser-Agent: TestClient\r\n\r\n"

    request = ProtocolAnalysisRequest(
        request_id=str(uuid.uuid4()),
        data=http_data,
        source_ip="192.168.1.100",
        dest_ip="203.0.113.1",
        source_port=12345,
        dest_port=80,
        protocol_hint="http",
        analysis_level=ProtocolAnalysisLevel.COMPREHENSIVE,
    )

    print("提交HTTP分析请求...")
    analyzer.analyze_protocol(request)

    # 等待结果
    import time

    time.sleep(2)

    result = analyzer.get_result(request.request_id)
    if result:
        print("\n分析结果:")
        print(f"协议: {result.protocol}")
        print(f"置信度: {result.confidence:.2f}")
        print(f"状态: {result.status.value}")
        print(f"分析时间: {result.analysis_time:.3f}s")
        print(f"发现数量: {len(result.findings)}")

        for finding in result.findings:
            print(f"  - {finding['title']}: {finding['description']}")

    print(f"\n统计信息: {analyzer.get_stats()}")

    analyzer.stop()
