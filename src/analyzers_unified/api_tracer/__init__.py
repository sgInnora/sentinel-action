"""
API Call Chain Tracer - API调用链追踪引擎

此模块实现API调用链追踪功能，包括：
- HTTP/HTTPS请求识别
- WebSocket连接追踪
- 自定义协议识别
- 调用图生成
- 参数提取

技术选型：
- 静态分析：字符串锚点 + 网络模式匹配
- 动态验证：Frida Hook（按需）
- AI增强：协议识别（预留接口）

作者: Claude
版本: 0.3.7-beta
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Any, Optional


# Optional imports
try:
    from ..dynamic.frida_session_manager import FridaSessionManager
except ImportError:
    FridaSessionManager = None

logger = logging.getLogger("analyzers_unified.api_tracer")


# ==================== 枚举定义 ====================


class ProtocolType(Enum):
    """协议类型"""

    HTTP = auto()  # HTTP/HTTPS
    WEBSOCKET = auto()  # WebSocket
    TCP = auto()  # TCP直连
    UDP = auto()  # UDP Datagram
    CUSTOM_BINARY = auto()  # 自定义二进制
    GRPC = auto()  # gRPC
    WEBSERVICE = auto()  # SOAP/REST
    UNKNOWN = auto()


class HttpMethod(Enum):
    """HTTP方法"""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    UNKNOWN = "UNKNOWN"


# ==================== 数据类定义 ====================


@dataclass
class ApiEndpoint:
    """API端点"""

    url: str
    method: str = "GET"
    protocol: ProtocolType = ProtocolType.HTTP
    headers: dict[str, str] = field(default_factory=dict)
    parameters: list[str] = field(default_factory=list)
    body_pattern: str = ""
    confidence: float = 0.8
    source: str = ""  # "string_match", "code_analysis", "hook_trace"


@dataclass
class ApiCall:
    """API调用"""

    source_method: str
    target_endpoint: str
    protocol: ProtocolType
    parameters: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    response_pattern: str = ""
    is_crypto: bool = False  # 是否加密
    confidence: float = 0.7


@dataclass
class ApiCallChain:
    """API调用链"""

    entry_point: str
    calls: list[ApiCall] = field(default_factory=list)
    total_requests: int = 0
    encrypted_requests: int = 0
    description: str = ""


@dataclass
class ApiTracerResult:
    """API追踪结果"""

    binary_path: str
    endpoints: list[ApiEndpoint] = field(default_factory=list)
    call_chains: list[ApiCallChain] = field(default_factory=list)
    protocols: dict[str, int] = field(default_factory=dict)  # protocol -> count
    domains: list[str] = field(default_factory=list)
    suspicious_endpoints: list[dict[str, Any]] = field(default_factory=list)
    analysis_time: float = 0.0
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_path": self.binary_path,
            "endpoints_count": len(self.endpoints),
            "call_chains_count": len(self.call_chains),
            "protocols": self.protocols,
            "domains": self.domains[:20],  # 限制数量
            "suspicious_endpoints": self.suspicious_endpoints,
            "analysis_time": self.analysis_time,
            "confidence": self.confidence,
        }


# ==================== 模式定义 ====================


# HTTP URL模式
HTTP_URL_PATTERN = re.compile(
    r'https?://([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}(/[^<\s"]*)?', re.I
)

# WebSocket模式
WS_URL_PATTERN = re.compile(r'((?:wss?|ws)://)[^\s"<>]+', re.I)

# API路径模式
API_PATH_PATTERN = re.compile(r"(?:^|/)(api|v[0-9]+|rest|graphql|rpc|ws)/[a-zA-Z0-9_/.-]+", re.I)

# HTTP方法模式
HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]

# 请求头模式
HEADER_PATTERNS = {
    "content_type": re.compile(r"Content-Type[:\s]+([^\s\n]+)", re.I),
    "authorization": re.compile(r"(Authorization|Bearer|Token)[:\s]+([^\s\n]+)", re.I),
    "accept": re.compile(r"Accept[:\s]+([^\s\n]+)", re.I),
    "user_agent": re.compile(r"User-Agent[:\s]+([^\s\n]+)", re.I),
    "cookie": re.compile(r"Cookie[:\s]+([^\s\n]+)", re.I),
}

# 常见API域名关键词
API_DOMAIN_KEYWORDS = [
    "api",
    "rest",
    "graphql",
    "gateway",
    "service",
    "server",
    "auth",
    "login",
    "oauth",
    "token",
    "payment",
    "wallet",
    "cloud",
    "storage",
    "cdn",
    "analytics",
    "tracking",
]

# 可疑端点模式
SUSPICIOUS_PATTERNS = {
    "auth_bypass": [r"/admin", r"/root", r"/debug", r"/test", r"/internal"],
    "data_exfil": [r"/upload", r"/export", r"/backup", r"/sync"],
    "crypto": [r"/key", r"/secret", r"/cert", r"/password", r"/token"],
}


# ==================== 核心追踪器 ====================


class ApiCallChainTracer:
    """API调用链追踪引擎

    通过静态分析和模式匹配识别应用中的API调用。
    支持：
    - HTTP/HTTPS请求识别
    - WebSocket连接追踪
    - 自定义协议识别
    - 调用链分析
    """

    def __init__(self, config: Optional[dict[str, Any]] = None) -> None:
        """初始化追踪器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.logger = logging.getLogger("api_call_chain_tracer")

        # 分析结果缓存
        self._cache: dict[str, ApiTracerResult] = {}

        # Frida会话管理器（按需初始化）
        self._frida_manager: Optional[FridaSessionManager] = None

    @property
    def frida_manager(self) -> Optional[FridaSessionManager]:
        """延迟初始化Frida管理器"""
        if self._frida_manager is None:
            try:
                self._frida_manager = FridaSessionManager()
            except Exception as e:
                self.logger.warning(f"Frida manager init failed: {e}")
        return self._frida_manager

    def trace(
        self,
        binary_path: str,
        use_cache: bool = True,
    ) -> ApiTracerResult:
        """追踪API调用链

        Args:
            binary_path: 二进制文件路径
            use_cache: 是否使用缓存

        Returns:
            API追踪结果
        """
        start_time = time.time()

        # 检查缓存
        cache_key = self._get_cache_key(binary_path)
        if use_cache and cache_key in self._cache:
            self.logger.info(f"Using cached result for {binary_path}")
            return self._cache[cache_key]

        # 执行分析
        result = self._analyze_binary(binary_path)
        result.analysis_time = time.time() - start_time

        # 计算总体置信度
        if result.endpoints:
            result.confidence = sum(e.confidence for e in result.endpoints) / len(result.endpoints)

        # 缓存结果
        if use_cache:
            self._cache[cache_key] = result

        return result

    def _analyze_binary(self, binary_path: str) -> ApiTracerResult:
        """执行二进制分析"""
        result = ApiTracerResult(binary_path=binary_path)

        try:
            # 1. 提取字符串
            strings = self._extract_strings(binary_path)
            self.logger.info(f"Extracted {len(strings)} strings from {binary_path}")

            # 2. 识别HTTP/HTTPS端点
            result.endpoints = self._extract_http_endpoints(strings)

            # 3. 识别WebSocket连接
            result.endpoints.extend(self._extract_websocket_endpoints(strings))

            # 4. 识别自定义协议
            self._detect_custom_protocols(strings, result)

            # 5. 提取域名
            result.domains = self._extract_domains(result.endpoints)

            # 6. 识别可疑端点
            result.suspicious_endpoints = self._identify_suspicious_endpoints(result.endpoints)

            # 7. 生成调用链
            result.call_chains = self._build_call_chains(result.endpoints)

            # 8. 统计协议分布
            result.protocols = self._count_protocols(result.endpoints)

        except Exception as e:
            self.logger.error(f"Analysis failed: {e}")
            raise

        return result

    def _extract_strings(self, binary_path: str, min_length: int = 6) -> list[str]:
        """提取字符串"""
        strings = []
        try:
            result = subprocess.run(
                ["strings", "-n", str(min_length), binary_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.returncode == 0:
                strings = [s.strip() for s in result.stdout.splitlines() if s.strip()]
        except Exception as e:
            self.logger.warning(f"strings extraction failed: {e}")

            # 备用方案
            try:
                with open(binary_path, "rb") as f:
                    content = f.read()
                    pattern = re.compile(rb"[\x20-\x7e]{6,}")
                    strings = [m.decode("ascii", errors="ignore") for m in pattern.findall(content)]
            except Exception as e2:
                self.logger.error(f"Backup string extraction failed: {e2}")

        return strings

    def _extract_http_endpoints(self, strings: list[str]) -> list[ApiEndpoint]:
        """提取HTTP端点"""
        endpoints = []
        seen_urls = set()

        for s in strings[:5000]:  # 限制数量
            # 匹配HTTP URL
            matches = HTTP_URL_PATTERN.findall(s)
            for match in matches:
                if isinstance(match, tuple):
                    url = match[0] if match[0] else match[1]
                else:
                    url = match

                if not url or len(url) < 10:
                    continue

                # 去重
                if url in seen_urls:
                    continue
                seen_urls.add(url)

                # 推断HTTP方法
                method = self._infer_http_method(s, url)

                # 提取API路径
                api_path = self._extract_api_path(url)

                endpoint = ApiEndpoint(
                    url=url,
                    method=method,
                    protocol=ProtocolType.HTTP,
                    source="string_match",
                    confidence=0.7 if api_path else 0.5,
                )
                endpoints.append(endpoint)

        return endpoints

    def _extract_websocket_endpoints(self, strings: list[str]) -> list[ApiEndpoint]:
        """提取WebSocket端点"""
        endpoints = []

        for s in strings[:5000]:
            matches = WS_URL_PATTERN.findall(s)
            for match in matches:
                if isinstance(match, tuple):
                    url = match[0] if match[0] else match[1]
                else:
                    url = match

                if not url or len(url) < 10:
                    continue

                # 规范化WebSocket URL
                if not url.startswith(("ws://", "wss://")):
                    url = "wss://" + url

                endpoint = ApiEndpoint(
                    url=url,
                    method="CONNECT",
                    protocol=ProtocolType.WEBSOCKET,
                    source="string_match",
                    confidence=0.8,
                )
                endpoints.append(endpoint)

        return endpoints

    def _detect_custom_protocols(self, strings: list[str], result: ApiTracerResult) -> None:
        """检测自定义协议"""
        # TCP/UDP连接模式
        ip_port_pattern = re.compile(r"(\d{1,3}\.){3}\d{1,3}:\d{2,5}")

        # 常见端口服务
        port_services = {
            "3306": "MySQL",
            "5432": "PostgreSQL",
            "6379": "Redis",
            "27017": "MongoDB",
            "8080": "HTTP-Proxy",
            "8443": "HTTPS-Alt",
            "5222": "XMPP",
            "1883": "MQTT",
        }

        custom_endpoints = []

        for s in strings[:3000]:
            matches = ip_port_pattern.findall(s)
            for match in matches:
                host, port = match.rsplit(":", 1)
                try:
                    port_int = int(port)
                    if 1024 <= port_int <= 65535:
                        service = port_services.get(str(port_int), "Custom")

                        # 检查是否是常见API端口
                        if port_int in [443, 8443, 8080, 3000, 5000, 8000]:
                            continue  # 跳过HTTP相关端口

                        endpoint = ApiEndpoint(
                            url=f"tcp://{host}:{port}",
                            method="CONNECT",
                            protocol=ProtocolType.TCP,
                            source="string_match",
                            confidence=0.6,
                        )
                        custom_endpoints.append(endpoint)
                except ValueError:
                    continue

        result.endpoints.extend(custom_endpoints)

    def _extract_api_path(self, url: str) -> str:
        """提取API路径"""
        try:
            # 查找API路径
            match = API_PATH_PATTERN.search(url)
            if match:
                return match.group(0)
        except Exception:
            pass
        return ""

    def _infer_http_method(self, context: str, url: str) -> str:
        """推断HTTP方法"""
        context_lower = context.lower()

        # 基于上下文关键词推断
        if "post" in context_lower or "create" in context_lower or "submit" in context_lower:
            return "POST"
        if "put" in context_lower or "update" in context_lower:
            return "PUT"
        if "delete" in context_lower or "remove" in context_lower:
            return "DELETE"
        if "patch" in context_lower:
            return "PATCH"
        if "head" in context_lower:
            return "HEAD"

        # 基于URL推断
        url_lower = url.lower()
        if "/login" in url_lower or "/auth" in url_lower:
            return "POST"
        if "/list" in url_lower or "/get" in url_lower:
            return "GET"

        return "GET"  # 默认

    def _extract_domains(self, endpoints: list[ApiEndpoint]) -> list[str]:
        """提取域名"""
        domains = set()

        for endpoint in endpoints:
            if endpoint.protocol in [ProtocolType.HTTP, ProtocolType.WEBSOCKET]:
                try:
                    # 从URL提取域名
                    if endpoint.url.startswith(("http://", "https://", "ws://", "wss://")):
                        # 简单提取
                        parts = endpoint.url.split("/")
                        if len(parts) >= 3:
                            domain = parts[2].split(":")[0]
                            if domain:
                                domains.add(domain)
                except Exception:
                    continue

        return sorted(list(domains))

    def _identify_suspicious_endpoints(self, endpoints: list[ApiEndpoint]) -> list[dict[str, Any]]:
        """识别可疑端点"""
        suspicious = []

        for endpoint in endpoints:
            url_lower = endpoint.url.lower()

            # 检查可疑模式
            for category, patterns in SUSPICIOUS_PATTERNS.items():
                for pattern in patterns:
                    if re.search(pattern, url_lower):
                        suspicious.append(
                            {
                                "url": endpoint.url,
                                "category": category,
                                "method": endpoint.method,
                                "confidence": endpoint.confidence,
                            }
                        )
                        break

        return suspicious

    def _build_call_chains(self, endpoints: list[ApiEndpoint]) -> list[ApiCallChain]:
        """构建调用链"""
        chains = []

        # 按域名分组
        by_domain: dict[str, list[ApiEndpoint]] = {}
        for ep in endpoints:
            try:
                if ep.url.startswith(("http://", "https://")):
                    parts = ep.url.split("/")
                    if len(parts) >= 3:
                        domain = parts[2].split(":")[0]
                        if domain not in by_domain:
                            by_domain[domain] = []
                        by_domain[domain].append(ep)
            except Exception:
                continue

        # 为每个域名生成调用链
        for domain, eps in by_domain.items():
            if len(eps) >= 1:
                chain = ApiCallChain(
                    entry_point=domain,
                    calls=[
                        ApiCall(
                            source_method=domain,
                            target_endpoint=ep.url,
                            protocol=ep.protocol,
                            parameters={},
                            confidence=ep.confidence,
                        )
                        for ep in eps
                    ],
                    total_requests=len(eps),
                    encrypted_requests=sum(1 for ep in eps if "https" in ep.url or "wss" in ep.url),
                    description=f"Domain: {domain}",
                )
                chains.append(chain)

        return chains

    def _count_protocols(self, endpoints: list[ApiEndpoint]) -> dict[str, int]:
        """统计协议分布"""
        protocols = {}
        for ep in endpoints:
            key = ep.protocol.name
            protocols[key] = protocols.get(key, 0) + 1
        return protocols

    def _get_cache_key(self, binary_path: str) -> str:
        """生成缓存键"""
        try:
            mtime = Path(binary_path).stat().st_mtime
            key = f"{binary_path}:{mtime}"
        except Exception:
            key = binary_path
        return hashlib.md5(key.encode()).hexdigest()  # nosec B324

    # ==================== 便捷方法 ====================

    def get_api_endpoints(self, binary_path: str) -> list[ApiEndpoint]:
        """获取所有API端点"""
        result = self.trace(binary_path)
        return result.endpoints

    def get_secure_endpoints(self, binary_path: str) -> list[ApiEndpoint]:
        """获取安全端点（HTTPS/WSS）"""
        result = self.trace(binary_path)
        return [ep for ep in result.endpoints if "https" in ep.url or "wss" in ep.url]

    def get_insecure_endpoints(self, binary_path: str) -> list[ApiEndpoint]:
        """获取非安全端点（HTTP/WS）"""
        result = self.trace(binary_path)
        return [ep for ep in result.endpoints if ep.url.startswith(("http://", "ws://"))]

    def generate_call_graph(self, binary_path: str) -> dict[str, Any]:
        """生成调用图（DOT格式）"""
        result = self.trace(binary_path)

        dot = ["digraph api_calls {"]
        dot.append("    rankdir=LR;")
        dot.append("    node [shape=box];")

        # 添加节点
        for chain in result.call_chains:
            dot.append(
                f'    "{chain.entry_point}" [label="{chain.entry_point}\\n({chain.total_requests} calls)"];'
            )

            for call in chain.calls:
                dot.append(f'    "{chain.entry_point}" -> "{call.target_endpoint}";')

        dot.append("}")

        return {
            "dot": "\n".join(dot),
            "chains": len(result.call_chains),
            "total_calls": sum(c.total_requests for c in result.call_chains),
        }

    def clear_cache(self) -> None:
        """清空缓存"""
        self._cache.clear()


# ==================== 导出 ====================


__all__ = [
    "ApiCallChainTracer",
    "ApiTracerResult",
    "ApiEndpoint",
    "ApiCall",
    "ApiCallChain",
    "ProtocolType",
    "HttpMethod",
]
