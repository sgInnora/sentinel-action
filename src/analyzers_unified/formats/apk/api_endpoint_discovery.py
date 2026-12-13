#!/usr/bin/env python3

"""
API Endpoint Discovery - API端点发现器
====================================

从APK中自动发现和提取API接口，支持：
1. 静态分析：反编译代码中的URL模式和HTTP客户端
2. 动态发现：与mitmproxy集成收集运行时API
3. 认证分析：识别认证机制和敏感端点
4. 风险评估：评估API安全风险等级

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse


logger = logging.getLogger("sentinel.api_discovery")


class HTTPMethod(Enum):
    """HTTP方法"""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    UNKNOWN = "UNKNOWN"


class AuthType(Enum):
    """认证类型"""

    NONE = "none"
    API_KEY = "api_key"
    BEARER = "bearer"
    BASIC = "basic"
    OAUTH2 = "oauth2"
    CUSTOM = "custom"
    SESSION = "session"


class EndpointRisk(Enum):
    """端点风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class APIEndpoint:
    """API端点"""

    # 基本信息
    url: str
    method: str = "GET"
    path: str = ""

    # 分类信息
    category: str = "unknown"  # auth, user, payment, data, admin, etc.
    purpose: str = ""

    # 认证信息
    auth_type: str = "none"
    requires_auth: bool = False

    # 参数信息
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    request_body: Optional[str] = None
    response_format: Optional[str] = None

    # 风险评估
    risk_level: str = "low"
    sensitive_data: List[str] = field(default_factory=list)

    # 来源信息
    source_file: str = ""
    source_line: int = 0
    confidence: float = 0.5

    def __post_init__(self) -> None:
        if not self.path and self.url:
            try:
                parsed = urlparse(self.url)
                self.path = parsed.path
            except Exception:
                self.path = self.url


@dataclass
class HTTPClient:
    """HTTP客户端库"""

    name: str  # retrofit, okhttp, volley's
    version: Optional[str] = None
    endpoints_found: List[str] = field(default_factory=list)
    base_url: Optional[str] = None


@dataclass
class AuthMechanism:
    """认证机制"""

    type: str
    token_location: str  # header, cookie, body
    token_name: str
    endpoint: str = ""
    security_level: str = "medium"


@dataclass
class APIFinding:
    """API发现结果"""

    # 汇总
    total_endpoints: int = 0
    unique_hosts: Set[str] = field(default_factory=set)

    # 分类统计
    by_category: Dict[str, int] = field(default_factory=dict)
    by_method: Dict[str, int] = field(default_factory=dict)
    by_risk: Dict[str, int] = field(default_factory=dict)

    # 详细信息
    endpoints: List[Dict[str, Any]] = field(default_factory=list)
    http_clients: List[Dict[str, Any]] = field(default_factory=list)
    auth_mechanisms: List[Dict[str, Any]] = field(default_factory=list)

    # 统计
    auth_required_count: int = 0
    sensitive_endpoint_count: int = 0
    undocumented_count: int = 0


class APIEndpointDiscovery:
    """
    API端点发现器

    从APK中自动发现API接口，支持多种HTTP客户端库识别
    """

    # URL模式正则 - 扩展更多匹配模式
    URL_PATTERNS = [
        # Retrofit/OkHttp注解
        r'@("|\')([a-zA-Z]+://[^"\'/]+(/[^"\']+)?)("|\')',  # @GET/@POST/@PUT/@DELETE
        r'(?:baseUrl|BaseUrl)\s*["\']([^"\']+)["\']',
        # OkHttp Request
        r'\.url\(\s*["\']([^"\']+)["\']',
        r'new\s+Request\.Builder\(\)\.url\(\s*["\']([^"\']+)["\']',
        # HttpURLConnection
        r'setRequestProperty\(\s*["\']URL["\']\s*,\s*["\']([^"\']+)["\']',
        # Volley
        r'Url\s*=\s*["\']([^"\']+)["\']',
        # String拼接 - 更宽松的匹配
        r"(https?://[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+/[a-zA-Z0-9_\-/.?=&#%]+)",
        r"(https?://[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)",
    ]

    # 敏感端点关键词
    SENSITIVE_KEYWORDS = {
        "auth": [
            "login",
            "logout",
            "register",
            "signup",
            "password",
            "reset",
            "verify",
            "otp",
            "sms",
            "email",
        ],
        "payment": [
            "pay",
            "payment",
            "order",
            "charge",
            "refund",
            "wallet",
            "balance",
            "card",
            "credit",
        ],
        "user": ["profile", "avatar", "email", "phone", "address", "location", "gps", "contact"],
        "data": ["export", "download", "backup", "sync", "cloud", "storage"],
        "admin": ["admin", "dashboard", "manage", "config", "settings", "root", "sudo"],
        "device": ["device", "fingerprint", "token", "push", "notification", "gcm", "fcm"],
    }

    # 认证相关模式
    AUTH_PATTERNS = {
        "bearer": [
            r'Authorization["\']\s*:\s*["\']Bearer\s+',
            r'setHeader\(\s*["\']Authorization["\']\s*,\s*["\']Bearer\s+',
        ],
        "api_key": [
            r"X-API-Key",
            r"X-Auth-Token",
            r"api_key",
            r"app_key",
        ],
        "basic": [
            r"Basic\s+",
            r"setCredentials",
        ],
        "oauth2": [
            r"oauth",
            r"access_token",
            r"refresh_token",
        ],
    }

    def __init__(self) -> None:
        self.endpoints: List[APIEndpoint] = []
        self.http_clients: List[HTTPClient] = []
        self.auth_mechanisms: List[AuthMechanism] = []
        self.strings: List[str] = []

    def analyze(
        self,
        file_path: str,
        strings: Optional[List[str]] = None,
        smali_code: Optional[Dict[str, str]] = None,
    ) -> APIFinding:
        """
        分析APK发现API端点

        Args:
            file_path: APK文件路径
            strings: 字符串列表（从APK提取）
            smali_code: Smali代码字典

        Returns:
            APIFinding: 发现结果
        """
        logger.info(f"Starting API endpoint discovery: {file_path}")

        # 提取字符串
        if strings:
            self.strings = strings
        else:
            self.strings = self._extract_strings(file_path)

        # 阶段1: 发现URL端点
        self._discover_endpoints()

        # 阶段2: 识别HTTP客户端
        self._identify_http_clients()

        # 阶段3: 分析认证机制
        self._analyze_auth_mechanisms()

        # 阶段4: 风险评估
        self._assess_risks()

        # 生成报告
        return self._generate_finding()

    def _extract_strings(self, file_path: str) -> List[str]:
        """提取APK字符串（简化实现）"""
        # 实际需要用androguard提取
        return []

    def _discover_endpoints(self) -> None:
        """发现URL端点"""
        found_urls: Set[str] = set()

        # 遍历所有字符串搜索URL
        for string in self.strings:
            for pattern in self.URL_PATTERNS:
                try:
                    matches = re.findall(pattern, string, re.IGNORECASE)
                    for match in matches:
                        # 处理不同正则组格式
                        if isinstance(match, tuple):
                            # 取第一个非空捕获组
                            url = next(
                                (m for m in match if m and m.startswith(("http://", "https://"))),
                                None,
                            )
                            if not url:
                                # 取最长的字符串
                                url = max(match, key=len) if match else ""
                        else:
                            url = match

                        if url and isinstance(url, str):
                            # 验证是有效URL
                            if url.startswith(("http://", "https://")):
                                # 清理URL
                                url = url.strip().split()[0]  # 取第一个词
                                if url.startswith("http"):
                                    found_urls.add(url)
                        elif url and hasattr(url, "startswith"):
                            if url.startswith(("http://", "https://")):
                                found_urls.add(url)
                except Exception as e:
                    continue

        # 创建端点对象
        for url in found_urls:
            endpoint = self._create_endpoint(url)
            if endpoint:
                self.endpoints.append(endpoint)

        logger.info(f"Discovered {len(self.endpoints)} endpoints")

    def _create_endpoint(self, url: str) -> Optional[APIEndpoint]:
        """从URL创建端点对象"""
        try:
            parsed = urlparse(url)

            # 提取方法（从URL模式推断）
            method = self._infer_method(url)

            # 分类
            category = self._categorize_endpoint(url)

            endpoint = APIEndpoint(
                url=url,
                method=method,
                path=parsed.path,
                category=category,
                confidence=self._calculate_confidence(url),
            )

            return endpoint

        except Exception as e:
            logger.warning(f"Failed to create endpoint from {url}: {e}")
            return None

    def _infer_method(self, url: str) -> str:
        """推断HTTP方法"""
        url_lower = url.lower()

        # 基于URL模式推断
        if "/login" in url_lower or "/auth" in url_lower:
            return "POST"
        elif "/register" in url_lower or "/signup" in url_lower:
            return "POST"
        elif "/create" in url_lower or "/add" in url_lower:
            return "POST"
        elif "/update" in url_lower or "/edit" in url_lower:
            return "PUT"
        elif "/delete" in url_lower or "/remove" in url_lower:
            return "DELETE"
        elif "/get" in url_lower or "/fetch" in url_lower or "/list" in url_lower:
            return "GET"

        return "GET"  # 默认

    def _categorize_endpoint(self, url: str) -> str:
        """分类端点"""
        url_lower = url.lower()

        for category, keywords in self.SENSITIVE_KEYWORDS.items():
            if any(kw in url_lower for kw in keywords):
                return category

        return "general"

    def _calculate_confidence(self, url: str) -> float:
        """计算发现置信度"""
        confidence = 0.5

        # 高置信度：完整URL
        if url.startswith("https://"):
            confidence += 0.2

        # 高置信度：包含路径参数
        if "{" in url or "}" in url or "/" in url.split("//")[-1]:
            confidence += 0.1

        # 高置信度：包含已知API关键词
        api_keywords = ["api", "v1", "v2", "rest", "json", "rpc"]
        if any(kw in url.lower() for kw in api_keywords):
            confidence += 0.1

        return min(confidence, 1.0)

    def _identify_http_clients(self) -> None:
        """识别HTTP客户端库"""
        clients: Dict[str, HTTPClient] = {}

        # 搜索客户端特征
        client_signatures = {
            "retrofit": [" retrofit", "Retrofit", "@GET", "@POST", "@PUT", "@DELETE"],
            "okhttp": [" okhttp", "OkHttp", "OkHttpClient", "Request.Builder"],
            "volley": [" volley", "Volley", "StringRequest", "JsonObjectRequest"],
            "httpurlconnection": ["HttpURLConnection", "HttpsURLConnection"],
            "retrofit2": [" retrofit2", "Converter", "Call"],
        }

        for string in self.strings:
            for client_name, signatures in client_signatures.items():
                if any(sig in string for sig in signatures):
                    if client_name not in clients:
                        clients[client_name] = HTTPClient(name=client_name)
                    clients[client_name].endpoints_found.append(string[:100])

        # 推断base URL
        for client in clients.values():
            for endpoint in self.endpoints:
                try:
                    parsed = urlparse(endpoint.url)
                    if not client.base_url:
                        client.base_url = f"{parsed.scheme}://{parsed.netloc}"
                        break
                except Exception:
                    pass

        self.http_clients = list(clients.values())
        logger.info(f"Identified {len(self.http_clients)} HTTP clients")

    def _analyze_auth_mechanisms(self) -> None:
        """分析认证机制"""
        auth_found: Set[str] = set()

        for string in self.strings:
            for auth_type, patterns in self.AUTH_PATTERNS.items():
                for pattern in patterns:
                    if re.search(pattern, string, re.IGNORECASE):
                        # 检查端点关联
                        endpoint_url = self._find_associated_endpoint(string)

                        mechanism = AuthMechanism(
                            type=auth_type,
                            token_location=self._get_token_location(auth_type),
                            token_name=self._get_token_name(auth_type),
                            endpoint=endpoint_url or "",
                        )

                        key = f"{auth_type}:{endpoint_url}"
                        if key not in auth_found:
                            self.auth_mechanisms.append(mechanism)
                            auth_found.add(key)

        logger.info(f"Found {len(self.auth_mechanisms)} auth mechanisms")

    def _find_associated_endpoint(self, string: str) -> str:
        """找到关联的端点"""
        for endpoint in self.endpoints:
            if endpoint.url in string or endpoint.path in string:
                return endpoint.url
        return ""

    def _get_token_location(self, auth_type: str) -> str:
        """获取Token位置"""
        locations = {
            "bearer": "header",
            "api_key": "header",
            "basic": "header",
            "oauth2": "header",
            "session": "cookie",
        }
        return locations.get(auth_type, "unknown")

    def _get_token_name(self, auth_type: str) -> str:
        """获取Token名称"""
        names = {
            "bearer": "Authorization",
            "api_key": "X-API-Key",
            "basic": "Authorization",
            "oauth2": "Authorization",
            "session": "session_id",
        }
        return names.get(auth_type, "token")

    def _assess_risks(self) -> None:
        """评估端点风险"""
        for endpoint in self.endpoints:
            risks = []

            # 敏感数据暴露
            if endpoint.category in ["payment", "auth", "admin"]:
                risks.append(EndpointRisk.HIGH)
                endpoint.sensitive_data.append(f"Category: {endpoint.category}")

            # 缺少认证
            for auth in self.auth_mechanisms:
                if auth.endpoint == endpoint.url:
                    endpoint.requires_auth = True
                    endpoint.auth_type = auth.type

            if not endpoint.requires_auth and endpoint.category in ["user", "data"]:
                risks.append(EndpointRisk.MEDIUM)

            # 明文传输
            if endpoint.url.startswith("http://"):
                risks.append(EndpointRisk.MEDIUM)
                endpoint.sensitive_data.append("Cleartext HTTP")

            # 设置风险等级
            if EndpointRisk.CRITICAL in risks:
                endpoint.risk_level = "critical"
            elif EndpointRisk.HIGH in risks:
                endpoint.risk_level = "high"
            elif EndpointRisk.MEDIUM in risks:
                endpoint.risk_level = "medium"
            else:
                endpoint.risk_level = "low"

    def _generate_finding(self) -> APIFinding:
        """生成发现结果"""
        finding = APIFinding()

        # 汇总统计
        finding.total_endpoints = len(self.endpoints)
        finding.unique_hosts = {urlparse(e.url).netloc for e in self.endpoints if e.url}

        for endpoint in self.endpoints:
            # 分类统计
            finding.by_category[endpoint.category] = (
                finding.by_category.get(endpoint.category, 0) + 1
            )
            finding.by_method[endpoint.method] = finding.by_method.get(endpoint.method, 0) + 1
            finding.by_risk[endpoint.risk_level] = finding.by_risk.get(endpoint.risk_level, 0) + 1

            if endpoint.requires_auth:
                finding.auth_required_count += 1
            if endpoint.sensitive_data:
                finding.sensitive_endpoint_count += 1

            # 端点详情
            finding.endpoints.append(
                {
                    "url": endpoint.url,
                    "method": endpoint.method,
                    "path": endpoint.path,
                    "category": endpoint.category,
                    "auth_type": endpoint.auth_type,
                    "requires_auth": endpoint.requires_auth,
                    "risk_level": endpoint.risk_level,
                    "sensitive_data": endpoint.sensitive_data,
                    "confidence": endpoint.confidence,
                }
            )

        # HTTP客户端
        for client in self.http_clients:
            finding.http_clients.append(
                {
                    "name": client.name,
                    "version": client.version,
                    "base_url": client.base_url,
                    "endpoints_count": len(client.endpoints_found),
                }
            )

        # 认证机制
        for auth in self.auth_mechanisms:
            finding.auth_mechanisms.append(
                {
                    "type": auth.type,
                    "token_location": auth.token_location,
                    "token_name": auth.token_name,
                    "endpoint": auth.endpoint,
                }
            )

        return finding


# ==================== 便捷函数 ====================


def discover_api_endpoints(
    file_path: str,
    strings: Optional[List[str]] = None,
    smali_code: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    便捷函数：发现API端点

    Args:
        file_path: APK路径
        strings: 字符串列表
        smali_code: Smali代码

    Returns:
        API发现结果
    """
    discoverer = APIEndpointDiscovery()
    finding = discoverer.analyze(file_path, strings, smali_code)

    # 转换为字典
    result = {
        "total_endpoints": finding.total_endpoints,
        "unique_hosts": list(finding.unique_hosts),
        "by_category": finding.by_category,
        "by_method": finding.by_method,
        "by_risk": finding.by_risk,
        "auth_required_count": finding.auth_required_count,
        "sensitive_endpoint_count": finding.sensitive_endpoint_count,
        "endpoints": finding.endpoints,
        "http_clients": finding.http_clients,
        "auth_mechanisms": finding.auth_mechanisms,
    }

    return result


def generate_api_report(finding: Dict[str, Any]) -> str:
    """
    生成API发现报告

    Args:
        finding: discover_api_endpoints()的结果

    Returns:
        Markdown格式报告
    """
    lines = [
        "# API Endpoint Discovery Report",
        "",
        f"**Total Endpoints**: {finding['total_endpoints']}",
        f"**Unique Hosts**: {len(finding['unique_hosts'])}",
        f"**Auth Required**: {finding['auth_required_count']}",
        f"**Sensitive Endpoints**: {finding['sensitive_endpoint_count']}",
        "",
        "## Endpoints by Category",
        "",
    ]

    for category, count in finding["by_category"].items():
        lines.append(f"- **{category}**: {count}")

    lines.extend(["", "## Endpoints by Method", ""])

    for method, count in finding["by_method"].items():
        lines.append(f"- **{method}**: {count}")

    lines.extend(["", "## Risk Distribution", ""])

    for risk, count in finding["by_risk"].items():
        lines.append(f"- **{risk}**: {count}")

    if finding["http_clients"]:
        lines.extend(["", "## HTTP Clients", ""])
        for client in finding["http_clients"]:
            lines.append(f"- **{client['name']}**: {client.get('base_url', 'N/A')}")

    if finding["auth_mechanisms"]:
        lines.extend(["", "## Authentication Mechanisms", ""])
        for auth in finding["auth_mechanisms"]:
            lines.append(f"- **{auth['type']}** ({auth['token_location']}): {auth['token_name']}")

    return "\n".join(lines)


if __name__ == "__main__":
    import sys

    # 示例使用
    apk = sys.argv[1] if len(sys.argv) > 1 else "sample.apk"

    print(f"Analyzing: {apk}")

    # 发现端点
    result = discover_api_endpoints(apk)

    # 生成报告
    report = generate_api_report(result)
    print("\n" + report)
