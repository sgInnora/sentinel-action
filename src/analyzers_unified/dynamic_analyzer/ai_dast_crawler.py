"""
AI-Guided DAST Crawler — AI引导动态扫描爬虫
================================================

对标: 2025 DAST AI趋势 (Semgrep Blog)
目标: AI改进爬虫/API发现/认证处理/payload生成

功能:
1. AI智能爬虫 — 自适应爬取策略
2. API自动发现 — 从JS/网络流量提取端点
3. 认证处理 — 自动处理登录/会话
4. 智能payload生成 — 基于上下文生成测试payload
5. SPA支持 — 单页应用路由发现
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from urllib.parse import urljoin, urlparse


logger = logging.getLogger(__name__)


class CrawlStrategy(StrEnum):
    BREADTH_FIRST = "breadth_first"
    DEPTH_FIRST = "depth_first"
    AI_ADAPTIVE = "ai_adaptive"
    API_FOCUSED = "api_focused"


class EndpointType(StrEnum):
    REST_API = "rest_api"
    GRAPHQL = "graphql"
    SOAP = "soap"
    WEB_PAGE = "web_page"
    STATIC_ASSET = "static_asset"
    WEB_SOCKET = "web_socket"


@dataclass
class DiscoveredEndpoint:
    url: str
    method: str = "GET"
    endpoint_type: EndpointType = EndpointType.WEB_PAGE
    parameters: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    requires_auth: bool = False
    content_type: str = ""
    source: str = ""  # html, js, network, swagger
    confidence: float = 0.0


@dataclass
class CrawlResult:
    url: str
    status_code: int = 0
    endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    js_files: list[str] = field(default_factory=list)
    api_endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    visited: bool = False
    error: str = ""


@dataclass
class PayloadGenerationResult:
    payload: str
    vuln_type: str
    cwe_id: str
    context: str
    confidence: float = 0.0


class AIDASTCrawler:
    """AI引导DAST爬虫"""

    # API端点模式 (从JS提取)
    API_PATTERNS = [
        (r'(?:fetch|axios|http\.get|http\.post)\s*\(\s*["\']([^"\']+)["\']', "fetch_call"),
        (r'(?:url|endpoint|apiUrl|apiEndpoint)\s*[:=]\s*["\']([^"\']+)["\']', "url_assignment"),
        (r'(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']', "method_call"),
        (r"/(?:api|v1|v2|graphql|soap)/[\w/-]+", "path_pattern"),
    ]

    # GraphQL模式
    GRAPHQL_PATTERNS = [
        r"(?:query|mutation|subscription)\s+\w+\s*[\({]",
        r"graphql",
        r"__schema",
        r"__type",
    ]

    # 认证模式
    AUTH_PATTERNS = [
        (
            r'(?:bearer|token|jwt|apikey|api_key|authorization)\s*[:=]\s*["\']([^"\']+)["\']',
            "token",
        ),
        (r'(?:cookie|session|set-cookie)\s*[:=]\s*["\']([^"\']+)["\']', "cookie"),
        (r'(?:login|signin|authenticate|auth)\s*[:=]\s*["\']([^"\']+)["\']', "login_url"),
    ]

    # SPA路由模式
    SPA_ROUTE_PATTERNS = [
        (r'(?:path|route|to)\s*[:=]\s*["\'](/[^"\']+)["\']', "react_router"),
        (r'(?:router|navigate|push|replace)\s*\(\s*["\'](/[^"\']+)["\']', "router_call"),
        (r'<Route\s+path=["\']([^"\']+)["\']', "jsx_route"),
    ]

    # 参数模式
    PARAM_PATTERNS = [
        r"(?:params|query|qs)\s*[:=]\s*\{([^}]+)\}",
        r"(?:data|body|payload)\s*[:=]\s*\{([^}]+)\}",
        r"\?(\w+)=",
        r"&(\w+)=",
    ]

    def __init__(self, strategy: CrawlStrategy = CrawlStrategy.AI_ADAPTIVE) -> None:
        self.strategy = strategy
        self.visited: set[str] = set()
        self.discovered: list[DiscoveredEndpoint] = []
        self.auth_tokens: dict[str, str] = {}

    def extract_endpoints_from_html(self, html: str, base_url: str) -> list[DiscoveredEndpoint]:
        """从HTML提取端点"""
        endpoints = []
        # 链接
        for match in re.finditer(r'href\s*=\s*["\']([^"\']+)["\']', html, re.IGNORECASE):
            url = urljoin(base_url, match.group(1))
            if self._is_same_origin(base_url, url):
                endpoints.append(
                    DiscoveredEndpoint(
                        url=url,
                        method="GET",
                        endpoint_type=EndpointType.WEB_PAGE,
                        source="html_href",
                        confidence=0.9,
                    )
                )
        # 表单
        for match in re.finditer(
            r'<form[^>]*action\s*=\s*["\']([^"\']+)["\'][^>]*method\s*=\s*["\']?(\w+)',
            html,
            re.IGNORECASE,
        ):
            url = urljoin(base_url, match.group(1))
            method = match.group(2).upper() if match.group(2) else "GET"
            endpoints.append(
                DiscoveredEndpoint(
                    url=url,
                    method=method,
                    endpoint_type=EndpointType.WEB_PAGE,
                    source="html_form",
                    confidence=0.95,
                    requires_auth=True,
                )
            )
        # 脚本
        for match in re.finditer(r'<script[^>]*src\s*=\s*["\']([^"\']+)["\']', html, re.IGNORECASE):
            url = urljoin(base_url, match.group(1))
            endpoints.append(
                DiscoveredEndpoint(
                    url=url,
                    method="GET",
                    endpoint_type=EndpointType.STATIC_ASSET,
                    source="html_script",
                    confidence=0.8,
                )
            )
        return endpoints

    def extract_endpoints_from_js(self, js_content: str, base_url: str) -> list[DiscoveredEndpoint]:
        """从JavaScript提取API端点"""
        endpoints = []
        for pattern, source in self.API_PATTERNS:
            for match in re.finditer(pattern, js_content):
                path = match.group(1) if match.groups() else match.group(0)
                url = urljoin(base_url, path)
                endpoint_type = self._classify_endpoint(path)
                endpoints.append(
                    DiscoveredEndpoint(
                        url=url,
                        method="GET",
                        endpoint_type=endpoint_type,
                        source=f"js_{source}",
                        confidence=0.85,
                    )
                )
        # SPA路由
        for pattern, source in self.SPA_ROUTE_PATTERNS:
            for match in re.finditer(pattern, js_content):
                path = match.group(1) if match.groups() else match.group(0)
                url = urljoin(base_url, path)
                endpoints.append(
                    DiscoveredEndpoint(
                        url=url,
                        method="GET",
                        endpoint_type=EndpointType.WEB_PAGE,
                        source=f"js_spa_{source}",
                        confidence=0.75,
                    )
                )
        return endpoints

    def extract_auth_info(self, content: str) -> dict[str, str]:
        """提取认证信息"""
        auth_info = {}
        for pattern, auth_type in self.AUTH_PATTERNS:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                auth_info[auth_type] = match.group(1)
        return auth_info

    def detect_graphql(self, content: str) -> bool:
        """检测GraphQL"""
        for pattern in self.GRAPHQL_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        return False

    def generate_payloads(
        self, parameter_name: str, context: str = ""
    ) -> list[PayloadGenerationResult]:
        """基于参数名和上下文生成测试payload"""
        payloads = []
        param_lower = parameter_name.lower()

        # SQL注入payload
        if any(k in param_lower for k in ["id", "query", "search", "name", "user", "product"]):
            sqli_payloads = [
                ("' OR '1'='1", "CWE-89", "SQLi"),
                ("1; DROP TABLE--", "CWE-89", "SQLi"),
                ("' UNION SELECT NULL--", "CWE-89", "SQLi"),
            ]
            for payload, cwe, vtype in sqli_payloads:
                payloads.append(
                    PayloadGenerationResult(
                        payload=payload,
                        vuln_type=vtype,
                        cwe_id=cwe,
                        context=f"param={parameter_name}",
                        confidence=0.7,
                    )
                )

        # XSS payload
        if any(
            k in param_lower for k in ["name", "comment", "message", "search", "title", "content"]
        ):
            xss_payloads = [
                ("<script>alert(1)</script>", "CWE-79", "XSS"),
                ('"><script>alert(1)</script>', "CWE-79", "XSS"),
                ("javascript:alert(1)", "CWE-79", "XSS"),
            ]
            for payload, cwe, vtype in xss_payloads:
                payloads.append(
                    PayloadGenerationResult(
                        payload=payload,
                        vuln_type=vtype,
                        cwe_id=cwe,
                        context=f"param={parameter_name}",
                        confidence=0.7,
                    )
                )

        # 路径遍历
        if any(k in param_lower for k in ["file", "path", "page", "dir", "folder"]):
            pt_payloads = [
                ("../../../etc/passwd", "CWE-22", "PathTraversal"),
                ("..\\..\\..\\windows\\win.ini", "CWE-22", "PathTraversal"),
            ]
            for payload, cwe, vtype in pt_payloads:
                payloads.append(
                    PayloadGenerationResult(
                        payload=payload,
                        vuln_type=vtype,
                        cwe_id=cwe,
                        context=f"param={parameter_name}",
                        confidence=0.7,
                    )
                )

        # 命令注入
        if any(k in param_lower for k in ["cmd", "exec", "command", "run", "shell"]):
            cmd_payloads = [
                ("; ls -la", "CWE-78", "CmdInjection"),
                ("| whoami", "CWE-78", "CmdInjection"),
                ("$(id)", "CWE-78", "CmdInjection"),
            ]
            for payload, cwe, vtype in cmd_payloads:
                payloads.append(
                    PayloadGenerationResult(
                        payload=payload,
                        vuln_type=vtype,
                        cwe_id=cwe,
                        context=f"param={parameter_name}",
                        confidence=0.8,
                    )
                )

        # SSRF
        if any(k in param_lower for k in ["url", "host", "redirect", "next", "target", "image"]):
            ssrf_payloads = [
                ("http://169.254.169.254/latest/meta-data/", "CWE-918", "SSRF"),
                ("http://localhost:8080", "CWE-918", "SSRF"),
            ]
            for payload, cwe, vtype in ssrf_payloads:
                payloads.append(
                    PayloadGenerationResult(
                        payload=payload,
                        vuln_type=vtype,
                        cwe_id=cwe,
                        context=f"param={parameter_name}",
                        confidence=0.6,
                    )
                )

        return payloads

    def _is_same_origin(self, base_url: str, url: str) -> bool:
        try:
            b = urlparse(base_url)
            u = urlparse(url)
            return b.netloc == u.netloc
        except Exception:
            return False

    def _classify_endpoint(self, path: str) -> EndpointType:
        if "graphql" in path.lower():
            return EndpointType.GRAPHQL
        if "soap" in path.lower() or ".wsdl" in path.lower():
            return EndpointType.SOAP
        if re.search(r"/api/|/v\d+/", path):
            return EndpointType.REST_API
        if "ws://" in path or "wss://" in path:
            return EndpointType.WEB_SOCKET
        return EndpointType.WEB_PAGE

    def extract_parameters(self, content: str) -> list[str]:
        """从内容提取参数名"""
        params = set()
        for pattern in self.PARAM_PATTERNS:
            for match in re.finditer(pattern, content):
                if match.groups():
                    param_block = match.group(1)
                    for p in re.finditer(r"(\w+)\s*:", param_block):
                        params.add(p.group(1))
        return list(params)
