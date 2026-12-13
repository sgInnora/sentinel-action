#!/usr/bin/env python3
"""
API Security Scanner — Phase 20.2
====================================

API安全扫描引擎 (5-LLM CIC共识: 2/4 P0, 2/4 P1)

核心能力:
1. OpenAPIParser — OpenAPI 3.x / Swagger 2.0 规范解析
2. APIEndpointAnalyzer — 端点安全属性分析
3. AuthSecurityTester — 认证/授权安全检测
4. InputValidationTester — 输入验证+注入检测
5. RateLimitAnalyzer — 速率限制策略分析
6. APISecurityReportGenerator — API安全报告

差异化(vs竞品):
- Burp Suite: 运行时代理扫描,需部署代理
- Nuclei: 模板匹配,无OpenAPI理解
- 42Crunch: SaaS收费,无本地
- 我们: OpenAPI→端点→静态安全分析→认证检测→注入模式→合规映射 全离线

集成点:
- custom_rule_dsl.py — 自定义API安全规则
- compliance_mapper.py — API安全→合规框架映射
- threat_model_engine.py — API端点→STRIDE威胁
"""

from __future__ import annotations

import hashlib
import logging
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# Section 1: 数据模型
# ============================================================


class HTTPMethod(StrEnum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class AuthType(StrEnum):
    NONE = "none"
    API_KEY = "api_key"
    BEARER = "bearer"
    BASIC = "basic"
    OAUTH2 = "oauth2"
    OPENID = "openid_connect"


class FindingSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class APIParameter:
    """API参数"""

    name: str
    location: str  # query, header, path, cookie, body
    param_type: str = "string"
    required: bool = False
    description: str = ""
    has_validation: bool = False
    enum_values: List[str] = field(default_factory=list)
    pattern: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "location": self.location,
            "type": self.param_type,
            "required": self.required,
            "has_validation": self.has_validation,
        }


@dataclass
class APIEndpoint:
    """API端点"""

    path: str
    method: HTTPMethod
    operation_id: str = ""
    summary: str = ""
    auth_required: bool = False
    auth_types: List[AuthType] = field(default_factory=list)
    parameters: List[APIParameter] = field(default_factory=list)
    request_body_type: str = ""
    response_codes: List[int] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    deprecated: bool = False

    @property
    def id(self) -> str:
        return f"{self.method.value}:{self.path}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "method": self.method.value,
            "operation_id": self.operation_id,
            "auth_required": self.auth_required,
            "auth_types": [a.value for a in self.auth_types],
            "parameter_count": len(self.parameters),
            "tags": self.tags,
            "deprecated": self.deprecated,
        }


@dataclass
class APISecurityFinding:
    """API安全发现"""

    finding_id: str = field(default_factory=lambda: f"API-{uuid.uuid4().hex[:8]}")
    endpoint: str = ""
    method: str = ""
    category: str = ""
    severity: FindingSeverity = FindingSeverity.MEDIUM
    title: str = ""
    description: str = ""
    cwe_id: Optional[int] = None
    remediation: str = ""
    confidence: float = 0.8

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "endpoint": self.endpoint,
            "method": self.method,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "cwe_id": self.cwe_id,
            "remediation": self.remediation,
            "confidence": round(self.confidence, 3),
        }


@dataclass
class APIScanResult:
    """API扫描结果"""

    spec_version: str = ""
    base_url: str = ""
    total_endpoints: int = 0
    total_findings: int = 0
    endpoints: List[APIEndpoint] = field(default_factory=list)
    findings: List[APISecurityFinding] = field(default_factory=list)
    severity_counts: Dict[str, int] = field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    )
    auth_coverage: float = 0.0
    validation_coverage: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "spec_version": self.spec_version,
            "base_url": self.base_url,
            "total_endpoints": self.total_endpoints,
            "total_findings": self.total_findings,
            "severity_counts": self.severity_counts,
            "auth_coverage": round(self.auth_coverage, 4),
            "validation_coverage": round(self.validation_coverage, 4),
            "endpoints": [e.to_dict() for e in self.endpoints],
            "findings": [f.to_dict() for f in self.findings],
        }


# ============================================================
# Section 2: OpenAPIParser
# ============================================================


class OpenAPIParser:
    """OpenAPI 3.x / Swagger 2.0 规范解析器"""

    def parse(self, spec: Dict[str, Any]) -> Tuple[List[APIEndpoint], Dict[str, Any]]:
        """解析OpenAPI规范

        Returns:
            (endpoints, metadata)
        """
        metadata = self._extract_metadata(spec)
        security_schemes = self._extract_security_schemes(spec)
        global_security = spec.get("security", [])

        endpoints = []
        paths = spec.get("paths", {})

        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            # path-level parameters
            path_params = self._parse_parameters(path_item.get("parameters", []))

            for method_str in ["get", "post", "put", "patch", "delete", "head", "options"]:
                operation = path_item.get(method_str)
                if not isinstance(operation, dict):
                    continue

                try:
                    method = HTTPMethod(method_str.upper())
                except ValueError:
                    continue

                # 合并参数
                op_params = self._parse_parameters(operation.get("parameters", []))
                all_params = path_params + op_params

                # 解析认证
                op_security = operation.get("security", global_security)
                auth_types = self._resolve_auth_types(op_security, security_schemes)
                auth_required = len(auth_types) > 0

                # 解析请求体
                req_body_type = self._extract_request_body_type(operation)

                # 解析响应码
                responses = operation.get("responses", {})
                response_codes = []
                for code_str in responses:
                    try:
                        response_codes.append(int(code_str))
                    except (ValueError, TypeError):
                        pass

                endpoint = APIEndpoint(
                    path=path,
                    method=method,
                    operation_id=operation.get("operationId", ""),
                    summary=operation.get("summary", ""),
                    auth_required=auth_required,
                    auth_types=auth_types,
                    parameters=all_params,
                    request_body_type=req_body_type,
                    response_codes=sorted(response_codes),
                    tags=operation.get("tags", []),
                    deprecated=operation.get("deprecated", False),
                )
                endpoints.append(endpoint)

        return endpoints, metadata

    def _extract_metadata(self, spec: Dict) -> Dict[str, Any]:
        """提取规范元数据"""
        info = spec.get("info", {})
        version = "unknown"
        if "openapi" in spec:
            version = f"openapi-{spec['openapi']}"
        elif "swagger" in spec:
            version = f"swagger-{spec['swagger']}"

        servers = spec.get("servers", [])
        base_url = servers[0].get("url", "") if servers else ""
        if not base_url and "host" in spec:
            scheme = (spec.get("schemes", ["https"]) or ["https"])[0]
            base_url = f"{scheme}://{spec['host']}{spec.get('basePath', '')}"

        return {
            "version": version,
            "title": info.get("title", ""),
            "api_version": info.get("version", ""),
            "base_url": base_url,
        }

    def _extract_security_schemes(self, spec: Dict) -> Dict[str, Dict]:
        """提取安全方案定义"""
        # OpenAPI 3.x
        components = spec.get("components", {})
        schemes = components.get("securitySchemes", {})
        # Swagger 2.0
        if not schemes:
            schemes = spec.get("securityDefinitions", {})
        return schemes

    def _resolve_auth_types(self, security: List, schemes: Dict[str, Dict]) -> List[AuthType]:
        """解析认证类型"""
        auth_types = []
        for sec_req in security:
            if not isinstance(sec_req, dict):
                continue
            for scheme_name in sec_req:
                scheme = schemes.get(scheme_name, {})
                stype = scheme.get("type", "").lower()
                if stype == "apikey":
                    auth_types.append(AuthType.API_KEY)
                elif stype == "http":
                    bearer_scheme = scheme.get("scheme", "").lower()
                    if bearer_scheme == "bearer":
                        auth_types.append(AuthType.BEARER)
                    else:
                        auth_types.append(AuthType.BASIC)
                elif stype == "basic":
                    auth_types.append(AuthType.BASIC)
                elif stype == "oauth2":
                    auth_types.append(AuthType.OAUTH2)
                elif stype == "openidconnect":
                    auth_types.append(AuthType.OPENID)
        return auth_types

    def _parse_parameters(self, params: List) -> List[APIParameter]:
        """解析参数"""
        result = []
        for p in params:
            if not isinstance(p, dict):
                continue
            schema = p.get("schema", {})
            result.append(
                APIParameter(
                    name=p.get("name", ""),
                    location=p.get("in", "query"),
                    param_type=schema.get("type", p.get("type", "string")),
                    required=p.get("required", False),
                    description=p.get("description", ""),
                    has_validation=bool(
                        schema.get("pattern")
                        or schema.get("enum")
                        or schema.get("minLength")
                        or schema.get("maximum")
                    ),
                    enum_values=schema.get("enum", []),
                    pattern=schema.get("pattern", ""),
                )
            )
        return result

    def _extract_request_body_type(self, operation: Dict) -> str:
        """提取请求体类型"""
        req_body = operation.get("requestBody", {})
        if not req_body:
            return ""
        content = req_body.get("content", {})
        if "application/json" in content:
            return "json"
        if "multipart/form-data" in content:
            return "multipart"
        if "application/x-www-form-urlencoded" in content:
            return "form"
        if content:
            return list(content.keys())[0]
        return ""


# ============================================================
# Section 3: APIEndpointAnalyzer
# ============================================================


class APIEndpointAnalyzer:
    """API端点安全属性分析"""

    # 敏感路径模式
    SENSITIVE_PATHS = [
        (r"/admin", "Admin endpoint", FindingSeverity.HIGH),
        (r"/internal", "Internal endpoint exposed", FindingSeverity.HIGH),
        (r"/debug", "Debug endpoint exposed", FindingSeverity.CRITICAL),
        (r"/health", "Health check endpoint", FindingSeverity.INFO),
        (r"/swagger|/api-docs|/openapi", "API documentation exposed", FindingSeverity.LOW),
        (r"/graphql", "GraphQL endpoint", FindingSeverity.MEDIUM),
        (r"/upload|/import", "File upload endpoint", FindingSeverity.MEDIUM),
    ]

    # 危险参数名
    DANGEROUS_PARAMS = {
        "sql",
        "query",
        "cmd",
        "command",
        "exec",
        "eval",
        "redirect",
        "url",
        "uri",
        "path",
        "file",
        "filename",
        "callback",
        "next",
        "return_to",
        "goto",
    }

    def analyze_endpoints(self, endpoints: List[APIEndpoint]) -> List[APISecurityFinding]:
        """分析端点安全属性"""
        findings = []

        for ep in endpoints:
            findings.extend(self._check_sensitive_path(ep))
            findings.extend(self._check_dangerous_params(ep))
            findings.extend(self._check_mass_assignment(ep))
            findings.extend(self._check_deprecated_usage(ep))
            findings.extend(self._check_missing_response_codes(ep))

        return findings

    def _check_sensitive_path(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查敏感路径"""
        findings = []
        for pattern, desc, severity in self.SENSITIVE_PATHS:
            if re.search(pattern, ep.path, re.IGNORECASE):
                findings.append(
                    APISecurityFinding(
                        endpoint=ep.path,
                        method=ep.method.value,
                        category="sensitive_endpoint",
                        severity=severity,
                        title=f"Sensitive Endpoint: {desc}",
                        description=f"{ep.method.value} {ep.path} — {desc}",
                        cwe_id=200,
                        remediation="Restrict access or remove from production",
                    )
                )
        return findings

    def _check_dangerous_params(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查危险参数名"""
        findings = []
        for param in ep.parameters:
            if param.name.lower() in self.DANGEROUS_PARAMS:
                findings.append(
                    APISecurityFinding(
                        endpoint=ep.path,
                        method=ep.method.value,
                        category="dangerous_parameter",
                        severity=FindingSeverity.MEDIUM,
                        title=f"Potentially Dangerous Parameter: {param.name}",
                        description=f"Parameter '{param.name}' in {param.location} may be vulnerable to injection",
                        cwe_id=20,
                        remediation="Validate and sanitize all input parameters",
                    )
                )
        return findings

    def _check_mass_assignment(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查批量赋值风险"""
        if ep.method in (HTTPMethod.POST, HTTPMethod.PUT, HTTPMethod.PATCH):
            if ep.request_body_type in ("json", "form"):
                body_params = [p for p in ep.parameters if p.location == "body"]
                if not body_params:
                    # 无明确body参数定义 = 可能接受任意字段
                    return [
                        APISecurityFinding(
                            endpoint=ep.path,
                            method=ep.method.value,
                            category="mass_assignment",
                            severity=FindingSeverity.MEDIUM,
                            title="Potential Mass Assignment",
                            description=f"{ep.method.value} {ep.path} accepts {ep.request_body_type} "
                            f"but no explicit body parameter schema defined",
                            cwe_id=915,
                            remediation="Define explicit request body schema with allowed fields",
                            confidence=0.6,
                        )
                    ]
        return []

    def _check_deprecated_usage(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查废弃端点"""
        if ep.deprecated:
            return [
                APISecurityFinding(
                    endpoint=ep.path,
                    method=ep.method.value,
                    category="deprecated",
                    severity=FindingSeverity.LOW,
                    title="Deprecated Endpoint Still Available",
                    description=f"{ep.method.value} {ep.path} is marked as deprecated",
                    remediation="Remove deprecated endpoints or add deprecation warnings",
                )
            ]
        return []

    def _check_missing_response_codes(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查缺失的响应码"""
        findings = []
        codes = set(ep.response_codes)

        # 应该有错误响应
        if not codes.intersection({400, 401, 403, 404, 422, 429, 500}):
            findings.append(
                APISecurityFinding(
                    endpoint=ep.path,
                    method=ep.method.value,
                    category="missing_error_responses",
                    severity=FindingSeverity.LOW,
                    title="Missing Error Response Definitions",
                    description=f"{ep.method.value} {ep.path} has no error response codes defined",
                    remediation="Define 4xx and 5xx error responses",
                    confidence=0.5,
                )
            )

        return findings


# ============================================================
# Section 4: AuthSecurityTester
# ============================================================


class AuthSecurityTester:
    """认证/授权安全检测"""

    def analyze(self, endpoints: List[APIEndpoint]) -> List[APISecurityFinding]:
        """分析认证安全"""
        findings = []

        findings.extend(self._check_missing_auth(endpoints))
        findings.extend(self._check_auth_inconsistency(endpoints))
        findings.extend(self._check_weak_auth(endpoints))

        return findings

    def _check_missing_auth(self, endpoints: List[APIEndpoint]) -> List[APISecurityFinding]:
        """检查缺失认证"""
        findings = []
        safe_methods = {HTTPMethod.GET, HTTPMethod.HEAD, HTTPMethod.OPTIONS}
        exempt_paths = {
            "/health",
            "/ping",
            "/ready",
            "/live",
            "/version",
            "/docs",
            "/swagger",
            "/openapi",
            "/redoc",
        }

        for ep in endpoints:
            if ep.auth_required:
                continue
            if any(ep.path.startswith(p) or ep.path.endswith(p) for p in exempt_paths):
                continue

            if ep.method not in safe_methods:
                findings.append(
                    APISecurityFinding(
                        endpoint=ep.path,
                        method=ep.method.value,
                        category="missing_auth",
                        severity=FindingSeverity.CRITICAL,
                        title="State-Changing Endpoint Without Authentication",
                        description=f"{ep.method.value} {ep.path} has no authentication requirement",
                        cwe_id=306,
                        remediation="Add authentication requirement for state-changing operations",
                    )
                )
            else:
                # GET without auth on non-public paths
                if not any(t.lower() in ("public", "open") for t in ep.tags):
                    findings.append(
                        APISecurityFinding(
                            endpoint=ep.path,
                            method=ep.method.value,
                            category="missing_auth",
                            severity=FindingSeverity.MEDIUM,
                            title="Endpoint Without Authentication",
                            description=f"{ep.method.value} {ep.path} has no authentication",
                            cwe_id=306,
                            remediation="Consider adding authentication",
                            confidence=0.6,
                        )
                    )

        return findings

    def _check_auth_inconsistency(self, endpoints: List[APIEndpoint]) -> List[APISecurityFinding]:
        """检查认证不一致"""
        findings = []
        path_groups: Dict[str, List[APIEndpoint]] = defaultdict(list)

        for ep in endpoints:
            # 按路径前缀分组
            parts = ep.path.strip("/").split("/")
            prefix = "/" + "/".join(parts[:2]) if len(parts) >= 2 else ep.path
            path_groups[prefix].append(ep)

        for prefix, eps in path_groups.items():
            auth_eps = [e for e in eps if e.auth_required]
            no_auth_eps = [e for e in eps if not e.auth_required]

            if auth_eps and no_auth_eps:
                for ep in no_auth_eps:
                    findings.append(
                        APISecurityFinding(
                            endpoint=ep.path,
                            method=ep.method.value,
                            category="auth_inconsistency",
                            severity=FindingSeverity.HIGH,
                            title="Authentication Inconsistency in Same Resource",
                            description=(
                                f"{ep.method.value} {ep.path} has no auth but sibling endpoints "
                                f"under {prefix} require auth"
                            ),
                            cwe_id=862,
                            remediation="Ensure consistent authentication across related endpoints",
                        )
                    )

        return findings

    def _check_weak_auth(self, endpoints: List[APIEndpoint]) -> List[APISecurityFinding]:
        """检查弱认证方案"""
        findings = []

        for ep in endpoints:
            if AuthType.BASIC in ep.auth_types:
                findings.append(
                    APISecurityFinding(
                        endpoint=ep.path,
                        method=ep.method.value,
                        category="weak_auth",
                        severity=FindingSeverity.MEDIUM,
                        title="Basic Authentication Used",
                        description=f"{ep.method.value} {ep.path} uses Basic auth (credentials in header)",
                        cwe_id=522,
                        remediation="Upgrade to Bearer token or OAuth2",
                    )
                )

            if AuthType.API_KEY in ep.auth_types:
                key_params = [
                    p for p in ep.parameters if p.location == "query" and "key" in p.name.lower()
                ]
                if key_params:
                    findings.append(
                        APISecurityFinding(
                            endpoint=ep.path,
                            method=ep.method.value,
                            category="weak_auth",
                            severity=FindingSeverity.HIGH,
                            title="API Key in Query String",
                            description="API key passed as query parameter (visible in logs/URLs)",
                            cwe_id=598,
                            remediation="Pass API key in headers instead of query string",
                        )
                    )

        return findings


# ============================================================
# Section 5: InputValidationTester
# ============================================================


class InputValidationTester:
    """输入验证+注入检测"""

    # 注入风险参数类型
    INJECTION_RISK_TYPES = {"string", "integer", "number"}

    def analyze(self, endpoints: List[APIEndpoint]) -> List[APISecurityFinding]:
        """分析输入验证"""
        findings = []

        for ep in endpoints:
            findings.extend(self._check_missing_validation(ep))
            findings.extend(self._check_injection_risk(ep))
            findings.extend(self._check_file_upload(ep))

        return findings

    def _check_missing_validation(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查缺失输入验证"""
        findings = []
        unvalidated = [
            p
            for p in ep.parameters
            if not p.has_validation and p.param_type in self.INJECTION_RISK_TYPES
        ]

        if len(unvalidated) >= 3:
            findings.append(
                APISecurityFinding(
                    endpoint=ep.path,
                    method=ep.method.value,
                    category="missing_validation",
                    severity=FindingSeverity.MEDIUM,
                    title="Multiple Parameters Without Validation",
                    description=(
                        f"{ep.method.value} {ep.path} has {len(unvalidated)} parameters "
                        f"without validation constraints"
                    ),
                    cwe_id=20,
                    remediation="Add schema validation (pattern, minLength, maxLength, enum)",
                    confidence=0.7,
                )
            )

        return findings

    def _check_injection_risk(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查注入风险参数"""
        findings = []
        injection_names = {
            "id",
            "name",
            "search",
            "filter",
            "sort",
            "order",
            "q",
            "query",
            "keyword",
            "term",
        }

        for param in ep.parameters:
            if (
                param.name.lower() in injection_names
                and param.param_type == "string"
                and not param.has_validation
            ):
                findings.append(
                    APISecurityFinding(
                        endpoint=ep.path,
                        method=ep.method.value,
                        category="injection_risk",
                        severity=FindingSeverity.HIGH,
                        title=f"Potential Injection via '{param.name}'",
                        description=(
                            f"String parameter '{param.name}' in {param.location} "
                            f"without validation may be vulnerable to injection"
                        ),
                        cwe_id=89,
                        remediation="Add input validation (pattern, maxLength) and use parameterized queries",
                    )
                )

        return findings

    def _check_file_upload(self, ep: APIEndpoint) -> List[APISecurityFinding]:
        """检查文件上传安全"""
        if ep.request_body_type == "multipart":
            return [
                APISecurityFinding(
                    endpoint=ep.path,
                    method=ep.method.value,
                    category="file_upload",
                    severity=FindingSeverity.HIGH,
                    title="File Upload Endpoint",
                    description=f"{ep.method.value} {ep.path} accepts file uploads",
                    cwe_id=434,
                    remediation="Validate file types, size limits, and scan for malware",
                )
            ]
        return []


# ============================================================
# Section 6: RateLimitAnalyzer
# ============================================================


class RateLimitAnalyzer:
    """速率限制策略分析"""

    # 需要速率限制的端点模式
    RATE_LIMIT_REQUIRED = [
        (r"/auth|/login|/token|/signin", "Authentication endpoint", FindingSeverity.CRITICAL),
        (r"/register|/signup", "Registration endpoint", FindingSeverity.HIGH),
        (r"/password|/reset", "Password reset endpoint", FindingSeverity.CRITICAL),
        (r"/otp|/verify|/2fa", "OTP/2FA endpoint", FindingSeverity.CRITICAL),
        (r"/search|/query", "Search endpoint", FindingSeverity.MEDIUM),
        (r"/export|/download", "Export/download endpoint", FindingSeverity.MEDIUM),
    ]

    def analyze(
        self, endpoints: List[APIEndpoint], spec: Dict[str, Any]
    ) -> List[APISecurityFinding]:
        """分析速率限制"""
        findings = []

        # 检查规范中是否定义了速率限制
        has_global_rate_limit = self._check_rate_limit_headers(spec)

        for ep in endpoints:
            findings.extend(self._check_endpoint_rate_limit(ep, has_global_rate_limit))

        return findings

    def _check_rate_limit_headers(self, spec: Dict) -> bool:
        """检查规范中的速率限制头定义"""
        spec_str = str(spec).lower()
        rate_headers = ["x-rate-limit", "ratelimit", "retry-after", "x-ratelimit"]
        return any(h in spec_str for h in rate_headers)

    def _check_endpoint_rate_limit(
        self, ep: APIEndpoint, has_global: bool
    ) -> List[APISecurityFinding]:
        """检查端点是否需要速率限制"""
        findings = []

        for pattern, desc, severity in self.RATE_LIMIT_REQUIRED:
            if re.search(pattern, ep.path, re.IGNORECASE):
                if not has_global:
                    findings.append(
                        APISecurityFinding(
                            endpoint=ep.path,
                            method=ep.method.value,
                            category="missing_rate_limit",
                            severity=severity,
                            title=f"Missing Rate Limit: {desc}",
                            description=(
                                f"{ep.method.value} {ep.path} ({desc}) has no rate limiting defined"
                            ),
                            cwe_id=770,
                            remediation="Implement rate limiting for this endpoint",
                        )
                    )

        return findings


# ============================================================
# Section 7: APISecurityReportGenerator
# ============================================================


class APISecurityReportGenerator:
    """API安全报告生成"""

    def generate_report(self, scan_result: APIScanResult) -> Dict[str, Any]:
        """生成结构化报告"""
        return scan_result.to_dict()

    def generate_markdown(self, scan_result: APIScanResult) -> str:
        """生成Markdown报告"""
        lines = [
            "# API Security Scan Report",
            "",
            f"**Spec Version**: {scan_result.spec_version}",
            f"**Base URL**: {scan_result.base_url}",
            f"**Endpoints Scanned**: {scan_result.total_endpoints}",
            f"**Findings**: {scan_result.total_findings}",
            f"**Auth Coverage**: {scan_result.auth_coverage:.1%}",
            f"**Validation Coverage**: {scan_result.validation_coverage:.1%}",
            "",
            "## Severity Distribution",
            "",
        ]

        for sev, count in scan_result.severity_counts.items():
            if count > 0:
                lines.append(f"- **{sev.upper()}**: {count}")

        if scan_result.findings:
            lines.extend(
                [
                    "",
                    "## Findings",
                    "",
                    "| Severity | Category | Endpoint | Title |",
                    "|----------|----------|----------|-------|",
                ]
            )
            for f in scan_result.findings[:20]:
                lines.append(
                    f"| {f.severity.value} | {f.category} | {f.method} {f.endpoint} | {f.title} |"
                )

        return "\n".join(lines)


# ============================================================
# Section 8: APISecurityScanner — 主引擎
# ============================================================


class APISecurityScanner:
    """API安全扫描主引擎

    端到端: OpenAPI spec → 解析 → 端点分析 → 认证检测 → 输入验证 → 速率限制 → 报告
    """

    def __init__(self) -> None:
        self.parser = OpenAPIParser()
        self.endpoint_analyzer = APIEndpointAnalyzer()
        self.auth_tester = AuthSecurityTester()
        self.input_tester = InputValidationTester()
        self.rate_limiter = RateLimitAnalyzer()
        self.report_gen = APISecurityReportGenerator()

    def scan(self, spec: Dict[str, Any]) -> APIScanResult:
        """扫描OpenAPI规范"""
        # 1. 解析
        endpoints, metadata = self.parser.parse(spec)

        # 2. 收集所有findings
        all_findings: List[APISecurityFinding] = []
        all_findings.extend(self.endpoint_analyzer.analyze_endpoints(endpoints))
        all_findings.extend(self.auth_tester.analyze(endpoints))
        all_findings.extend(self.input_tester.analyze(endpoints))
        all_findings.extend(self.rate_limiter.analyze(endpoints, spec))

        # 3. 按severity排序
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda f: sev_order.get(f.severity.value, 5))

        # 4. 统计
        severity_counts: Dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for f in all_findings:
            severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1

        # 5. 覆盖率
        auth_count = sum(1 for e in endpoints if e.auth_required)
        auth_coverage = auth_count / max(len(endpoints), 1)

        validated_params = sum(1 for e in endpoints for p in e.parameters if p.has_validation)
        total_params = sum(len(e.parameters) for e in endpoints)
        validation_coverage = validated_params / max(total_params, 1)

        result = APIScanResult(
            spec_version=metadata.get("version", ""),
            base_url=metadata.get("base_url", ""),
            total_endpoints=len(endpoints),
            total_findings=len(all_findings),
            endpoints=endpoints,
            findings=all_findings,
            severity_counts=severity_counts,
            auth_coverage=auth_coverage,
            validation_coverage=validation_coverage,
        )

        return result


# ============================================================
# Section 9: LangGraph @tool入口 + 便捷函数
# ============================================================


def scan_api_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
    """扫描OpenAPI/Swagger规范的安全问题

    Args:
        spec: OpenAPI 3.x 或 Swagger 2.0 规范(dict)

    Returns:
        API安全扫描结果
    """
    scanner = APISecurityScanner()
    result = scanner.scan(spec)
    return result.to_dict()


def analyze_api_auth(spec: Dict[str, Any]) -> Dict[str, Any]:
    """分析API认证安全

    Args:
        spec: OpenAPI规范

    Returns:
        认证安全分析结果
    """
    parser = OpenAPIParser()
    endpoints, metadata = parser.parse(spec)
    tester = AuthSecurityTester()
    findings = tester.analyze(endpoints)

    auth_count = sum(1 for e in endpoints if e.auth_required)
    return {
        "total_endpoints": len(endpoints),
        "auth_protected": auth_count,
        "auth_coverage": round(auth_count / max(len(endpoints), 1), 4),
        "findings": [f.to_dict() for f in findings],
    }


def generate_api_security_report(spec: Dict[str, Any], format: str = "dict") -> Any:
    """生成API安全报告

    Args:
        spec: OpenAPI规范
        format: "dict" 或 "markdown"

    Returns:
        安全报告
    """
    scanner = APISecurityScanner()
    result = scanner.scan(spec)

    if format == "markdown":
        return scanner.report_gen.generate_markdown(result)
    return result.to_dict()
