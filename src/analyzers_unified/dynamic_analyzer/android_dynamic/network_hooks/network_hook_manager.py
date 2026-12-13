#!/usr/bin/env python3

"""
网络行为深度监控模块
==================

提供全面的网络活动监控和分析功能，包括：
- HTTP/HTTPS请求监控
- SSL/TLS连接分析
- 证书验证绕过检测
- 网络数据泄露检测
- 恶意域名检测
- 流量分析和异常检测
- API调用模式分析
"""

import asyncio
import hashlib
import ipaddress
import json
import logging
import time
import urllib.parse
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class RequestMethod(Enum):
    """HTTP请求方法"""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    CONNECT = "CONNECT"
    TRACE = "TRACE"


class SecurityLevel(Enum):
    """安全级别"""

    SECURE = "secure"  # 安全
    WARNING = "warning"  # 警告
    DANGEROUS = "dangerous"  # 危险
    CRITICAL = "critical"  # 严重


class NetworkVulnerability(Enum):
    """网络安全漏洞类型"""

    UNENCRYPTED_DATA = "unencrypted_data"  # 未加密数据传输
    WEAK_SSL = "weak_ssl"  # 弱SSL配置
    CERT_BYPASS = "cert_bypass"  # 证书验证绕过
    SENSITIVE_DATA_LEAK = "sensitive_data_leak"  # 敏感数据泄露
    INSECURE_ENDPOINT = "insecure_endpoint"  # 不安全端点
    SUSPICIOUS_DOMAIN = "suspicious_domain"  # 可疑域名
    DATA_EXFILTRATION = "data_exfiltration"  # 数据外泄
    MALICIOUS_URL = "malicious_url"  # 恶意URL
    CLEARTEXT_CREDENTIALS = "cleartext_credentials"  # 明文凭据
    PRIVACY_LEAK = "privacy_leak"  # 隐私泄露


@dataclass
class NetworkRequest:
    """网络请求记录"""

    request_id: str
    method: RequestMethod
    url: str
    host: str
    port: int
    path: str
    scheme: str
    headers: Dict[str, str] = field(default_factory=dict)
    query_params: Dict[str, str] = field(default_factory=dict)
    request_body: Optional[str] = None
    response_code: Optional[int] = None
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_body: Optional[str] = None
    request_size: int = 0
    response_size: int = 0
    duration: float = 0.0
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    caller_method: Optional[str] = None
    stack_trace: Optional[str] = None
    is_encrypted: bool = False
    ssl_info: Optional[Dict[str, Any]] = None
    security_level: SecurityLevel = SecurityLevel.SECURE
    vulnerabilities: List[NetworkVulnerability] = field(default_factory=list)
    data_classification: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SSLConnection:
    """SSL连接信息"""

    connection_id: str
    host: str
    port: int
    protocol_version: str
    cipher_suite: str
    certificate_chain: List[Dict[str, Any]] = field(default_factory=list)
    is_valid: bool = True
    validation_errors: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)
    duration: float = 0.0
    security_level: SecurityLevel = SecurityLevel.SECURE
    vulnerabilities: List[NetworkVulnerability] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class NetworkHookManager:
    """网络Hook管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化网络Hook管理器

        Args:
            config: 配置选项
        """
        self.config = config or {}

        # 网络请求记录
        self.requests: List[NetworkRequest] = []
        self.ssl_connections: List[SSLConnection] = []

        # 监控统计
        self.request_counts = defaultdict(int)
        self.host_usage = defaultdict(int)
        self.vulnerability_counts = defaultdict(int)
        self.method_usage = defaultdict(int)

        # 安全配置
        self.suspicious_domains = {
            "suspicious.example.com",
            "malware.test.org",
            "phishing.fake.net",
        }

        self.sensitive_patterns = [
            r'password[=:]\s*["\']?([^"\'&\s]+)',
            r'token[=:]\s*["\']?([^"\'&\s]+)',
            r'api_?key[=:]\s*["\']?([^"\'&\s]+)',
            r'secret[=:]\s*["\']?([^"\'&\s]+)',
            r"credit.*card.*\d{4}.*\d{4}.*\d{4}.*\d{4}",
            r'email[=:]\s*["\']?([^"\'&\s]+@[^"\'&\s]+)',
            r'phone[=:]\s*["\']?(\+?\d{10,15})',
        ]

        self.weak_ssl_indicators = {
            "SSLv2",
            "SSLv3",
            "TLSv1.0",
            "TLSv1.1",
            "RC4",
            "DES",
            "3DES",
            "MD5",
        }

        # 回调函数
        self.request_callbacks: List[Callable] = []
        self.vulnerability_callbacks: List[Callable] = []
        self.ssl_callbacks: List[Callable] = []

        logger.info("网络Hook管理器初始化完成")

    def generate_network_hook_script(self) -> str:
        """生成网络监控Hook脚本"""
        script_template = r"""
// 网络行为深度监控脚本
// 生成时间: {timestamp}

Java.perform(function() {{
    console.log("🌐 网络监控Hook已加载");

    var networkHookManager = {{
        requests: [],
        sslConnections: [],
        sessionId: "{session_id}",

        // 记录网络请求
        recordRequest: function(reqData) {{
            this.requests.push(reqData);

            // 分析安全性
            var analysis = this.analyzeRequest(reqData);
            reqData.security_level = analysis.security_level;
            reqData.vulnerabilities = analysis.vulnerabilities;
            reqData.data_classification = analysis.data_classification;

            // 发送数据
            send({{
                type: "network_request",
                session_id: this.sessionId,
                request: reqData,
                analysis: analysis,
                timestamp: new Date().toISOString()
            }});
        }},

        // 记录SSL连接
        recordSSL: function(sslData) {{
            this.sslConnections.push(sslData);

            // 分析SSL安全性
            var analysis = this.analyzeSSL(sslData);
            sslData.security_level = analysis.security_level;
            sslData.vulnerabilities = analysis.vulnerabilities;

            // 发送数据
            send({{
                type: "ssl_connection",
                session_id: this.sessionId,
                ssl_connection: sslData,
                analysis: analysis,
                timestamp: new Date().toISOString()
            }});
        }},

        // 分析网络请求安全性
        analyzeRequest: function(reqData) {{
            var vulnerabilities = [];
            var security_level = "secure";
            var data_classification = [];

            // 检查是否使用HTTPS
            if (reqData.scheme === "http") {{
                vulnerabilities.push("unencrypted_data");
                security_level = "dangerous";
            }}

            // 检查可疑域名
            var suspiciousDomains = ["suspicious.example.com", "malware.test.org", "phishing.fake.net"];
            if (suspiciousDomains.indexOf(reqData.host) !== -1) {{
                vulnerabilities.push("suspicious_domain");
                security_level = "critical";
            }}

            // 检查敏感数据
            var sensitive = this.detectSensitiveData(reqData.request_body || "", reqData.url);
            if (sensitive.found) {{
                vulnerabilities.push("sensitive_data_leak");
                data_classification = sensitive.types;
                if (reqData.scheme === "http") {{
                    vulnerabilities.push("cleartext_credentials");
                    security_level = "critical";
                }} else if (security_level === "secure") {{
                    security_level = "warning";
                }}
            }}

            // 检查隐私数据
            var privacy = this.detectPrivacyData(reqData.request_body || "", reqData.url);
            if (privacy.found) {{
                vulnerabilities.push("privacy_leak");
                data_classification = data_classification.concat(privacy.types);
                if (security_level === "secure") {{
                    security_level = "warning";
                }}
            }}

            return {{
                security_level: security_level,
                vulnerabilities: vulnerabilities,
                data_classification: data_classification,
                risk_score: this.calculateRequestRisk(vulnerabilities),
                recommendations: this.generateRequestRecommendations(vulnerabilities)
            }};
        }},

        // 分析SSL连接安全性
        analyzeSSL: function(sslData) {{
            var vulnerabilities = [];
            var security_level = "secure";

            // 检查SSL版本
            var weakVersions = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"];
            if (weakVersions.indexOf(sslData.protocol_version) !== -1) {{
                vulnerabilities.push("weak_ssl");
                security_level = "warning";
            }}

            // 检查加密套件
            var weakCiphers = ["RC4", "DES", "3DES", "MD5"];
            for (var i = 0; i < weakCiphers.length; i++) {{
                if (sslData.cipher_suite.indexOf(weakCiphers[i]) !== -1) {{
                    vulnerabilities.push("weak_ssl");
                    security_level = "warning";
                    break;
                }}
            }}

            // 检查证书验证
            if (!sslData.is_valid) {{
                vulnerabilities.push("cert_bypass");
                security_level = "dangerous";
            }}

            return {{
                security_level: security_level,
                vulnerabilities: vulnerabilities,
                risk_score: this.calculateSSLRisk(vulnerabilities),
                recommendations: this.generateSSLRecommendations(vulnerabilities)
            }};
        }},

        // 检测敏感数据
        detectSensitiveData: function(text, url) {{
            var patterns = {{
                "password": /password[=:]\\s*["']?([^"'&\\s]+)/i,
                "token": /token[=:]\\s*["']?([^"'&\\s]+)/i,
                "api_key": /api_?key[=:]\\s*["']?([^"'&\\s]+)/i,
                "secret": /secret[=:]\\s*["']?([^"'&\\s]+)/i,
                "credit_card": /\\b\\d{{4}}[\\s-]?\\d{{4}}[\\s-]?\\d{{4}}[\\s-]?\\d{{4}}\\b/
            }};

            var found = false;
            var types = [];
            var combinedText = text + " " + url;

            for (var type in patterns) {{
                if (patterns[type].test(combinedText)) {{
                    found = true;
                    types.push(type);
                }}
            }}

            return {{ found: found, types: types }};
        }},

        // 检测隐私数据
        detectPrivacyData: function(text, url) {{
            var patterns = {{
                "email": /\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Z|a-z]{{2,}}\\b/,
                "phone": /\\b\\+?\\d{{10,15}}\\b/,
                "imei": /\\b\\d{{15}}\\b/,
                "device_id": /device[_-]?id[=:]\\s*["']?([^"'&\\s]+)/i,
                "location": /(lat|lng|latitude|longitude)[=:]\\s*["']?([\\d.-]+)/i
            }};

            var found = false;
            var types = [];
            var combinedText = text + " " + url;

            for (var type in patterns) {{
                if (patterns[type].test(combinedText)) {{
                    found = true;
                    types.push(type);
                }}
            }}

            return {{ found: found, types: types }};
        }},

        // 计算请求风险评分
        calculateRequestRisk: function(vulnerabilities) {{
            var scoreMap = {{
                "unencrypted_data": 7,
                "weak_ssl": 5,
                "cert_bypass": 8,
                "sensitive_data_leak": 6,
                "insecure_endpoint": 4,
                "suspicious_domain": 9,
                "data_exfiltration": 8,
                "malicious_url": 9,
                "cleartext_credentials": 10,
                "privacy_leak": 5
            }};

            var totalScore = 0;
            for (var i = 0; i < vulnerabilities.length; i++) {{
                totalScore += scoreMap[vulnerabilities[i]] || 3;
            }}

            return Math.min(totalScore, 10);
        }},

        // 计算SSL风险评分
        calculateSSLRisk: function(vulnerabilities) {{
            var scoreMap = {{
                "weak_ssl": 6,
                "cert_bypass": 8
            }};

            var totalScore = 0;
            for (var i = 0; i < vulnerabilities.length; i++) {{
                totalScore += scoreMap[vulnerabilities[i]] || 3;
            }}

            return Math.min(totalScore, 10);
        }},

        // 生成请求安全建议
        generateRequestRecommendations: function(vulnerabilities) {{
            var recommendations = [];

            if (vulnerabilities.indexOf("unencrypted_data") !== -1) {{
                recommendations.push("使用HTTPS加密传输数据");
            }}
            if (vulnerabilities.indexOf("sensitive_data_leak") !== -1) {{
                recommendations.push("避免在URL或请求体中包含敏感信息");
            }}
            if (vulnerabilities.indexOf("cleartext_credentials") !== -1) {{
                recommendations.push("使用安全的身份验证机制，避免明文传输凭据");
            }}
            if (vulnerabilities.indexOf("suspicious_domain") !== -1) {{
                recommendations.push("验证域名可信度，避免与可疑服务器通信");
            }}

            return recommendations;
        }},

        // 生成SSL安全建议
        generateSSLRecommendations: function(vulnerabilities) {{
            var recommendations = [];

            if (vulnerabilities.indexOf("weak_ssl") !== -1) {{
                recommendations.push("升级到TLS 1.2或更高版本，使用强加密套件");
            }}
            if (vulnerabilities.indexOf("cert_bypass") !== -1) {{
                recommendations.push("启用严格的证书验证，避免绕过SSL验证");
            }}

            return recommendations;
        }},

        // 解析URL
        parseURL: function(url) {{
            try {{
                // 简化的URL解析
                var urlParts = url.match(/^(https?):\/\/([^\/]+)(\/.*)?$/);
                if (!urlParts) return null;

                var scheme = urlParts[1];
                var hostPort = urlParts[2];
                var path = urlParts[3] || "/";

                var hostParts = hostPort.split(":");
                var host = hostParts[0];
                var port = hostParts[1] ? parseInt(hostParts[1]) : (scheme === "https" ? 443 : 80);

                return {{
                    scheme: scheme,
                    host: host,
                    port: port,
                    path: path
                }};
            }} catch (e) {{
                return null;
            }}
        }},

        // 提取查询参数
        extractQueryParams: function(url) {{
            var params = {{}};
            var queryStart = url.indexOf("?");
            if (queryStart === -1) return params;

            var queryString = url.substring(queryStart + 1);
            var pairs = queryString.split("&");

            for (var i = 0; i < pairs.length; i++) {{
                var pair = pairs[i].split("=");
                if (pair.length === 2) {{
                    params[decodeURIComponent(pair[0])] = decodeURIComponent(pair[1]);
                }}
            }}

            return params;
        }}
    }};

    // =============== HTTP请求监控 ===============

    // OkHttp监控
    try {{
        var OkHttpClient = Java.use("okhttp3.OkHttpClient");
        var Request = Java.use("okhttp3.Request");
        var Response = Java.use("okhttp3.Response");

        // 拦截newCall方法
        OkHttpClient.newCall.implementation = function(request) {{
            var startTime = Date.now();
            var url = request.url().toString();
            var method = request.method();
            var parsedURL = networkHookManager.parseURL(url);

            if (!parsedURL) {{
                return this.newCall(request);
            }}

            // 获取请求头
            var headers = {{}};
            var headerNames = request.headers().names();
            var headerNamesArray = Java.cast(headerNames, Java.use("java.util.Set")).toArray();

            for (var i = 0; i < headerNamesArray.length; i++) {{
                var name = headerNamesArray[i];
                headers[name] = request.headers().get(name);
            }}

            // 获取请求体
            var requestBody = "";
            try {{
                if (request.body()) {{
                    requestBody = request.body().toString();
                }}
            }} catch (e) {{
                requestBody = "[Binary Data]";
            }}

            var requestData = {{
                request_id: "req_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                method: method,
                url: url,
                host: parsedURL.host,
                port: parsedURL.port,
                path: parsedURL.path,
                scheme: parsedURL.scheme,
                headers: headers,
                query_params: networkHookManager.extractQueryParams(url),
                request_body: requestBody,
                request_size: requestBody.length,
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                caller_method: "OkHttpClient.newCall",
                is_encrypted: parsedURL.scheme === "https"
            }};

            // 执行原始调用
            var call = this.newCall(request);

            // Hook execute方法来获取响应
            var originalExecute = call.execute;
            call.execute = function() {{
                var response = originalExecute.call(this);

                try {{
                    // 获取响应信息
                    requestData.response_code = response.code();
                    requestData.duration = Date.now() - startTime;

                    // 获取响应头
                    var responseHeaders = {{}};
                    var respHeaderNames = response.headers().names();
                    var respHeaderNamesArray = Java.cast(respHeaderNames, Java.use("java.util.Set")).toArray();

                    for (var i = 0; i < respHeaderNamesArray.length; i++) {{
                        var name = respHeaderNamesArray[i];
                        responseHeaders[name] = response.headers().get(name);
                    }}

                    requestData.response_headers = responseHeaders;

                    // 获取响应体大小
                    if (response.body()) {{
                        try {{
                            requestData.response_size = response.body().contentLength();
                        }} catch (e) {{
                            requestData.response_size = 0;
                        }}
                    }}

                }} catch (e) {{
                    console.log("获取响应信息失败: " + e.message);
                }}

                // 记录请求
                networkHookManager.recordRequest(requestData);

                return response;
            }};

            return call;
        }};

    }} catch (e) {{
        console.log("OkHttp hook失败: " + e.message);
    }}

    // HttpURLConnection监控
    try {{
        var HttpURLConnection = Java.use("java.net.HttpURLConnection");
        var URL = Java.use("java.net.URL");

        URL.openConnection.overload().implementation = function() {{
            var connection = this.openConnection();
            var url = this.toString();
            var parsedURL = networkHookManager.parseURL(url);

            if (!parsedURL) {{
                return connection;
            }}

            // Hook getInputStream方法
            var originalGetInputStream = connection.getInputStream;
            connection.getInputStream = function() {{
                var startTime = Date.now();

                try {{
                    var result = originalGetInputStream.call(this);

                    var requestData = {{
                        request_id: "req_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                        method: this.getRequestMethod(),
                        url: url,
                        host: parsedURL.host,
                        port: parsedURL.port,
                        path: parsedURL.path,
                        scheme: parsedURL.scheme,
                        response_code: this.getResponseCode(),
                        duration: Date.now() - startTime,
                        timestamp: new Date().toISOString(),
                        thread_id: Process.getCurrentThreadId(),
                        caller_method: "HttpURLConnection.getInputStream",
                        is_encrypted: parsedURL.scheme === "https"
                    }};

                    networkHookManager.recordRequest(requestData);
                    return result;

                }} catch (e) {{
                    console.log("HttpURLConnection监控失败: " + e.message);
                    return originalGetInputStream.call(this);
                }}
            }};

            return connection;
        }};

    }} catch (e) {{
        console.log("HttpURLConnection hook失败: " + e.message);
    }}

    // =============== SSL/TLS监控 ===============

    // SSLSocket监控
    try {{
        var SSLSocket = Java.use("javax.net.ssl.SSLSocket");

        SSLSocket.startHandshake.implementation = function() {{
            var startTime = Date.now();
            var host = this.getInetAddress().getHostName();
            var port = this.getPort();

            try {{
                this.startHandshake();

                var session = this.getSession();
                var sslData = {{
                    connection_id: "ssl_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                    host: host,
                    port: port,
                    protocol_version: session.getProtocol(),
                    cipher_suite: session.getCipherSuite(),
                    is_valid: session.isValid(),
                    duration: Date.now() - startTime,
                    timestamp: new Date().toISOString(),
                    metadata: {{
                        creation_time: session.getCreationTime(),
                        last_accessed_time: session.getLastAccessedTime()
                    }}
                }};

                // 获取证书信息
                try {{
                    var certs = session.getPeerCertificates();
                    var certChain = [];

                    for (var i = 0; i < certs.length; i++) {{
                        var cert = certs[i];
                        certChain.push({{
                            subject: cert.getSubjectDN().toString(),
                            issuer: cert.getIssuerDN().toString(),
                            serial: cert.getSerialNumber().toString(),
                            not_before: cert.getNotBefore().toString(),
                            not_after: cert.getNotAfter().toString()
                        }});
                    }}

                    sslData.certificate_chain = certChain;
                }} catch (e) {{
                    console.log("获取证书信息失败: " + e.message);
                }}

                networkHookManager.recordSSL(sslData);

            }} catch (e) {{
                console.log("SSL handshake监控失败: " + e.message);
                throw e;
            }}
        }};

    }} catch (e) {{
        console.log("SSLSocket hook失败: " + e.message);
    }}

    // =============== 证书验证绕过检测 ===============

    // TrustManager监控
    try {{
        var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");

        TrustManagerImpl.verifyChain.implementation = function(untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {{
            try {{
                var result = this.verifyChain(untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData);

                send({{
                    type: "ssl_verification",
                    host: host,
                    chain_length: untrustedChain.length,
                    result: "valid",
                    timestamp: new Date().toISOString()
                }});

                return result;
            }} catch (e) {{
                send({{
                    type: "ssl_verification",
                    host: host,
                    chain_length: untrustedChain.length,
                    result: "bypassed",
                    error: e.message,
                    timestamp: new Date().toISOString()
                }});

                // 检测到证书验证绕过
                send({{
                    type: "network_vulnerability",
                    vulnerability_type: "cert_bypass",
                    host: host,
                    severity: "high",
                    timestamp: new Date().toISOString()
                }});

                throw e;
            }}
        }};

    }} catch (e) {{
        console.log("TrustManager hook失败: " + e.message);
    }}

    // HostnameVerifier监控
    try {{
        var DefaultHostnameVerifier = Java.use("org.apache.http.conn.ssl.DefaultHostnameVerifier");

        DefaultHostnameVerifier.verify.overload("java.lang.String", "javax.net.ssl.SSLSession").implementation = function(host, session) {{
            try {{
                var result = this.verify(host, session);

                send({{
                    type: "hostname_verification",
                    host: host,
                    result: result,
                    timestamp: new Date().toISOString()
                }});

                return result;
            }} catch (e) {{
                send({{
                    type: "hostname_verification",
                    host: host,
                    result: "bypassed",
                    error: e.message,
                    timestamp: new Date().toISOString()
                }});

                throw e;
            }}
        }};

    }} catch (e) {{
        console.log("HostnameVerifier hook失败: " + e.message);
    }}

    console.log("🌐 网络监控Hook设置完成");
}});
        """

        return script_template.format(
            timestamp=datetime.now().isoformat(), session_id=f"network_session_{int(time.time())}"
        )

    def analyze_network_request(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析网络请求的安全性"""
        request = NetworkRequest(**request_data["request"])

        # 安全性分析
        if request.scheme == "http":
            request.vulnerabilities.append(NetworkVulnerability.UNENCRYPTED_DATA)
            request.security_level = SecurityLevel.DANGEROUS

        # 检查可疑域名
        if request.host in self.suspicious_domains:
            request.vulnerabilities.append(NetworkVulnerability.SUSPICIOUS_DOMAIN)
            request.security_level = SecurityLevel.CRITICAL

        # 检测敏感数据
        sensitive_data = self._detect_sensitive_data(request.request_body or "", request.url)
        if sensitive_data:
            request.vulnerabilities.append(NetworkVulnerability.SENSITIVE_DATA_LEAK)
            request.data_classification.extend(sensitive_data)

            if request.scheme == "http":
                request.vulnerabilities.append(NetworkVulnerability.CLEARTEXT_CREDENTIALS)
                request.security_level = SecurityLevel.CRITICAL

        # 检测隐私数据
        privacy_data = self._detect_privacy_data(request.request_body or "", request.url)
        if privacy_data:
            request.vulnerabilities.append(NetworkVulnerability.PRIVACY_LEAK)
            request.data_classification.extend(privacy_data)

        # 记录请求
        self.requests.append(request)
        self.request_counts[request.method.value] += 1
        self.host_usage[request.host] += 1

        # 统计漏洞
        for vuln in request.vulnerabilities:
            self.vulnerability_counts[vuln] += 1

        # 调用回调函数
        for callback in self.request_callbacks:
            try:
                callback(request)
            except Exception as e:
                logger.error(f"请求回调执行失败: {e}")

        # 如果发现漏洞，触发漏洞回调
        if request.vulnerabilities:
            for callback in self.vulnerability_callbacks:
                try:
                    callback(request)
                except Exception as e:
                    logger.error(f"漏洞回调执行失败: {e}")

        return {
            "request_id": request.request_id,
            "security_level": request.security_level.value,
            "vulnerabilities": [v.value for v in request.vulnerabilities],
            "data_classification": request.data_classification,
            "risk_score": self._calculate_request_risk(request.vulnerabilities),
            "recommendations": self._generate_request_recommendations(request.vulnerabilities),
        }

    def analyze_ssl_connection(self, ssl_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析SSL连接的安全性"""
        ssl_conn = SSLConnection(**ssl_data["ssl_connection"])

        # 检查SSL版本
        if ssl_conn.protocol_version in self.weak_ssl_indicators:
            ssl_conn.vulnerabilities.append(NetworkVulnerability.WEAK_SSL)
            ssl_conn.security_level = SecurityLevel.WARNING

        # 检查加密套件
        for weak_indicator in self.weak_ssl_indicators:
            if weak_indicator in ssl_conn.cipher_suite:
                ssl_conn.vulnerabilities.append(NetworkVulnerability.WEAK_SSL)
                ssl_conn.security_level = SecurityLevel.WARNING
                break

        # 检查证书验证
        if not ssl_conn.is_valid:
            ssl_conn.vulnerabilities.append(NetworkVulnerability.CERT_BYPASS)
            ssl_conn.security_level = SecurityLevel.DANGEROUS

        # 记录连接
        self.ssl_connections.append(ssl_conn)

        # 调用回调函数
        for callback in self.ssl_callbacks:
            try:
                callback(ssl_conn)
            except Exception as e:
                logger.error(f"SSL回调执行失败: {e}")

        return {
            "connection_id": ssl_conn.connection_id,
            "security_level": ssl_conn.security_level.value,
            "vulnerabilities": [v.value for v in ssl_conn.vulnerabilities],
            "risk_score": self._calculate_ssl_risk(ssl_conn.vulnerabilities),
            "recommendations": self._generate_ssl_recommendations(ssl_conn.vulnerabilities),
        }

    def _detect_sensitive_data(self, text: str, url: str) -> List[str]:
        """检测敏感数据"""
        import re

        sensitive_types = []
        combined_text = f"{text} {url}"

        patterns = {
            "password": r'password[=:]\s*["\']?([^"\'&\s]+)',
            "token": r'token[=:]\s*["\']?([^"\'&\s]+)',
            "api_key": r'api_?key[=:]\s*["\']?([^"\'&\s]+)',
            "secret": r'secret[=:]\s*["\']?([^"\'&\s]+)',
            "credit_card": r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
        }

        for data_type, pattern in patterns.items():
            if re.search(pattern, combined_text, re.IGNORECASE):
                sensitive_types.append(data_type)

        return sensitive_types

    def _detect_privacy_data(self, text: str, url: str) -> List[str]:
        """检测隐私数据"""
        import re

        privacy_types = []
        combined_text = f"{text} {url}"

        patterns = {
            "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            "phone": r"\b\+?\d{10,15}\b",
            "imei": r"\b\d{15}\b",
            "device_id": r'device[_-]?id[=:]\s*["\']?([^"\'&\s]+)',
            "location": r'(lat|lng|latitude|longitude)[=:]\s*["\']?([\d.-]+)',
        }

        for data_type, pattern in patterns.items():
            if re.search(pattern, combined_text, re.IGNORECASE):
                privacy_types.append(data_type)

        return privacy_types

    def _calculate_request_risk(self, vulnerabilities: List[NetworkVulnerability]) -> int:
        """计算请求风险评分 (0-10)"""
        score_map = {
            NetworkVulnerability.UNENCRYPTED_DATA: 7,
            NetworkVulnerability.WEAK_SSL: 5,
            NetworkVulnerability.CERT_BYPASS: 8,
            NetworkVulnerability.SENSITIVE_DATA_LEAK: 6,
            NetworkVulnerability.INSECURE_ENDPOINT: 4,
            NetworkVulnerability.SUSPICIOUS_DOMAIN: 9,
            NetworkVulnerability.DATA_EXFILTRATION: 8,
            NetworkVulnerability.MALICIOUS_URL: 9,
            NetworkVulnerability.CLEARTEXT_CREDENTIALS: 10,
            NetworkVulnerability.PRIVACY_LEAK: 5,
        }

        total_score = sum(score_map.get(vuln, 3) for vuln in vulnerabilities)
        return min(total_score, 10)

    def _calculate_ssl_risk(self, vulnerabilities: List[NetworkVulnerability]) -> int:
        """计算SSL风险评分 (0-10)"""
        score_map = {NetworkVulnerability.WEAK_SSL: 6, NetworkVulnerability.CERT_BYPASS: 8}

        total_score = sum(score_map.get(vuln, 3) for vuln in vulnerabilities)
        return min(total_score, 10)

    def _generate_request_recommendations(
        self, vulnerabilities: List[NetworkVulnerability]
    ) -> List[str]:
        """生成请求安全建议"""
        recommendations = []

        if NetworkVulnerability.UNENCRYPTED_DATA in vulnerabilities:
            recommendations.append("使用HTTPS加密传输数据")

        if NetworkVulnerability.SENSITIVE_DATA_LEAK in vulnerabilities:
            recommendations.append("避免在URL或请求体中包含敏感信息")

        if NetworkVulnerability.CLEARTEXT_CREDENTIALS in vulnerabilities:
            recommendations.append("使用安全的身份验证机制，避免明文传输凭据")

        if NetworkVulnerability.SUSPICIOUS_DOMAIN in vulnerabilities:
            recommendations.append("验证域名可信度，避免与可疑服务器通信")

        if NetworkVulnerability.PRIVACY_LEAK in vulnerabilities:
            recommendations.append("保护用户隐私，最小化收集个人信息")

        return recommendations

    def _generate_ssl_recommendations(
        self, vulnerabilities: List[NetworkVulnerability]
    ) -> List[str]:
        """生成SSL安全建议"""
        recommendations = []

        if NetworkVulnerability.WEAK_SSL in vulnerabilities:
            recommendations.append("升级到TLS 1.2或更高版本，使用强加密套件")

        if NetworkVulnerability.CERT_BYPASS in vulnerabilities:
            recommendations.append("启用严格的证书验证，避免绕过SSL验证")

        return recommendations

    def get_network_analysis_report(self) -> Dict[str, Any]:
        """获取网络分析报告"""
        total_requests = len(self.requests)
        total_ssl_connections = len(self.ssl_connections)

        if total_requests == 0 and total_ssl_connections == 0:
            return {"summary": "暂无网络活动数据", "total_requests": 0, "total_ssl_connections": 0}

        # 统计安全级别分布
        security_counts = defaultdict(int)
        for req in self.requests:
            security_counts[req.security_level.value] += 1

        # 计算安全评分
        dangerous_requests = security_counts["dangerous"] + security_counts["critical"]
        security_score = (
            max(0, 100 - (dangerous_requests / total_requests * 100)) if total_requests > 0 else 100
        )

        # 最常访问的主机
        top_hosts = sorted(self.host_usage.items(), key=lambda x: x[1], reverse=True)[:10]

        # 最常见漏洞
        top_vulnerabilities = sorted(
            self.vulnerability_counts.items(), key=lambda x: x[1], reverse=True
        )[:5]

        # 请求方法分布
        method_distribution = dict(self.request_counts)

        return {
            "summary": {
                "total_requests": total_requests,
                "total_ssl_connections": total_ssl_connections,
                "security_score": round(security_score, 1),
                "risk_level": self._get_risk_level(security_score),
                "vulnerable_requests": sum(1 for req in self.requests if req.vulnerabilities),
                "encrypted_requests": sum(1 for req in self.requests if req.is_encrypted),
            },
            "security_distribution": dict(security_counts),
            "top_hosts": dict(top_hosts),
            "method_distribution": method_distribution,
            "top_vulnerabilities": [
                {"type": vuln.value, "count": count} for vuln, count in top_vulnerabilities
            ],
            "ssl_summary": {
                "total_connections": total_ssl_connections,
                "weak_ssl_count": sum(
                    1
                    for conn in self.ssl_connections
                    if NetworkVulnerability.WEAK_SSL in conn.vulnerabilities
                ),
                "bypassed_cert_count": sum(
                    1
                    for conn in self.ssl_connections
                    if NetworkVulnerability.CERT_BYPASS in conn.vulnerabilities
                ),
            },
            "recommendations": self._get_general_network_recommendations(),
        }

    def _get_risk_level(self, security_score: float) -> str:
        """获取风险等级"""
        if security_score >= 80:
            return "低风险"
        if security_score >= 60:
            return "中风险"
        if security_score >= 40:
            return "高风险"
        return "极高风险"

    def _get_general_network_recommendations(self) -> List[str]:
        """获取通用网络安全建议"""
        recommendations = [
            "始终使用HTTPS加密网络通信",
            "实施严格的证书验证，避免绕过SSL检查",
            "避免在网络请求中传输敏感信息",
            "使用安全的身份验证和授权机制",
            "实施网络流量监控和异常检测",
            "定期审计网络通信和API调用",
            "保护用户隐私，最小化数据收集",
        ]
        return recommendations

    def add_request_callback(self, callback: Callable[[NetworkRequest], None]) -> None:
        """添加请求回调"""
        self.request_callbacks.append(callback)

    def add_vulnerability_callback(self, callback: Callable[[NetworkRequest], None]) -> None:
        """添加漏洞回调"""
        self.vulnerability_callbacks.append(callback)

    def add_ssl_callback(self, callback: Callable[[SSLConnection], None]) -> None:
        """添加SSL回调"""
        self.ssl_callbacks.append(callback)

    def export_network_data(self, file_path: str) -> bool:
        """导出网络数据"""
        try:
            data = {
                "metadata": {
                    "export_time": datetime.now().isoformat(),
                    "total_requests": len(self.requests),
                    "total_ssl_connections": len(self.ssl_connections),
                    "config": self.config,
                },
                "requests": [
                    {
                        "request_id": req.request_id,
                        "method": req.method.value,
                        "url": req.url,
                        "host": req.host,
                        "timestamp": req.timestamp.isoformat(),
                        "security_level": req.security_level.value,
                        "vulnerabilities": [v.value for v in req.vulnerabilities],
                        "data_classification": req.data_classification,
                        "metadata": req.metadata,
                    }
                    for req in self.requests
                ],
                "ssl_connections": [
                    {
                        "connection_id": conn.connection_id,
                        "host": conn.host,
                        "port": conn.port,
                        "protocol_version": conn.protocol_version,
                        "cipher_suite": conn.cipher_suite,
                        "timestamp": conn.timestamp.isoformat(),
                        "security_level": conn.security_level.value,
                        "vulnerabilities": [v.value for v in conn.vulnerabilities],
                        "metadata": conn.metadata,
                    }
                    for conn in self.ssl_connections
                ],
                "statistics": {
                    "request_counts": dict(self.request_counts),
                    "host_usage": dict(self.host_usage),
                    "vulnerability_counts": {
                        k.value: v for k, v in self.vulnerability_counts.items()
                    },
                },
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.info(f"网络数据导出成功: {file_path}")
            return True

        except Exception as e:
            logger.error(f"导出网络数据失败: {e}")
            return False
