"""MitM 网络流量拦截 — 从 tools_ai_analysis.py 拆分（T3，Cycle 3）。

原文件: tools_ai_analysis.py（4450 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
AI-Driven Analysis Tools (iter68 R2-01)\n======================================\n\n7 tools: detect_app_protocol, decrypt_obfuscated_strings,\ntrace_sensitive_dataflow, intercept_network_traffic,\ncrypto_protocol_hunter, reverse_protobuf_schema,\nclassify_obfuscation_level
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.core.protocol.message_correlation_engine import (
        MessageCorrelationEngine as _MsgCorrelation,
    )

    _HAS_MSG_CORRELATION = True
except ImportError:
    _HAS_MSG_CORRELATION = False

try:
    from src.analyzers_unified.core.protocol.encrypted_channel_analyzer import (
        EncryptedChannelAnalyzer as _EncChannelAnalyzer,
    )

    _HAS_ENC_CHANNEL = True
except ImportError:
    _HAS_ENC_CHANNEL = False

try:
    from src.analyzers_unified.deobfuscation.engine import (
        UnifiedDeobfuscationEngine as _DeobfEngine,
    )

    _HAS_DEOBF_ENGINE = True
except ImportError:
    _HAS_DEOBF_ENGINE = False

try:
    from src.analyzers_unified.deobfuscation.detector import ObfuscationDetector as _ObfDetector

    _HAS_OBF_DETECTOR = True
except ImportError:
    _HAS_OBF_DETECTOR = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tools_shared import SharedWorkspace, _estimate_obfuscation_level, _extract_package_name


class MitMInterceptInput(BaseModel):
    """intercept_network_traffic 输入参数"""

    apk_path: str = Field(..., description="APK文件路径")
    target_package: Optional[str] = Field(None, description="目标包名(留空自动从APK提取)")
    duration: int = Field(30, description="抓包时长(秒), 默认30s, 最大120s")
    ssl_bypass: bool = Field(True, description="是否自动绕过SSL Pinning")
    filter_media: bool = Field(True, description="是否过滤图片/视频等媒体流量")


@tool("intercept_network_traffic", args_schema=MitMInterceptInput)
@standardize_tool_output
def intercept_network_traffic(
    apk_path: str,
    target_package: Optional[str] = None,
    duration: int = 30,
    ssl_bypass: bool = True,
    filter_media: bool = True,
) -> Dict[str, Any]:
    """
    MitM网络流量拦截与分析 (iter15 GAP-05 MVP)。

    通过stnel(Certus Frida)+mitmproxy拦截App网络流量:
    1. 检查ADB设备+stnel/Frida环境
    2. 注入SSL Pinning bypass脚本
    3. 启动mitmproxy透明代理
    4. 启动目标App并抓包
    5. 解析请求/响应(截断媒体)
    6. 提取API端点、认证信息、敏感数据

    前置条件:
    - Android设备/模拟器通过ADB连接
    - stnel/Frida server在设备上运行
    - mitmproxy已安装(pip install mitmproxy)
    - 设备信任CA证书(mitmproxy-ca-cert.pem)
    """
    try:
        duration = min(max(duration, 5), 120)  # 限制5-120s

        # 1. 从APK提取包名
        if not target_package and apk_path and os.path.exists(apk_path):
            target_package = _extract_package_name(apk_path)

        if not target_package:
            return {"success": False, "error": "无法确定目标包名"}

        # 2. 检查ADB连接
        adb_status = _check_adb_device()

        # 3. 检查stnel/Frida
        frida_status = _check_frida_server()

        # 4. 检查mitmproxy
        mitm_status = _check_mitmproxy()

        # 环境探针为真实 subprocess 执行 — 附带 execution_proof
        _env_proofs = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "adb_probe": {
                "connected": adb_status.get("connected", False),
                "devices": adb_status.get("devices", [])[:3],
            },
            "frida_probe": {"running": frida_status.get("running", False)},
            "mitm_probe": {"installed": mitm_status.get("installed", False)},
        }

        # 5. 生成SSL bypass Frida脚本
        ssl_bypass_script = ""
        if ssl_bypass:
            ssl_bypass_script = _generate_ssl_bypass_script(target_package)

        # 6. 如果环境不完整 → 生成执行计划(离线模式)
        if not all([adb_status["connected"], frida_status["running"], mitm_status["installed"]]):
            plan = _generate_mitm_execution_plan(
                target_package=target_package,
                adb_status=adb_status,
                frida_status=frida_status,
                mitm_status=mitm_status,
                ssl_bypass_script=ssl_bypass_script,
                duration=duration,
            )
            plan["backend_status"] = "unavailable"
            plan["execution_proof"] = _env_proofs
            return plan

        # 7. 在线模式: 实际执行抓包
        capture = _execute_mitm_capture(
            target_package=target_package,
            apk_path=apk_path,
            duration=duration,
            ssl_bypass=ssl_bypass,
            ssl_bypass_script=ssl_bypass_script,
            filter_media=filter_media,
        )
        if isinstance(capture, dict):
            capture.setdefault("backend_status", "real")
            capture["execution_proof"] = _env_proofs
        return capture

    except Exception as e:
        logger.error(f"MitM intercept failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


def _check_adb_device() -> Dict[str, Any]:
    """检查ADB设备连接状态"""
    try:
        result = subprocess.run(
            ["adb", "devices", "-l"], capture_output=True, text=True, timeout=10
        )
        lines = [l.strip() for l in result.stdout.strip().split("\n")[1:] if l.strip()]
        devices = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 2 and parts[1] in ("device", "emulator"):
                devices.append(
                    {
                        "serial": parts[0],
                        "type": "emulator" if parts[0].startswith("emulator") else "device",
                        "info": " ".join(parts[2:]),
                    }
                )
        return {
            "connected": len(devices) > 0,
            "devices": devices,
            "count": len(devices),
        }
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"connected": False, "devices": [], "count": 0, "error": "ADB not found or timeout"}


def _check_frida_server() -> Dict[str, Any]:
    """检查设备上的 Certus/Frida server 状态"""
    try:
        from src.infrastructure.frida.stnel_global import collect_certus_runtime_pids

        def _shell(cmd: str) -> str:
            r = subprocess.run(
                ["adb", "shell", "su", "-c", cmd],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return r.stdout

        pids = [str(p) for p in collect_certus_runtime_pids(_shell)]
        running = len(pids) > 0

        version = "unknown"
        backend = "unknown"
        try:
            from src.infrastructure.frida.stnel_global import STNEL_CONFIG, is_stnel_ready

            if is_stnel_ready():
                version = f"certus {STNEL_CONFIG.get('version', 'unknown')}"
                backend = "certus"
        except ImportError:
            pass

        return {
            "running": running,
            "processes": pids[:3],
            "version": version,
            "backend": backend,
        }
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"running": False, "processes": [], "error": "ADB unavailable"}


def _check_mitmproxy() -> Dict[str, Any]:
    """检查mitmproxy安装状态"""
    try:
        result = subprocess.run(
            ["mitmdump", "--version"], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            version = result.stdout.strip().split("\n")[0]
            return {"installed": True, "version": version}
    except FileNotFoundError:
        pass
    return {"installed": False, "version": None}


def _generate_ssl_bypass_script(target_package: str) -> str:
    """生成SSL Pinning bypass Frida脚本(含stnel反检测前导)"""
    # 从stnel_global获取bypass preamble
    bypass_preamble = ""
    try:
        from src.infrastructure.frida.stnel_global import STNEL_CONFIG

        replacements = STNEL_CONFIG.get("func_replacements", {})
        bypass_preamble = f"""
// === stnel Anti-Detection Preamble ===
// Port: {STNEL_CONFIG.get("port", 38042)}
// Process: {STNEL_CONFIG.get("process_name", "sentinel-server")}
// Replacements: {replacements}
"""
    except ImportError:
        pass

    return f"""// Auto-generated SSL Bypass for {target_package}
// iter15 intercept_network_traffic Tool
{bypass_preamble}
Java.perform(function() {{
    // 1. TrustManager bypass (通用)
    var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.verifyChain.implementation = function() {{
        console.log('[SSL Bypass] TrustManagerImpl.verifyChain bypassed');
        return arguments[0];
    }};

    // 2. OkHttp CertificatePinner bypass
    try {{
        var CertPinner = Java.use('okhttp3.CertificatePinner');
        CertPinner.check.overload('java.lang.String', 'java.util.List').implementation = function(hostname, peerCerts) {{
            console.log('[SSL Bypass] OkHttp CertificatePinner.check bypassed for: ' + hostname);
        }};
    }} catch(e) {{
        console.log('[SSL Bypass] OkHttp not found: ' + e);
    }}

    // 3. WebViewClient SSL error bypass
    try {{
        var WebViewClient = Java.use('android.webkit.WebViewClient');
        WebViewClient.onReceivedSslError.implementation = function(view, handler, error) {{
            console.log('[SSL Bypass] WebView SSL error bypassed');
            handler.proceed();
        }};
    }} catch(e) {{}}

    // 4. X509TrustManager bypass
    try {{
        var X509TM = Java.use('javax.net.ssl.X509TrustManager');
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var TrustManager = Java.registerClass({{
            name: 'sentinel.TrustAllManager',
            implements: [X509TM],
            methods: {{
                checkClientTrusted: function(chain, authType) {{}},
                checkServerTrusted: function(chain, authType) {{}},
                getAcceptedIssuers: function() {{ return []; }}
            }}
        }});
        var ctx = SSLContext.getInstance('TLS');
        ctx.init(null, [TrustManager.$new()], null);
        SSLContext.setDefault(ctx);
        console.log('[SSL Bypass] Global TrustManager replaced');
    }} catch(e) {{}}

    // 5. HostnameVerifier bypass
    try {{
        var HV = Java.use('javax.net.ssl.HostnameVerifier');
        var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
        HttpsURLConnection.setDefaultHostnameVerifier.implementation = function(verifier) {{
            console.log('[SSL Bypass] HostnameVerifier bypassed');
        }};
    }} catch(e) {{}}

    console.log('[SSL Bypass] All SSL bypass hooks installed for {target_package}');

    // === iter32 R2: Deep Network Monitoring (from NetworkHookManager) ===
    // URL构造监控
    try {{
        var URL = Java.use('java.net.URL');
        URL.$init.overload('java.lang.String').implementation = function(url) {{
            send({{
                type: 'network_request',
                url: url,
                scheme: url.indexOf('https') === 0 ? 'https' : (url.indexOf('http') === 0 ? 'http' : 'other'),
                host: url.split('/')[2] || 'unknown',
                is_encrypted: url.indexOf('https') === 0,
                timestamp: new Date().toISOString()
            }});
            return this.$init(url);
        }};
    }} catch(e) {{}}

    // OkHttp请求监控
    try {{
        var OkRequest = Java.use('okhttp3.Request');
        var OkCall = Java.use('okhttp3.internal.connection.RealCall');
        OkCall.execute.implementation = function() {{
            var request = this.request();
            var url = request.url().toString();
            var method = request.method();
            var headers = {{}};
            var hdr = request.headers();
            for (var i = 0; i < hdr.size(); i++) {{
                headers[hdr.name(i)] = hdr.value(i);
            }}
            send({{
                type: 'network_request',
                url: url,
                method: method,
                headers: headers,
                scheme: url.indexOf('https') === 0 ? 'https' : 'http',
                host: request.url().host(),
                is_encrypted: url.indexOf('https') === 0,
                has_auth: headers['Authorization'] !== undefined || headers['Cookie'] !== undefined,
                timestamp: new Date().toISOString()
            }});
            return this.execute();
        }};
    }} catch(e) {{}}

    // HttpURLConnection监控
    try {{
        var HttpURLConnection = Java.use('java.net.HttpURLConnection');
        HttpURLConnection.connect.implementation = function() {{
            var url = this.getURL().toString();
            send({{
                type: 'network_request',
                url: url,
                method: this.getRequestMethod(),
                scheme: url.indexOf('https') === 0 ? 'https' : 'http',
                host: this.getURL().getHost(),
                is_encrypted: url.indexOf('https') === 0,
                timestamp: new Date().toISOString()
            }});
            return this.connect();
        }};
    }} catch(e) {{}}

    // SSLSocket连接监控
    try {{
        var SSLSocket = Java.use('javax.net.ssl.SSLSocket');
        SSLSocket.startHandshake.implementation = function() {{
            var session = this.getSession();
            send({{
                type: 'ssl_connection',
                host: this.getInetAddress().getHostAddress(),
                port: this.getPort(),
                protocol_version: session.getProtocol(),
                cipher_suite: session.getCipherSuite(),
                timestamp: new Date().toISOString()
            }});
            return this.startHandshake();
        }};
    }} catch(e) {{}}

    console.log('[Network Monitor] Deep hooks installed (URL+OkHttp+HttpURLConnection+SSLSocket)');
}});
"""


def _generate_mitm_execution_plan(
    target_package: str,
    adb_status: dict,
    frida_status: dict,
    mitm_status: dict,
    ssl_bypass_script: str,
    duration: int,
) -> Dict[str, Any]:
    """环境不完整时生成离线执行计划"""
    steps = []
    missing = []

    if not adb_status.get("connected"):
        missing.append("ADB设备")
        steps.append("1. 启动Android模拟器或连接真机: `adb devices`")

    if not frida_status.get("running"):
        missing.append("Frida/stnel server")
        steps.append(
            "2. 启动stnel server: `adb push sentinel-server /data/local/tmp/ && "
            "adb shell '/data/local/tmp/sentinel-server -l 0.0.0.0:38042 &'`"
        )

    if not mitm_status.get("installed"):
        missing.append("mitmproxy")
        steps.append("3. 安装mitmproxy: `pip install mitmproxy`")

    steps.extend(
        [
            "4. 设置代理: `adb shell settings put global http_proxy <host_ip>:8080`",
            "5. 安装CA证书到设备系统信任: `adb push ~/.mitmproxy/mitmproxy-ca-cert.cer /sdcard/`",
            f"6. 启动mitmproxy: `mitmdump -p 8080 --set confdir=~/.mitmproxy -w traffic_{target_package}.flow`",
            f"7. 注入Frida bypass: `frida -U -l ssl_bypass.js -f {target_package}`",
            f"8. 等待{duration}秒后查看抓包结果",
        ]
    )

    return {
        "success": True,
        "mode": "offline_plan",
        "target_package": target_package,
        "missing_components": missing,
        "adb_status": adb_status,
        "frida_status": frida_status,
        "mitm_status": mitm_status,
        "execution_plan": steps,
        "ssl_bypass_script": ssl_bypass_script,
        "ssl_bypass_script_length": len(ssl_bypass_script),
        "estimated_duration_sec": duration,
        "note": "环境不完整,已生成手动执行计划和SSL bypass脚本",
    }


def _execute_mitm_capture(
    target_package: str,
    apk_path: str,
    duration: int,
    ssl_bypass: bool,
    ssl_bypass_script: str,
    filter_media: bool,
) -> Dict[str, Any]:
    """在线模式: 实际执行MitM抓包"""

    captured_requests = []
    errors = []

    # 1. 保存SSL bypass脚本到临时文件
    bypass_script_path = None
    if ssl_bypass and ssl_bypass_script:
        bypass_script_path = os.path.join(
            tempfile.gettempdir(), f"ssl_bypass_{target_package.replace('.', '_')}.js"
        )
        with open(bypass_script_path, "w", encoding="utf-8") as f:
            f.write(ssl_bypass_script)

    # 2. 设置设备代理
    try:
        subprocess.run(
            ["adb", "shell", "settings", "put", "global", "http_proxy", "10.0.2.2:8080"],
            capture_output=True,
            timeout=5,
        )
    except Exception as e:
        errors.append(f"设置代理失败: {e}")

    # 3. 启动mitmdump后台进程
    flow_file = os.path.join(
        tempfile.gettempdir(), f"mitm_{target_package}_{int(time.time())}.flow"
    )
    mitm_proc = None
    try:
        mitm_proc = subprocess.Popen(
            ["mitmdump", "-p", "8080", "-w", flow_file, "--set", "flow_detail=0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except Exception as e:
        errors.append(f"启动mitmproxy失败: {e}")

    # 4. 注入Frida脚本并启动App
    frida_proc = None
    hook_output = []
    if bypass_script_path:
        try:
            frida_cmd = ["frida", "-U", "-l", bypass_script_path, "-f", target_package]
            frida_proc = subprocess.Popen(
                frida_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except Exception as e:
            errors.append(f"Frida注入失败: {e}")

    # 5. 等待抓包
    time.sleep(min(duration, 120))

    # 6. 停止抓包
    if frida_proc:
        frida_proc.terminate()
        try:
            stdout, stderr = frida_proc.communicate(timeout=5)
            hook_output = [
                l for l in stdout.decode(errors="replace").split("\n") if "[SSL Bypass]" in l
            ]
        except subprocess.TimeoutExpired:
            frida_proc.kill()

    if mitm_proc:
        mitm_proc.terminate()
        try:
            mitm_proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()

    # 7. 清除代理
    try:
        subprocess.run(
            ["adb", "shell", "settings", "put", "global", "http_proxy", ":0"],
            capture_output=True,
            timeout=5,
        )
    except Exception:
        pass

    # 8. 解析flow文件
    traffic_summary = _parse_mitm_flow(flow_file, filter_media)

    # 9. 清理临时文件
    if bypass_script_path and os.path.exists(bypass_script_path):
        os.unlink(bypass_script_path)

    # iter32 R2: 深度网络安全分析 — 集成 NetworkHookManager 分析能力
    deep_analysis = _deep_analyze_network_traffic(traffic_summary)

    return {
        "success": True,
        "mode": "live_capture",
        "target_package": target_package,
        "duration_sec": duration,
        "flow_file": flow_file,
        "ssl_bypass_hooks": len(hook_output),
        "ssl_bypass_log": hook_output[:10],
        "requests_captured": traffic_summary.get("total_requests", 0),
        "unique_domains": traffic_summary.get("unique_domains", []),
        "api_endpoints": traffic_summary.get("api_endpoints", []),
        "auth_headers": traffic_summary.get("auth_headers", []),
        "sensitive_params": traffic_summary.get("sensitive_params", []),
        "protocols": traffic_summary.get("protocols", {}),
        "deep_analysis": deep_analysis,
        "errors": errors,
    }


def _deep_analyze_network_traffic(traffic_summary: Dict[str, Any]) -> Dict[str, Any]:
    """
    深度网络安全分析 — 集成 NetworkHookManager 分析方法 (iter32 R2).

    对抓包结果进行:
    - HTTP/HTTPS比例分析 (未加密请求风险)
    - 恶意/可疑域名检测
    - 敏感数据传输检测 (credentials/tokens/PII)
    - SSL/TLS版本评估
    - 综合安全评级
    """
    vulnerabilities: List[Dict[str, Any]] = []
    risk_score = 0.0

    domains = traffic_summary.get("unique_domains", [])
    endpoints = traffic_summary.get("api_endpoints", [])
    protocols = traffic_summary.get("protocols", {})
    auth_headers = traffic_summary.get("auth_headers", [])
    sensitive_params = traffic_summary.get("sensitive_params", [])
    total_requests = traffic_summary.get("total_requests", 0)

    # 1. 未加密流量检测
    http_count = protocols.get("http", 0)
    https_count = protocols.get("https", 0)
    if http_count > 0:
        ratio = http_count / max(total_requests, 1) * 100
        vulnerabilities.append(
            {
                "type": "unencrypted_traffic",
                "severity": "high" if ratio > 30 else "medium",
                "detail": f"{http_count}/{total_requests} 请求使用HTTP明文 ({ratio:.0f}%)",
                "recommendation": "强制使用HTTPS + HSTS头",
            }
        )
        risk_score += min(ratio / 10, 4.0)

    # 2. 可疑域名检测 (集成NetworkHookManager的suspicious_domains)
    suspicious_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".buzz", ".club"}
    suspicious_keywords = {"track", "analytics", "ad", "log", "stat", "beacon", "pixel"}
    for domain in domains:
        domain_lower = domain.lower() if isinstance(domain, str) else ""
        # 检查可疑TLD
        for tld in suspicious_tlds:
            if domain_lower.endswith(tld):
                vulnerabilities.append(
                    {
                        "type": "suspicious_domain",
                        "severity": "medium",
                        "detail": f"可疑TLD域名: {domain}",
                        "recommendation": "验证域名合法性",
                    }
                )
                risk_score += 1.0
                break
        # 检查追踪关键词
        for kw in suspicious_keywords:
            if kw in domain_lower:
                vulnerabilities.append(
                    {
                        "type": "tracking_domain",
                        "severity": "low",
                        "detail": f"疑似追踪域名: {domain} (含'{kw}')",
                    }
                )
                risk_score += 0.5
                break

    # 3. 敏感参数传输检测
    if sensitive_params:
        for param in sensitive_params[:5]:
            vulnerabilities.append(
                {
                    "type": "sensitive_data_leak",
                    "severity": "high",
                    "detail": f"敏感参数在请求中传输: {param}",
                    "recommendation": "加密传输敏感数据，使用请求体而非URL参数",
                }
            )
        risk_score += min(len(sensitive_params) * 1.5, 5.0)

    # 4. 认证信息评估
    if auth_headers:
        basic_auth = [h for h in auth_headers if isinstance(h, str) and "Basic" in h]
        if basic_auth:
            vulnerabilities.append(
                {
                    "type": "weak_authentication",
                    "severity": "high",
                    "detail": f"使用HTTP Basic认证({len(basic_auth)}处)",
                    "recommendation": "升级为Bearer Token或OAuth2",
                }
            )
            risk_score += 2.0

    # 5. 整体评级
    risk_score = min(risk_score, 10.0)
    security_level = (
        "critical"
        if risk_score >= 8.0
        else "high"
        if risk_score >= 6.0
        else "medium"
        if risk_score >= 3.0
        else "low"
    )

    return {
        "security_level": security_level,
        "risk_score": round(risk_score, 1),
        "vulnerability_count": len(vulnerabilities),
        "vulnerabilities": vulnerabilities[:20],
        "protocol_distribution": {
            "http": http_count,
            "https": https_count,
            "other": total_requests - http_count - https_count,
            "encryption_rate": f"{https_count / max(total_requests, 1) * 100:.0f}%",
        },
        "domain_analysis": {
            "total_domains": len(domains),
            "suspicious_count": sum(1 for v in vulnerabilities if v["type"] == "suspicious_domain"),
            "tracking_count": sum(1 for v in vulnerabilities if v["type"] == "tracking_domain"),
        },
    }


def _parse_mitm_flow(flow_file: str, filter_media: bool) -> Dict[str, Any]:
    """解析mitmproxy flow文件提取关键信息"""
    result = {
        "total_requests": 0,
        "unique_domains": [],
        "api_endpoints": [],
        "auth_headers": [],
        "sensitive_params": [],
        "protocols": {},
    }

    if not flow_file or not os.path.exists(flow_file):
        return result

    # 尝试用mitmproxy API解析
    try:
        from mitmproxy import io as mio
        from mitmproxy.exceptions import FlowReadException

        domains = set()
        endpoints = []
        auth_headers = []
        sensitive_params = []
        protocol_count = {}

        # 媒体MIME类型过滤
        media_types = {
            "image/",
            "video/",
            "audio/",
            "font/",
            "application/octet-stream",
        }

        with open(flow_file, "rb") as f:
            freader = mio.FlowReader(f)
            for flow in freader.stream():
                result["total_requests"] += 1

                if not hasattr(flow, "request"):
                    continue

                req = flow.request
                resp = getattr(flow, "response", None)

                # 过滤媒体
                if filter_media and resp:
                    content_type = resp.headers.get("content-type", "")
                    if any(mt in content_type for mt in media_types):
                        continue

                # 域名收集
                domains.add(req.host)

                # API端点
                if req.path and not req.path.endswith(
                    (".js", ".css", ".png", ".jpg", ".gif", ".ico", ".woff", ".ttf")
                ):
                    endpoints.append(
                        {
                            "method": req.method,
                            "url": f"{req.scheme}://{req.host}{req.path}",
                            "status": resp.status_code if resp else None,
                            "content_type": resp.headers.get("content-type", "") if resp else "",
                        }
                    )

                # 认证头
                for h in ("Authorization", "X-Token", "Cookie", "X-Api-Key"):
                    val = req.headers.get(h)
                    if val:
                        auth_headers.append(
                            {
                                "header": h,
                                "value": val[:50] + "..." if len(val) > 50 else val,
                                "domain": req.host,
                            }
                        )

                # 敏感参数
                sensitive_keys = {
                    "password",
                    "passwd",
                    "token",
                    "secret",
                    "key",
                    "api_key",
                    "access_token",
                    "refresh_token",
                    "session",
                    "auth",
                }
                for k, v in (req.query or {}).items():
                    if any(sk in k.lower() for sk in sensitive_keys):
                        sensitive_params.append(
                            {
                                "param": k,
                                "value": v[:30] + "..." if len(v) > 30 else v,
                                "url": f"{req.host}{req.path}",
                            }
                        )

                # 协议统计
                scheme = req.scheme.upper()
                protocol_count[scheme] = protocol_count.get(scheme, 0) + 1

        result["unique_domains"] = sorted(domains)[:20]
        result["api_endpoints"] = endpoints[:30]
        result["auth_headers"] = auth_headers[:10]
        result["sensitive_params"] = sensitive_params[:10]
        result["protocols"] = protocol_count

    except ImportError:
        result["parse_error"] = "mitmproxy库未安装, 无法解析flow文件"
    except Exception as e:
        result["parse_error"] = f"解析失败: {e!s}"

    return result


# =============================================================================
# iter65 R2-13: Device Farm适配器 — 云设备农场API抽象层
# =============================================================================

# 支持的Device Farm提供商
