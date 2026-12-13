#!/usr/bin/env python3
"""
Log Data Leakage & WebSocket Security Audit (iter30 C47)
=========================================================

2 tools:
  - scan_log_data_leakage: Detect sensitive data in Log.d/Log.v/Log.e calls
    including credentials, tokens, PII, and financial data. CWE-532.
  - audit_websocket_security: Deep WebSocket audit for origin validation,
    message injection, unencrypted channels, and authentication gaps.
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_ENDPOINT_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_ENDPOINT_DISCOVERY = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# Log Leakage Patterns
# ──────────────────────────────────────────────────────────────

LOG_METHOD_PATTERNS = {
    "log_verbose": {
        "pattern": rb"Log\.v\(|log\.verbose|VERBOSE",
        "level": "verbose",
        "severity": "low",
    },
    "log_debug": {
        "pattern": rb"Log\.d\(|log\.debug|DEBUG.*log",
        "level": "debug",
        "severity": "low",
    },
    "log_info": {"pattern": rb"Log\.i\(|log\.info", "level": "info", "severity": "low"},
    "log_warn": {"pattern": rb"Log\.w\(|log\.warn", "level": "warn", "severity": "medium"},
    "log_error": {"pattern": rb"Log\.e\(|log\.error", "level": "error", "severity": "medium"},
    "println": {
        "pattern": rb"System\.out\.println|System\.err\.println",
        "level": "stdout",
        "severity": "medium",
    },
    "timber": {
        "pattern": rb"Timber\.d\(|Timber\.v\(|Timber\.i\(|Timber\.w\(|Timber\.e\(",
        "level": "timber",
        "severity": "low",
    },
    "logcat_write": {
        "pattern": rb"__android_log_print|__android_log_write",
        "level": "native",
        "severity": "medium",
    },
}

# Sensitive data that should never appear in logs
LOG_SENSITIVE_PATTERNS = {
    "credential_in_log": {
        "pattern": rb"[Ll]og\.\w\([^)]*(?:password|passwd|pwd|secret|credential)[^)]*\)",
        "data_type": "credential",
        "severity": "critical",
        "cwe": "CWE-532",
    },
    "token_in_log": {
        "pattern": rb"[Ll]og\.\w\([^)]*(?:token|bearer|api[_-]?key|access[_-]?key|auth[_-]?key)[^)]*\)",
        "data_type": "token",
        "severity": "critical",
        "cwe": "CWE-532",
    },
    "pii_in_log": {
        "pattern": rb"[Ll]og\.\w\([^)]*(?:email|phone|ssn|social.*security|national.*id|passport)[^)]*\)",
        "data_type": "pii",
        "severity": "high",
        "cwe": "CWE-532",
    },
    "financial_in_log": {
        "pattern": rb"[Ll]og\.\w\([^)]*(?:card.*number|cvv|account.*number|routing.*number|iban)[^)]*\)",
        "data_type": "financial",
        "severity": "critical",
        "cwe": "CWE-532",
    },
    "crypto_in_log": {
        "pattern": rb"[Ll]og\.\w\([^)]*(?:private.*key|secret.*key|mnemonic|seed.*phrase)[^)]*\)",
        "data_type": "crypto_key",
        "severity": "critical",
        "cwe": "CWE-532",
    },
    "session_in_log": {
        "pattern": rb"[Ll]og\.\w\([^)]*(?:session.*id|cookie|jsessionid|csrf.*token)[^)]*\)",
        "data_type": "session",
        "severity": "high",
        "cwe": "CWE-532",
    },
    "url_with_params": {
        "pattern": rb"[Ll]og\.\w\([^)]*https?://[^)]*[?&](?:token|key|secret|auth)[^)]*\)",
        "data_type": "url_leak",
        "severity": "high",
        "cwe": "CWE-532",
    },
    "stacktrace_leak": {
        "pattern": rb"(?:printStackTrace|getStackTrace|Throwable.*log)",
        "data_type": "stacktrace",
        "severity": "medium",
        "cwe": "CWE-209",
    },
}

# Permission patterns related to log access
LOG_PERMISSION_PATTERNS = {
    "read_logs": {
        "pattern": rb"READ_LOGS",
        "severity": "high",
        "description": "Can read other app logs",
    },
    "write_secure": {
        "pattern": rb"WRITE_SECURE_SETTINGS",
        "severity": "critical",
        "description": "Can modify secure settings",
    },
}


class ScanLogLeakageInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditWebSocketInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


# ──────────────────────────────────────────────────────────────
# Tool 1: scan_log_data_leakage
# ──────────────────────────────────────────────────────────────


@tool("scan_log_data_leakage", args_schema=ScanLogLeakageInput)
@standardize_tool_output
def scan_log_data_leakage(apk_path: str) -> Dict[str, Any]:
    """Scan APK for sensitive data leakage through logging (Log.d/v/i/w/e,
    System.out.println, Timber, native __android_log). Detects credentials,
    tokens, PII, financial data, crypto keys, and session IDs in log calls.

    Also checks for READ_LOGS permission and excessive verbose/debug logging
    in release builds. Maps to CWE-532 (Information Exposure Through Log Files).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                if name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = manifest_data + dex_data

    # Scan log method usage
    log_usage: List[Dict[str, Any]] = []
    total_log_calls = 0
    for name, info in LOG_METHOD_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            count = len(matches)
            total_log_calls += count
            log_usage.append(
                {
                    "method": name,
                    "level": info["level"],
                    "count": count,
                    "severity": info["severity"],
                }
            )

    # Scan for sensitive data in logs
    sensitive_leaks: List[Dict[str, Any]] = []
    for name, info in LOG_SENSITIVE_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            sensitive_leaks.append(
                {
                    "pattern": name,
                    "data_type": info["data_type"],
                    "count": len(matches),
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                }
            )

    # Check log permissions
    permission_findings: List[Dict[str, Any]] = []
    for name, info in LOG_PERMISSION_PATTERNS.items():
        if re.search(info["pattern"], combined):
            permission_findings.append(
                {
                    "permission": name,
                    "severity": info["severity"],
                    "description": info["description"],
                }
            )

    # Verbose/debug logging in release check
    verbose_count = sum(u["count"] for u in log_usage if u["level"] in ("verbose", "debug"))
    excessive_logging = verbose_count > 50

    # Risk assessment
    critical_leaks = sum(1 for l in sensitive_leaks if l["severity"] == "critical")
    high_leaks = sum(1 for l in sensitive_leaks if l["severity"] == "high")

    if critical_leaks >= 2 or (critical_leaks >= 1 and permission_findings):
        risk_level = "critical"
    elif critical_leaks >= 1 or high_leaks >= 2:
        risk_level = "high"
    elif high_leaks >= 1 or excessive_logging:
        risk_level = "medium"
    elif sensitive_leaks or log_usage:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "scan_log_data_leakage",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "log_usage": log_usage,
        "sensitive_leaks": sensitive_leaks,
        "log_permissions": permission_findings,
        "excessive_verbose_logging": excessive_logging,
        "remediation": [],
        "stats": {
            "total_log_calls": total_log_calls,
            "log_methods_used": len(log_usage),
            "sensitive_leak_types": len(sensitive_leaks),
            "critical_leaks": critical_leaks,
            "high_leaks": high_leaks,
            "verbose_debug_count": verbose_count,
        },
    }

    if sensitive_leaks:
        result["remediation"].append(
            "Remove sensitive data from all log statements; use ProGuard to strip Log.d/Log.v in release builds"
        )
    if excessive_logging:
        result["remediation"].append(
            f"Excessive verbose/debug logging ({verbose_count} calls) — strip with ProGuard rule: -assumenosideeffects class android.util.Log"
        )
    if permission_findings:
        result["remediation"].append(
            "READ_LOGS permission exposes other app logs — remove unless strictly necessary"
        )

    # Backend integration (quality deepening)
    if _HAS_A_P_K_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("scan_log_data_leakage", result)
    return result


# ──────────────────────────────────────────────────────────────
# WebSocket Security Patterns
# ──────────────────────────────────────────────────────────────

WEBSOCKET_PATTERNS = {
    "ws_unencrypted": {
        "pattern": rb"ws://[a-zA-Z0-9]",
        "severity": "high",
        "description": "Unencrypted WebSocket connection (ws://)",
    },
    "wss_encrypted": {
        "pattern": rb"wss://[a-zA-Z0-9]",
        "severity": "info",
        "description": "Encrypted WebSocket connection (wss://)",
    },
    "okhttp_websocket": {
        "pattern": rb"OkHttpClient.*WebSocket|WebSocketListener|newWebSocket",
        "severity": "info",
        "description": "OkHttp WebSocket client",
    },
    "java_websocket": {
        "pattern": rb"org\.java_websocket|WebSocketClient|WebSocketServer",
        "severity": "info",
        "description": "java-websocket library",
    },
    "socket_io": {
        "pattern": rb"socket\.io|io\.socket",
        "severity": "info",
        "description": "Socket.IO library",
    },
    "stomp_protocol": {
        "pattern": rb"STOMP|StompClient|StompCommand",
        "severity": "info",
        "description": "STOMP protocol over WebSocket",
    },
}

WEBSOCKET_VULN_PATTERNS = {
    "no_origin_check": {
        "pattern": rb"WebSocket(?!.*[Oo]rigin).*(?:connect|open|upgrade)",
        "severity": "high",
        "description": "WebSocket connection without Origin header validation",
        "cwe": "CWE-346",
    },
    "no_auth_header": {
        "pattern": rb"(?:WebSocket|newWebSocket)(?!.*(?:auth|token|Bearer|cookie|session)).*\(",
        "severity": "high",
        "description": "WebSocket without authentication header",
        "cwe": "CWE-306",
    },
    "message_no_validation": {
        "pattern": rb"onMessage\([^)]*\)\s*\{[^}]*(?:JSON\.parse|fromJson|deserialize)",
        "severity": "medium",
        "description": "WebSocket message deserialized without validation",
        "cwe": "CWE-20",
    },
    "ws_inject_risk": {
        "pattern": rb"WebSocket.*(?:send|write)\([^)]*(?:\+|concat|format|String\.valueOf)",
        "severity": "medium",
        "description": "WebSocket message constructed with string concatenation (injection risk)",
        "cwe": "CWE-113",
    },
    "no_close_handler": {
        "pattern": rb"WebSocket(?!.*onClos).*(?:connect|open)",
        "severity": "low",
        "description": "WebSocket without close/error handler (DoS risk)",
        "cwe": "CWE-404",
    },
    "plaintext_credential_ws": {
        "pattern": rb"(?:ws|WebSocket).*(?:password|credential|secret|api.*key)",
        "severity": "critical",
        "description": "Credentials transmitted over WebSocket",
        "cwe": "CWE-319",
    },
}

WEBSOCKET_CERT_PATTERNS = {
    "no_cert_pin": {
        "pattern": rb"WebSocket(?!.*CertificatePinner)(?!.*TrustManager).*connect",
        "severity": "medium",
        "description": "WebSocket without certificate pinning",
    },
    "trust_all_ws": {
        "pattern": rb"(?:TrustAll|AllowAll|ALLOW_ALL)[\s\S]{0,500}(?:WebSocket|wss?://)",
        "severity": "critical",
        "description": "WebSocket with trust-all certificates",
    },
}


# ──────────────────────────────────────────────────────────────
# Tool 2: audit_websocket_security
# ──────────────────────────────────────────────────────────────


@tool("audit_websocket_security", args_schema=AuditWebSocketInput)
@standardize_tool_output
def audit_websocket_security(apk_path: str) -> Dict[str, Any]:
    """Deep audit of WebSocket security. Detects unencrypted ws:// channels,
    missing Origin header validation, authentication gaps, message injection
    risk, certificate pinning bypass, and credential exposure over WebSocket.

    Covers OkHttp WebSocket, java-websocket, Socket.IO, and STOMP protocols.
    Maps to CWE-346 (Origin Validation), CWE-306 (Missing Auth), CWE-113 (Injection).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Detect WebSocket usage
    ws_usage: List[Dict[str, Any]] = []
    has_websocket = False
    for name, info in WEBSOCKET_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            has_websocket = True
            ws_usage.append(
                {
                    "library": name,
                    "count": len(matches),
                    "description": info["description"],
                }
            )

    if not has_websocket:
        result = {
            "tool": "audit_websocket_security",
            "apk_path": apk_path,
            "risk_level": "info",
            "has_websocket": False,
            "ws_usage": [],
            "vulnerabilities": [],
            "cert_findings": [],
            "stats": {"ws_libraries": 0, "vulnerabilities": 0},
            "summary": "No WebSocket usage detected in APK",
        }
        # Backend integration (quality deepening)
        if _HAS_API_ENDPOINT_DISCOVERY:
            try:
                _be = ApiEndpointDiscovery()
                _br = _be.discover(apk_path)
                if isinstance(_br, dict):
                    result.setdefault("backend_findings", []).extend(
                        _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                    )
                    result["backend_enhanced"] = True
            except Exception:
                pass
        ArtifactRegistry.register("audit_websocket_security", result)
        return result

    # Scan vulnerabilities
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in WEBSOCKET_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "description": info["description"],
                    "cwe": info["cwe"],
                }
            )

    # Certificate findings
    cert_findings: List[Dict[str, Any]] = []
    for name, info in WEBSOCKET_CERT_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            cert_findings.append(
                {
                    "finding": name,
                    "severity": info["severity"],
                    "description": info["description"],
                }
            )

    # Check encrypted vs unencrypted
    has_ws = any(u["library"] == "ws_unencrypted" for u in ws_usage)
    has_wss = any(u["library"] == "wss_encrypted" for u in ws_usage)

    # Risk assessment
    critical_vulns = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_vulns = sum(1 for v in vulnerabilities if v["severity"] == "high")
    critical_certs = sum(1 for c in cert_findings if c["severity"] == "critical")

    if critical_vulns >= 1 or critical_certs >= 1:
        risk_level = "critical"
    elif high_vulns >= 2 or (has_ws and not has_wss):
        risk_level = "high"
    elif high_vulns >= 1 or has_ws:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_websocket_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_websocket": True,
        "has_unencrypted_ws": has_ws,
        "has_encrypted_wss": has_wss,
        "ws_usage": ws_usage,
        "vulnerabilities": vulnerabilities,
        "cert_findings": cert_findings,
        "remediation": [],
        "stats": {
            "ws_libraries": len(ws_usage),
            "vulnerabilities": len(vulnerabilities),
            "cert_issues": len(cert_findings),
            "critical_vulns": critical_vulns,
            "high_vulns": high_vulns,
        },
    }

    if has_ws:
        result["remediation"].append(
            "Upgrade all ws:// to wss:// for encrypted WebSocket transport"
        )
    if any(v["vulnerability"] == "no_origin_check" for v in vulnerabilities):
        result["remediation"].append("Implement Origin header validation on WebSocket server")
    if any(v["vulnerability"] == "no_auth_header" for v in vulnerabilities):
        result["remediation"].append(
            "Add authentication (Bearer token or cookie) to WebSocket handshake"
        )
    if any(v["vulnerability"] == "plaintext_credential_ws" for v in vulnerabilities):
        result["remediation"].append(
            "Never transmit credentials in WebSocket messages — use secure auth tokens"
        )

    # Backend integration (quality deepening)
    if _HAS_API_ENDPOINT_DISCOVERY:
        try:
            _be = ApiEndpointDiscovery()
            _br = _be.discover(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_websocket_security", result)
    return result
