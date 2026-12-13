#!/usr/bin/env python3
"""
Cross-Platform Bridge Security & Kotlin Coroutine Leak Detection (iter30 C82)
==============================================================================

2 tools:
  - audit_crossplatform_bridge_security: Audit Flutter MethodChannel,
    React Native NativeModule, and Xamarin JNI bridge for unvalidated
    message handling, JavaScript-to-native injection, platform channel
    data exposure, and cross-framework serialization attacks.
  - detect_coroutine_scope_leak: Find Kotlin coroutine security issues
    including GlobalScope abuse for sensitive operations, scope leak
    after Activity/Fragment destruction, runBlocking on main thread,
    and unhandled coroutine exception exposure.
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
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES_ENGINE = True
except ImportError:
    _HAS_SECURITY_RULES_ENGINE = False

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
# Cross-Platform Bridge Security Patterns
# ──────────────────────────────────────────────────────────────

BRIDGE_DEX_PATTERNS = {
    "flutter_method_channel_unvalidated": {
        "pattern": rb"(?:MethodChannel|FlutterMethodChannel|BasicMessageChannel)[^\x00]{0,300}(?:setMethodCallHandler|invokeMethod|send)[^\x00]{0,200}(?:result\.success|result\.error)",
        "severity": "high",
        "cwe": "CWE-20",
        "description": "Flutter MethodChannel without input validation (unvalidated native-to-Dart bridge calls)",
    },
    "flutter_event_channel_leak": {
        "pattern": rb"(?:EventChannel|EventChannel\.StreamHandler)[^\x00]{0,300}(?:onListen|onCancel|EventSink)[^\x00]{0,200}(?:password|token|secret|key|credential)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Flutter EventChannel exposing sensitive data (credentials streamed via platform channel)",
    },
    "react_native_bridge_inject": {
        "pattern": rb"(?:ReactMethod|NativeModule|@ReactMethod)[^\x00]{0,300}(?:ReadableMap|ReadableArray|Callback|Promise)[^\x00]{0,200}(?:exec|eval|loadUrl|Runtime)",
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "React Native bridge command injection (NativeModule method exposes exec/eval to JavaScript)",
    },
    "react_native_js_eval": {
        "pattern": rb"(?:CatalystInstance|ReactContext|JSBundleLoader)[^\x00]{0,300}(?:evaluateJavascript|loadScript|loadBundle)[^\x00]{0,200}(?:http|file|content)",
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "React Native JavaScript bundle loading from untrusted source (remote code execution)",
    },
    "xamarin_jni_bridge": {
        "pattern": rb"(?:Mono\.Android|MonoPackageManager|JNIEnv)[^\x00]{0,300}(?:CallObjectMethod|CallVoidMethod|RegisterNatives)[^\x00]{0,200}(?:password|secret|token)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Xamarin JNI bridge exposing sensitive data (Mono runtime to Java bridge data leak)",
    },
    "cordova_plugin_abuse": {
        "pattern": rb"(?:CordovaPlugin|CordovaWebView|CordovaInterface)[^\x00]{0,300}(?:execute|sendPluginResult|loadUrl)[^\x00]{0,200}(?:javascript:|file://|content://)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "Cordova plugin command execution (JavaScript to native bridge with file/content URI access)",
    },
}

BRIDGE_SAFE_PATTERNS = {
    "bridge_input_validation": rb"(?:MethodChannel|NativeModule|ReactMethod)[^\x00]{0,200}(?:validate|sanitize|check|verify|instanceof)",
    "secure_platform_channel": rb"(?:BinaryMessenger|FlutterEngine)[^\x00]{0,200}(?:encrypt|SecretKey|Cipher|hmac)",
    "bridge_error_handling": rb"(?:result\.error|callback\.invoke|Promise\.reject)[^\x00]{0,200}(?:catch|try|exception|finally)",
}


class AuditBridgeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectCoroutineInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_crossplatform_bridge_security", args_schema=AuditBridgeInput)
@standardize_tool_output
def audit_crossplatform_bridge_security(apk_path: str) -> Dict[str, Any]:
    """Audit cross-platform framework bridge security. Detects Flutter
    MethodChannel/EventChannel data exposure, React Native NativeModule
    injection, JavaScript bundle loading from untrusted sources, Xamarin
    JNI bridge leaks, and Cordova plugin command execution.

    Maps to CWE-20 (Input Validation), CWE-200 (Info Exposure),
    CWE-94 (Code Injection).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in BRIDGE_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in BRIDGE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_input_validation = any(s["pattern"] == "bridge_input_validation" for s in safe_patterns)
    has_error_handling = any(s["pattern"] == "bridge_error_handling" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_crossplatform_bridge_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_input_validation": has_input_validation,
        "has_error_handling": has_error_handling,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "flutter_method_channel_unvalidated" for v in vulnerabilities):
        result["remediation"].append(
            "Validate all MethodChannel arguments on the native side; never trust Dart-supplied data without type checking"
        )
    if any(v["vulnerability"] == "react_native_bridge_inject" for v in vulnerabilities):
        result["remediation"].append(
            "Never expose exec/eval/loadUrl via @ReactMethod; whitelist allowed native operations in bridge"
        )
    if any(v["vulnerability"] == "react_native_js_eval" for v in vulnerabilities):
        result["remediation"].append(
            "Load JavaScript bundles only from verified local assets; never load from http/content URIs"
        )
    if any(v["vulnerability"] == "cordova_plugin_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Restrict CordovaPlugin.execute to whitelisted commands; validate all URI schemes in plugin calls"
        )

    # Backend integration (quality deepening)
    if _HAS_ENHANCED_BINARY_ANALYZER:
        try:
            _be = EnhancedBinaryAnalyzer()
            _br = _be.analyze_file(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_crossplatform_bridge_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Kotlin Coroutine Scope Leak / GlobalScope Patterns
# ──────────────────────────────────────────────────────────────

COROUTINE_DEX_PATTERNS = {
    "globalscope_sensitive": {
        "pattern": rb"GlobalScope[^\x00]{0,300}(?:launch|async)[^\x00]{0,200}(?:password|token|secret|credential|encrypt|decrypt|login|auth)",
        "severity": "high",
        "cwe": "CWE-404",
        "description": "GlobalScope with sensitive operation (unbound coroutine runs beyond lifecycle with credentials)",
    },
    "scope_leak_activity": {
        "pattern": rb"(?:lifecycleScope|viewModelScope|CoroutineScope)[^\x00]{0,300}(?:launch|async)[^\x00]{0,200}(?:network|http|retrofit|okhttp|socket)",
        "severity": "medium",
        "cwe": "CWE-404",
        "description": "Coroutine scope with network call (potential leak if scope outlives Activity/Fragment)",
    },
    "runblocking_main": {
        "pattern": rb"runBlocking[^\x00]{0,300}(?:Dispatchers\.Main|MainScope|main\s*\{)[^\x00]{0,200}(?:suspend|delay|await)",
        "severity": "high",
        "cwe": "CWE-400",
        "description": "runBlocking on main thread (deadlock risk blocking UI thread with suspend function)",
    },
    "unhandled_exception": {
        "pattern": rb"(?:CoroutineScope|launch|async)[^\x00]{0,300}(?:Dispatchers\.IO|Dispatchers\.Default)[^\x00]{0,200}(?:throw|Exception|error)[^\x00]{0,100}(?!CoroutineExceptionHandler)",
        "severity": "medium",
        "cwe": "CWE-755",
        "description": "Coroutine without exception handler (unhandled exception may crash app or leak error details)",
    },
    "async_credential_race": {
        "pattern": rb"(?:async|launch)[^\x00]{0,300}(?:SharedPreferences|SQLite|Room|getSharedPreferences)[^\x00]{0,200}(?:put|edit|insert|delete)[^\x00]{0,100}(?:await|join)",
        "severity": "high",
        "cwe": "CWE-362",
        "description": "Concurrent coroutine credential access (race condition on shared storage without synchronization)",
    },
}

COROUTINE_SAFE_PATTERNS = {
    "structured_concurrency": rb"(?:viewModelScope|lifecycleScope|repeatOnLifecycle)[^\x00]{0,200}(?:launch|collect|launchIn)",
    "exception_handler": rb"CoroutineExceptionHandler[^\x00]{0,200}(?:context|handler|install|plus)",
    "scope_cancellation": rb"(?:cancel|cancelChildren|isActive|ensureActive)[^\x00]{0,200}(?:CoroutineScope|Job|SupervisorJob)",
}


@tool("detect_coroutine_scope_leak", args_schema=DetectCoroutineInput)
@standardize_tool_output
def detect_coroutine_scope_leak(apk_path: str) -> Dict[str, Any]:
    """Detect Kotlin coroutine security issues. Finds GlobalScope abuse
    with sensitive operations, coroutine scope leaks beyond Activity
    lifecycle, runBlocking on main thread deadlocks, unhandled exception
    exposure, and concurrent credential access race conditions.

    Maps to CWE-404 (Resource Release), CWE-400 (Resource Consumption),
    CWE-755 (Error Handling), CWE-362 (Race Condition).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in COROUTINE_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in COROUTINE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_structured = any(s["pattern"] == "structured_concurrency" for s in safe_patterns)
    has_exception_handler = any(s["pattern"] == "exception_handler" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_coroutine_scope_leak",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_structured_concurrency": has_structured,
        "has_exception_handler": has_exception_handler,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "globalscope_sensitive" for v in vulnerabilities):
        result["remediation"].append(
            "Replace GlobalScope with viewModelScope or lifecycleScope for sensitive operations; ensure proper cancellation"
        )
    if any(v["vulnerability"] == "runblocking_main" for v in vulnerabilities):
        result["remediation"].append(
            "Never use runBlocking on Dispatchers.Main; use lifecycleScope.launch or withContext for async work"
        )
    if any(v["vulnerability"] == "async_credential_race" for v in vulnerabilities):
        result["remediation"].append(
            "Use Mutex or synchronized access for concurrent SharedPreferences writes; prefer DataStore with coroutine safety"
        )

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES_ENGINE:
        try:
            _be = SecurityRulesEngine()
            _br = _be.scan_apk(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_coroutine_scope_leak", result)
    return result
