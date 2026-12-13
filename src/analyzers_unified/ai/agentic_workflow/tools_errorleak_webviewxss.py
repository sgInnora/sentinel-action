#!/usr/bin/env python3
"""
Error Handling Leak & WebView XSS/Injection (iter30 C98)
========================================================

2 tools:
  - audit_error_handling_leaks: Detect stack trace exposure in production,
    verbose error messages with internal paths, exception type disclosure,
    debug error handlers left enabled, and SQL error message leakage.
  - detect_webview_xss_injection: Find WebView JavaScript injection via
    addJavascriptInterface, loadUrl with user input, evaluateJavascript
    with unsanitized data, HTML injection in loadData, and DOM XSS
    via postMessage.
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

# Backend integration: APK analyzer + security rules (Batch3)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES = True
except ImportError:
    _HAS_SECURITY_RULES = False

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
# Error Handling / Information Leak Patterns
# ──────────────────────────────────────────────────────────────

ERROR_LEAK_DEX_PATTERNS = {
    "stack_trace_exposure": {
        "pattern": rb"(?:printStackTrace|getStackTrace|Throwable\.toString|Exception\.getMessage)[^\x00]{0,300}(?:response|send|write|output|display|show|Toast|Log\.|println)[^\x00]{0,200}(?!BuildConfig\.DEBUG|isDebugMode|isDebuggable|debug)",
        "severity": "high",
        "cwe": "CWE-209",
        "description": "Stack trace exposed in production (exception details sent to UI/response without debug guard, revealing internals)",
    },
    "verbose_error_message": {
        "pattern": rb"(?:catch|exception|error|Exception|Throwable)[^\x00]{0,300}(?:getMessage|getLocalizedMessage|toString)[^\x00]{0,200}(?:response|body|json|send|write|display|show)[^\x00]{0,200}(?!sanitize|generic|friendly|mask|redact)",
        "severity": "high",
        "cwe": "CWE-209",
        "description": "Verbose error message in response (raw exception messages returned to client revealing internal paths/classes)",
    },
    "sql_error_leak": {
        "pattern": rb"(?:SQLException|SQLiteException|database|query|cursor)[^\x00]{0,300}(?:getMessage|toString|printStackTrace)[^\x00]{0,200}(?:response|send|write|output|display|Log\.|println)",
        "severity": "high",
        "cwe": "CWE-209",
        "description": "SQL error message leaked (database exception details expose table/column names and query structure)",
    },
    "debug_error_handler": {
        "pattern": rb"(?:setDefaultUncaughtExceptionHandler|Thread\.setDefaultUncaughtExceptionHandler|UncaughtExceptionHandler)[^\x00]{0,300}(?:send|upload|log|write|save|report)[^\x00]{0,200}(?!BuildConfig\.DEBUG|isDebug|release|production)",
        "severity": "medium",
        "cwe": "CWE-489",
        "description": "Debug error handler in production (uncaught exception handler sends full crash data without build type check)",
    },
    "internal_path_leak": {
        "pattern": rb"(?:/data/data/|/storage/emulated/|/sdcard/|/system/|com\.android\.internal)[^\x00]{0,200}(?:response|body|json|send|write|output|display|error|message|exception)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Internal path leaked in error (filesystem paths or internal Android packages exposed in error responses)",
    },
}

ERROR_LEAK_SAFE_PATTERNS = {
    "generic_error": rb"(?:genericError|friendlyMessage|userMessage|sanitizeError|ERROR_GENERIC|GENERIC_ERROR)[^\x00]{0,200}(?:response|send|return|display|show)",
    "error_sanitizer": rb"(?:sanitize|redact|mask|filter|clean)[^\x00]{0,200}(?:error|exception|message|stackTrace|response)",
    "debug_guard_error": rb"(?:BuildConfig\.DEBUG|isDebuggable|isDebugMode)[^\x00]{0,200}(?:printStackTrace|stackTrace|verbose|detailed|debug)",
}


class AuditErrorLeakInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectWebViewXssInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_error_handling_leaks", args_schema=AuditErrorLeakInput)
@standardize_tool_output
def audit_error_handling_leaks(apk_path: str) -> Dict[str, Any]:
    """Audit error handling for information leakage. Detects stack trace
    exposure in production, verbose error messages with internal details,
    SQL error leakage, debug error handlers left enabled, and internal
    path disclosure.

    Maps to CWE-209 (Error Message Information Leak), CWE-489 (Active
    Debug Code), CWE-200 (Information Exposure).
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
    for name, info in ERROR_LEAK_DEX_PATTERNS.items():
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
    for name, pattern in ERROR_LEAK_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_generic_error = any(s["pattern"] == "generic_error" for s in safe_patterns)
    has_error_sanitizer = any(s["pattern"] == "error_sanitizer" for s in safe_patterns)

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
        "tool": "audit_error_handling_leaks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_generic_error": has_generic_error,
        "has_error_sanitizer": has_error_sanitizer,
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

    if any(v["vulnerability"] == "stack_trace_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Never expose stack traces in production responses; gate verbose error output behind BuildConfig.DEBUG"
        )
    if any(v["vulnerability"] == "verbose_error_message" for v in vulnerabilities):
        result["remediation"].append(
            "Return generic error messages to users; log detailed exceptions server-side only with correlation IDs"
        )
    if any(v["vulnerability"] == "sql_error_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Catch SQLExceptions and return generic database error; never expose table/column names or query structure"
        )
    if any(v["vulnerability"] == "debug_error_handler" for v in vulnerabilities):
        result["remediation"].append(
            "Guard UncaughtExceptionHandler with BuildConfig.DEBUG; use crash reporting SDKs that strip PII in release"
        )
    if any(v["vulnerability"] == "internal_path_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Sanitize error responses to remove internal filesystem paths and package names before sending to client"
        )

    # Backend integration (quality deepening)
    if _HAS_APK_ANALYZER:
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
    ArtifactRegistry.register("audit_error_handling_leaks", result)
    return result


# ──────────────────────────────────────────────────────────────
# WebView XSS / JavaScript Injection Patterns
# ──────────────────────────────────────────────────────────────

WEBVIEW_XSS_DEX_PATTERNS = {
    "js_interface_injection": {
        "pattern": rb"(?:addJavascriptInterface|@JavascriptInterface)[^\x00]{0,300}(?:WebView|webView|loadUrl|evaluateJavascript)[^\x00]{0,200}(?!removeJavascriptInterface|@TargetApi|Build\.VERSION|SDK_INT)",
        "severity": "critical",
        "cwe": "CWE-79",
        "description": "JavaScript interface injection (addJavascriptInterface exposes Java methods to WebView JS; RCE on API < 17)",
    },
    "loadurl_user_input": {
        "pattern": rb"(?:loadUrl|loadData|loadDataWithBaseURL)[^\x00]{0,300}(?:getIntent|getExtra|getQueryParameter|getUserInput|editText|getText|getStringExtra)[^\x00]{0,200}(?!sanitize|encode|escape|validate|whitelist|allowedUrl)",
        "severity": "critical",
        "cwe": "CWE-79",
        "description": "WebView loadUrl with user input (unsanitized user data passed to loadUrl enables JavaScript injection)",
    },
    "evaluate_js_unsanitized": {
        "pattern": rb"(?:evaluateJavascript|loadUrl.*javascript:)[^\x00]{0,300}(?:String\.format|concat|\+|append|StringBuilder|interpolate)[^\x00]{0,200}(?!encode|escape|sanitize|JsonUtils|JSONObject|quote)",
        "severity": "high",
        "cwe": "CWE-79",
        "description": "evaluateJavascript with unsanitized data (string concatenation in JS evaluation enables DOM XSS)",
    },
    "html_injection_loaddata": {
        "pattern": rb"(?:loadData|loadDataWithBaseURL)[^\x00]{0,300}(?:text/html|text/xml|application/xhtml)[^\x00]{0,200}(?:getIntent|getExtra|getUserInput|concat|\+|format)[^\x00]{0,200}(?!encode|escape|sanitize)",
        "severity": "high",
        "cwe": "CWE-79",
        "description": "HTML injection via loadData (user-controlled HTML loaded into WebView without encoding)",
    },
    "postmessage_no_origin": {
        "pattern": rb"(?:postMessage|onMessage|WebMessagePort|WebMessageCallback)[^\x00]{0,300}(?:receive|handle|process|evaluate|execute)[^\x00]{0,200}(?!origin|sourceOrigin|checkOrigin|verifyOrigin|allowedOrigin)",
        "severity": "high",
        "cwe": "CWE-346",
        "description": "postMessage without origin validation (WebView message handler processes messages from any origin)",
    },
}

WEBVIEW_XSS_SAFE_PATTERNS = {
    "input_sanitization": rb"(?:sanitize|htmlEncode|escapeHtml|TextUtils\.htmlEncode|URLEncoder\.encode|StringEscapeUtils)[^\x00]{0,200}(?:input|data|content|value|param|query)",
    "csp_header": rb"(?:Content-Security-Policy|CSP|script-src|default-src)[^\x00]{0,200}(?:self|nonce|strict-dynamic|header|meta|response)",
    "origin_check": rb"(?:checkOrigin|verifyOrigin|allowedOrigin|sourceOrigin|origin\.equals|getOrigin)[^\x00]{0,200}(?:validate|verify|check|compare|match|whitelist)",
}


@tool("detect_webview_xss_injection", args_schema=DetectWebViewXssInput)
@standardize_tool_output
def detect_webview_xss_injection(apk_path: str) -> Dict[str, Any]:
    """Detect WebView XSS and JavaScript injection vulnerabilities.
    Finds addJavascriptInterface misuse, loadUrl with user input,
    evaluateJavascript with unsanitized data, HTML injection via
    loadData, and postMessage without origin validation.

    Maps to CWE-79 (XSS), CWE-346 (Origin Validation Error).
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
    for name, info in WEBVIEW_XSS_DEX_PATTERNS.items():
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
    for name, pattern in WEBVIEW_XSS_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_input_sanitization = any(s["pattern"] == "input_sanitization" for s in safe_patterns)
    has_csp = any(s["pattern"] == "csp_header" for s in safe_patterns)
    has_origin_check = any(s["pattern"] == "origin_check" for s in safe_patterns)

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
        "tool": "detect_webview_xss_injection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_input_sanitization": has_input_sanitization,
        "has_csp": has_csp,
        "has_origin_check": has_origin_check,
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

    if any(v["vulnerability"] == "js_interface_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Remove addJavascriptInterface on API < 17; use @JavascriptInterface annotation and restrict exposed methods"
        )
    if any(v["vulnerability"] == "loadurl_user_input" for v in vulnerabilities):
        result["remediation"].append(
            "Never pass user input directly to loadUrl; validate against URL whitelist and sanitize all parameters"
        )
    if any(v["vulnerability"] == "evaluate_js_unsanitized" for v in vulnerabilities):
        result["remediation"].append(
            "Use JSON serialization (JSONObject) instead of string concatenation for evaluateJavascript parameters"
        )
    if any(v["vulnerability"] == "html_injection_loaddata" for v in vulnerabilities):
        result["remediation"].append(
            "HTML-encode all user-controlled data before passing to loadData; use TextUtils.htmlEncode()"
        )
    if any(v["vulnerability"] == "postmessage_no_origin" for v in vulnerabilities):
        result["remediation"].append(
            "Validate message origin in WebMessageCallback; only process messages from whitelisted origins"
        )

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES:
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
    ArtifactRegistry.register("detect_webview_xss_injection", result)
    return result
