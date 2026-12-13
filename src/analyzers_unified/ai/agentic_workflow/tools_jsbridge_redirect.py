#!/usr/bin/env python3
"""
WebView JS Bridge Security & Intent Redirection Detection (iter30 C50)
=======================================================================

2 tools:
  - audit_jsbridge_security: Detect insecure @JavascriptInterface methods,
    addJavascriptInterface misuse, file:// access, eval injection, and
    cross-origin data leakage in WebView JS bridges.
  - detect_intent_redirection: Find intent redirection vulnerabilities where
    untrusted input controls intent destinations, enabling privilege escalation
    and unauthorized component access.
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
# JS Bridge Patterns
# ──────────────────────────────────────────────────────────────

JSBRIDGE_USAGE_PATTERNS = {
    "add_js_interface": {
        "pattern": rb"addJavascriptInterface\(",
        "severity": "high",
        "description": "Exposes Java object to JavaScript",
    },
    "js_interface_annotation": {
        "pattern": rb"@JavascriptInterface",
        "severity": "medium",
        "description": "Method exposed to JavaScript via annotation",
    },
    "evaluate_javascript": {
        "pattern": rb"evaluateJavascript\(|loadUrl\(.*javascript:",
        "severity": "medium",
        "description": "JavaScript evaluation from Java",
    },
    "web_message_port": {
        "pattern": rb"WebMessagePort|createWebMessageChannel|postWebMessage",
        "severity": "low",
        "description": "WebMessagePort communication (safer API)",
    },
}

JSBRIDGE_VULN_PATTERNS = {
    "file_access_enabled": {
        "pattern": rb"setAllowFileAccess\(true\)|setAllowFileAccessFromFileURLs\(true\)|setAllowUniversalAccessFromFileURLs\(true\)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "File access enabled in WebView (file:// URI exploitation)",
    },
    "js_enabled_no_restrict": {
        "pattern": rb"setJavaScriptEnabled\(true\)(?![\s\S]{0,500}setAllowFileAccess\(false\))",
        "severity": "high",
        "cwe": "CWE-79",
        "description": "JavaScript enabled without file access restriction",
    },
    "js_interface_below_17": {
        "pattern": rb"addJavascriptInterface\((?!.*@JavascriptInterface)",
        "severity": "critical",
        "cwe": "CWE-749",
        "description": "addJavascriptInterface without @JavascriptInterface (RCE on Android <4.2)",
    },
    "eval_user_input": {
        "pattern": rb"evaluateJavascript\([^)]*\+|loadUrl\(.*javascript:.*\+",
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "JavaScript evaluation with concatenated user input (injection)",
    },
    "cors_bypass": {
        "pattern": rb"setAllowUniversalAccessFromFileURLs\(true\)",
        "severity": "critical",
        "cwe": "CWE-346",
        "description": "Universal file URL access (CORS bypass)",
    },
    "mixed_content": {
        "pattern": rb"MIXED_CONTENT_ALWAYS_ALLOW|setMixedContentMode\(0\)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Mixed content allowed (HTTP resources in HTTPS pages)",
    },
    "dom_storage_sensitive": {
        "pattern": rb"setDomStorageEnabled\(true\)[\s\S]{0,500}(?:password|token|secret|key)",
        "severity": "high",
        "cwe": "CWE-922",
        "description": "DOM storage enabled with sensitive data nearby",
    },
    "webview_debug": {
        "pattern": rb"setWebContentsDebuggingEnabled\(true\)|WebView\.setWebContentsDebuggingEnabled",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "WebView debugging enabled in production",
    },
}


class AuditJSBridgeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectIntentRedirectInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_jsbridge_security", args_schema=AuditJSBridgeInput)
@standardize_tool_output
def audit_jsbridge_security(apk_path: str) -> Dict[str, Any]:
    """Audit WebView JavaScript bridge for security vulnerabilities. Detects
    addJavascriptInterface misuse, file:// access exploitation, JS eval injection,
    CORS bypass, mixed content, DOM storage leakage, and WebView debug mode.

    Maps to CWE-79 (XSS), CWE-94 (Code Injection), CWE-749 (Exposed Dangerous Method),
    CWE-200 (Info Exposure), CWE-346 (Origin Validation).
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

    # JS bridge usage
    usage_findings: List[Dict[str, Any]] = []
    has_jsbridge = False
    for name, info in JSBRIDGE_USAGE_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            has_jsbridge = True
            usage_findings.append(
                {
                    "pattern": name,
                    "count": len(matches),
                    "severity": info["severity"],
                    "description": info["description"],
                }
            )

    # Vulnerability scan
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in JSBRIDGE_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 3:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities or has_jsbridge:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_jsbridge_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_jsbridge": has_jsbridge,
        "usage_patterns": usage_findings,
        "vulnerabilities": vulnerabilities,
        "remediation": [],
        "stats": {
            "jsbridge_patterns": len(usage_findings),
            "vulnerabilities": len(vulnerabilities),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "file_access_enabled" for v in vulnerabilities):
        result["remediation"].append(
            "Disable file access: setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false)"
        )
    if any(v["vulnerability"] == "eval_user_input" for v in vulnerabilities):
        result["remediation"].append(
            "Never concatenate user input in evaluateJavascript(); sanitize all inputs"
        )
    if any(v["vulnerability"] == "webview_debug" for v in vulnerabilities):
        result["remediation"].append(
            "Disable WebView debugging in production builds (setWebContentsDebuggingEnabled(false))"
        )
    if any(v["vulnerability"] == "mixed_content" for v in vulnerabilities):
        result["remediation"].append(
            "Set MIXED_CONTENT_NEVER_ALLOW to prevent HTTP resource loading in HTTPS pages"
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
    ArtifactRegistry.register("audit_jsbridge_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Intent Redirection Patterns
# ──────────────────────────────────────────────────────────────

INTENT_REDIRECT_PATTERNS = {
    "getparcelable_intent": {
        "pattern": rb"getParcelableExtra\([^)]*\)[\s\S]{0,300}startActivity|getIntent\(\)[\s\S]{0,500}getParcelable[\s\S]{0,300}startActivity",
        "severity": "critical",
        "cwe": "CWE-940",
        "description": "Intent from extras used to start activity (intent redirection)",
    },
    "intent_from_extras": {
        "pattern": rb"getParcelableExtra\([^)]*intent|getParcelableExtra\([^)]*Intent",
        "severity": "high",
        "cwe": "CWE-940",
        "description": "Extracting Intent from parcelable extras (redirection source)",
    },
    "startactivity_dynamic": {
        "pattern": rb"startActivity\([^)]*getIntent|startActivity\([^)]*extras|startActivityForResult\([^)]*getIntent",
        "severity": "high",
        "cwe": "CWE-940",
        "description": "startActivity with dynamically constructed intent",
    },
    "setclass_from_input": {
        "pattern": rb"Intent\([^)]*\)[\s\S]{0,300}setClassName\([^)]*getString|setComponent\([^)]*getString",
        "severity": "critical",
        "cwe": "CWE-940",
        "description": "Component set from string input (arbitrary component launch)",
    },
    "implicit_forward": {
        "pattern": rb"getIntent\(\)[\s\S]{0,300}setAction\([^)]*getString|setAction\([^)]*getExtra",
        "severity": "high",
        "cwe": "CWE-940",
        "description": "Intent action set from external input (implicit forwarding)",
    },
    "data_uri_redirect": {
        "pattern": rb"getIntent\(\)[\s\S]{0,300}getData\(\)[\s\S]{0,300}startActivity|Uri\.parse\([^)]*getString[^)]*\)[\s\S]{0,300}startActivity",
        "severity": "high",
        "cwe": "CWE-601",
        "description": "URI from intent data used to redirect (open redirect)",
    },
    "pending_intent_redirect": {
        "pattern": rb"PendingIntent\.getActivity\([^)]*getParcelable|send\([^)]*getParcelable",
        "severity": "critical",
        "cwe": "CWE-940",
        "description": "PendingIntent created from untrusted parcelable (privilege escalation)",
    },
}

# Exported component patterns that amplify redirection risk
EXPORTED_PATTERNS = {
    "exported_activity": rb"<activity[^>]*android:exported\s*=\s*\"true\"",
    "exported_service": rb"<service[^>]*android:exported\s*=\s*\"true\"",
}


@tool("detect_intent_redirection", args_schema=DetectIntentRedirectInput)
@standardize_tool_output
def detect_intent_redirection(apk_path: str) -> Dict[str, Any]:
    """Detect intent redirection vulnerabilities where untrusted input controls
    intent destinations. Finds getParcelableExtra→startActivity chains,
    dynamic component resolution from string input, URI-based open redirects,
    and PendingIntent privilege escalation.

    Maps to CWE-940 (Improper Verification of Source) and CWE-601 (Open Redirect).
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

    # Scan intent redirection patterns
    redirect_findings: List[Dict[str, Any]] = []
    for name, info in INTENT_REDIRECT_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            redirect_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Check exported components (amplifies risk)
    exported_count = 0
    for name, pattern in EXPORTED_PATTERNS.items():
        matches = re.findall(pattern, manifest_data)
        exported_count += len(matches)

    critical_count = sum(1 for f in redirect_findings if f["severity"] == "critical")
    high_count = sum(1 for f in redirect_findings if f["severity"] == "high")

    if critical_count >= 2 or (critical_count >= 1 and exported_count >= 3):
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif redirect_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_intent_redirection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "redirect_findings": redirect_findings,
        "exported_components": exported_count,
        "remediation": [],
        "stats": {
            "redirect_patterns": len(redirect_findings),
            "critical": critical_count,
            "high": high_count,
            "exported_components": exported_count,
        },
    }

    if any(f["pattern"] == "getparcelable_intent" for f in redirect_findings):
        result["remediation"].append(
            "Validate intent from getParcelableExtra before startActivity; check component package matches own package"
        )
    if any(f["pattern"] == "setclass_from_input" for f in redirect_findings):
        result["remediation"].append(
            "Never set component class name from external input; use allowlist of permitted components"
        )
    if any(f["pattern"] == "data_uri_redirect" for f in redirect_findings):
        result["remediation"].append(
            "Validate URI scheme and host before using intent data for navigation"
        )
    if exported_count > 5 and redirect_findings:
        result["remediation"].append(
            f"Reduce exported components ({exported_count} found); each exported component amplifies redirection attack surface"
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
    ArtifactRegistry.register("detect_intent_redirection", result)
    return result
