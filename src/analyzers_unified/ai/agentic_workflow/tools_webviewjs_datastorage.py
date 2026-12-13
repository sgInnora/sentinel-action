#!/usr/bin/env python3
"""
WebView JS Interface Injection & Insecure Data Storage (iter30 C89)
===================================================================

2 tools:
  - detect_webview_js_interface_injection: Find @JavascriptInterface
    methods exposing sensitive native functionality, addJavascriptInterface
    on API<17 (CVE-2012-6636), evaluateJavascript with untrusted input,
    JavaScript-to-native bridge data leakage, and WebView XSS patterns.
  - audit_insecure_data_storage: Detect insecure SharedPreferences
    (MODE_WORLD_READABLE/WRITABLE), external storage of sensitive data,
    world-readable file permissions, unencrypted database storage, and
    temporary file credential leakage.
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
# WebView JavaScript Interface Injection Patterns
# ──────────────────────────────────────────────────────────────

WEBVIEWJS_DEX_PATTERNS = {
    "jsinterface_sensitive_method": {
        "pattern": rb"(?:@JavascriptInterface|addJavascriptInterface)[^\x00]{0,300}(?:exec|execute|Runtime|ProcessBuilder|system|shell|command|su\b|chmod)",
        "severity": "critical",
        "cwe": "CWE-749",
        "description": "JavascriptInterface exposes command execution (JavaScript can invoke native exec/shell commands)",
    },
    "jsinterface_file_access": {
        "pattern": rb"(?:@JavascriptInterface|addJavascriptInterface)[^\x00]{0,300}(?:readFile|writeFile|FileInputStream|FileOutputStream|openFile|getAssets|SharedPreferences)",
        "severity": "high",
        "cwe": "CWE-749",
        "description": "JavascriptInterface exposes file system access (JavaScript can read/write local files)",
    },
    "jsinterface_api17_vuln": {
        "pattern": rb"(?:addJavascriptInterface)[^\x00]{0,300}(?:WebView|webView|mWebView)[^\x00]{0,200}(?!@JavascriptInterface|targetSdkVersion.*[2-9][0-9]|minSdkVersion.*1[7-9])",
        "severity": "critical",
        "cwe": "CWE-749",
        "description": "addJavascriptInterface without @JavascriptInterface annotation (pre-API 17 RCE via reflection)",
    },
    "evaluate_js_untrusted": {
        "pattern": rb"(?:evaluateJavascript|loadUrl.*javascript:)[^\x00]{0,300}(?:intent|getExtra|getQueryParameter|SharedPreferences|getString|userInput|param)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "evaluateJavascript with untrusted input (JavaScript injection via Intent extras or URL parameters)",
    },
    "webview_xss_pattern": {
        "pattern": rb"(?:loadData|loadDataWithBaseURL|loadUrl)[^\x00]{0,300}(?:text/html|<script|<img|<iframe|onerror|onload)[^\x00]{0,200}(?:intent|getExtra|input|param|user)",
        "severity": "high",
        "cwe": "CWE-79",
        "description": "WebView XSS via loadData (HTML content from untrusted source loaded without sanitization)",
    },
    "js_bridge_data_leak": {
        "pattern": rb"(?:@JavascriptInterface|addJavascriptInterface)[^\x00]{0,300}(?:getToken|getSession|getPassword|getCredential|getApiKey|getSecret|getUserInfo)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "JavaScript bridge leaks credentials (native methods expose tokens/passwords to WebView JavaScript)",
    },
}

WEBVIEWJS_SAFE_PATTERNS = {
    "webview_url_whitelist": rb"(?:shouldOverrideUrlLoading|WebViewClient)[^\x00]{0,200}(?:whitelist|allowedDomains|contains|startsWith|matches|host\.equals)",
    "csp_header": rb"(?:Content-Security-Policy|meta.*csp|X-Content-Type-Options)[^\x00]{0,200}(?:script-src|default-src|frame-src)",
    "webview_safe_settings": rb"(?:setJavaScriptEnabled\(false\)|setAllowFileAccess\(false\)|setAllowUniversalAccessFromFileURLs\(false\))",
}


class DetectWebViewJsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditDataStorageInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_webview_js_interface_injection", args_schema=DetectWebViewJsInput)
@standardize_tool_output
def detect_webview_js_interface_injection(apk_path: str) -> Dict[str, Any]:
    """Detect WebView JavaScript interface injection vulnerabilities. Finds
    @JavascriptInterface methods exposing exec/file access, pre-API 17
    addJavascriptInterface RCE, evaluateJavascript with untrusted input,
    WebView XSS via loadData, and credential-leaking bridge methods.

    Maps to CWE-749 (Exposed Dangerous Method), CWE-94 (Code Injection),
    CWE-79 (XSS), CWE-200 (Info Exposure).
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
    for name, info in WEBVIEWJS_DEX_PATTERNS.items():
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
    for name, pattern in WEBVIEWJS_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_url_whitelist = any(s["pattern"] == "webview_url_whitelist" for s in safe_patterns)
    has_safe_settings = any(s["pattern"] == "webview_safe_settings" for s in safe_patterns)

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
        "tool": "detect_webview_js_interface_injection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_url_whitelist": has_url_whitelist,
        "has_safe_settings": has_safe_settings,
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

    if any(v["vulnerability"] == "jsinterface_sensitive_method" for v in vulnerabilities):
        result["remediation"].append(
            "Remove @JavascriptInterface methods that expose exec/shell; whitelist safe native operations only"
        )
    if any(v["vulnerability"] == "evaluate_js_untrusted" for v in vulnerabilities):
        result["remediation"].append(
            "Never pass Intent extras or URL params to evaluateJavascript; sanitize all JavaScript input"
        )
    if any(v["vulnerability"] == "js_bridge_data_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Do not expose getToken/getPassword via @JavascriptInterface; use secure postMessage bridges instead"
        )
    if any(v["vulnerability"] == "webview_xss_pattern" for v in vulnerabilities):
        result["remediation"].append(
            "Sanitize HTML content before loadData; use Content-Security-Policy headers in WebView responses"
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
    ArtifactRegistry.register("detect_webview_js_interface_injection", result)
    return result


# ──────────────────────────────────────────────────────────────
# Insecure Data Storage / File Permission Patterns
# ──────────────────────────────────────────────────────────────

DATASTORAGE_DEX_PATTERNS = {
    "world_readable_prefs": {
        "pattern": rb"(?:getSharedPreferences|openFileOutput)[^\x00]{0,200}(?:MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|0x0001|0x0002)",
        "severity": "critical",
        "cwe": "CWE-732",
        "description": "SharedPreferences/file with world-readable permission (any app can read sensitive stored data)",
    },
    "external_storage_sensitive": {
        "pattern": rb"(?:getExternalStorage|getExternalFilesDir|Environment\.getExternal|DIRECTORY_DOWNLOADS)[^\x00]{0,300}(?:password|token|key|secret|credential|session|auth|jwt|cookie)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "Sensitive data stored on external storage (SD card data accessible to all apps)",
    },
    "unencrypted_database": {
        "pattern": rb"(?:SQLiteOpenHelper|SQLiteDatabase|Room\.databaseBuilder)[^\x00]{0,300}(?:openOrCreateDatabase|getWritableDatabase|build)[^\x00]{0,200}(?:password|token|credential|key|secret|ssn|card)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Sensitive data in unencrypted SQLite database (credentials stored without SQLCipher encryption)",
    },
    "temp_file_credential": {
        "pattern": rb"(?:createTempFile|File\.createTempFile|getCacheDir|getTempDir)[^\x00]{0,300}(?:password|token|key|credential|secret|session)[^\x00]{0,200}(?:write|store|save|put|append)",
        "severity": "high",
        "cwe": "CWE-377",
        "description": "Credentials written to temporary files (temp files may persist and be readable by other apps)",
    },
    "plaintext_prefs_sensitive": {
        "pattern": rb"(?:SharedPreferences|putString|edit\(\)\.put)[^\x00]{0,300}(?:password|passwd|pin|secret_key|private_key|access_token|refresh_token|session_id|credit_card)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Sensitive data in plaintext SharedPreferences (passwords/tokens stored without encryption)",
    },
    "file_mode_insecure": {
        "pattern": rb"(?:openFileOutput|FileOutputStream|chmod)[^\x00]{0,200}(?:0666|0777|MODE_PRIVATE.*false|world|readable|writable|everyone)",
        "severity": "high",
        "cwe": "CWE-732",
        "description": "Insecure file permissions (files created with world-accessible permissions)",
    },
}

DATASTORAGE_SAFE_PATTERNS = {
    "encrypted_shared_prefs": rb"(?:EncryptedSharedPreferences|MasterKey|MasterKeys|AndroidKeyStore)[^\x00]{0,200}(?:create|getInstance|defaultMasterKey)",
    "sqlcipher_usage": rb"(?:SQLCipher|net\.sqlcipher|SQLiteDatabase\.loadLibs|openOrCreateDatabase)[^\x00]{0,200}(?:password|passphrase|key|encrypt)",
    "internal_storage_only": rb"(?:getFilesDir|openFileOutput|MODE_PRIVATE)[^\x00]{0,200}(?:write|store|save|create)",
}


@tool("audit_insecure_data_storage", args_schema=AuditDataStorageInput)
@standardize_tool_output
def audit_insecure_data_storage(apk_path: str) -> Dict[str, Any]:
    """Audit insecure data storage patterns. Detects world-readable
    SharedPreferences, sensitive data on external storage, unencrypted
    SQLite databases with credentials, temporary file credential leakage,
    plaintext sensitive SharedPreferences, and insecure file permissions.

    Maps to CWE-312 (Cleartext Storage), CWE-732 (Incorrect Permission),
    CWE-377 (Insecure Temporary File).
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
    for name, info in DATASTORAGE_DEX_PATTERNS.items():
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
    for name, pattern in DATASTORAGE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_encrypted_prefs = any(s["pattern"] == "encrypted_shared_prefs" for s in safe_patterns)
    has_sqlcipher = any(s["pattern"] == "sqlcipher_usage" for s in safe_patterns)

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
        "tool": "audit_insecure_data_storage",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_encrypted_prefs": has_encrypted_prefs,
        "has_sqlcipher": has_sqlcipher,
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

    if any(v["vulnerability"] == "world_readable_prefs" for v in vulnerabilities):
        result["remediation"].append(
            "Use MODE_PRIVATE for all SharedPreferences; MODE_WORLD_READABLE/WRITABLE are deprecated and insecure"
        )
    if any(v["vulnerability"] == "external_storage_sensitive" for v in vulnerabilities):
        result["remediation"].append(
            "Never store sensitive data on external storage; use internal storage with EncryptedSharedPreferences"
        )
    if any(v["vulnerability"] == "unencrypted_database" for v in vulnerabilities):
        result["remediation"].append(
            "Use SQLCipher for databases containing sensitive data; encrypt at rest with Android Keystore-derived keys"
        )
    if any(v["vulnerability"] == "plaintext_prefs_sensitive" for v in vulnerabilities):
        result["remediation"].append(
            "Migrate to EncryptedSharedPreferences for all credentials/tokens; never store passwords in plaintext prefs"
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
    ArtifactRegistry.register("audit_insecure_data_storage", result)
    return result
