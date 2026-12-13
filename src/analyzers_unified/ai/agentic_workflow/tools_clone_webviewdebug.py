#!/usr/bin/env python3
"""
App Cloning / Multi-Instance & WebView Remote Debugging (iter30 C95)
====================================================================

2 tools:
  - detect_app_cloning_risks: Find susceptibility to app cloning via
    VirtualApp/Parallel Space, dual-app environment detection gaps,
    shared data leakage between cloned instances, and missing clone
    detection mechanisms.
  - audit_webview_remote_debugging: Detect WebView.setWebContentsDebuggingEnabled(true),
    Chrome DevTools exposure in production, remote debugging port open,
    WebView JavaScript console access, and debug bridge left enabled.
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
# App Cloning / Multi-Instance Detection Patterns
# ──────────────────────────────────────────────────────────────

CLONE_DEX_PATTERNS = {
    "no_clone_detection": {
        "pattern": rb"(?:getApplicationContext|getPackageName|getFilesDir|getDataDir)[^\x00]{0,300}(?:SharedPreferences|database|SQLite|credential|token|key)[^\x00]{0,200}(?!virtualApp|parallelSpace|cloneDetect|multiInstance|isDualApp)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "No app cloning detection (app does not detect VirtualApp/Parallel Space cloning, allowing session hijacking)",
    },
    "virtualapp_susceptible": {
        "pattern": rb"(?:getApplicationInfo|getPackageManager|packageName)[^\x00]{0,300}(?:com\.lbe|io\.virtualapp|com\.parallel|com\.ludashi|com\.bly\.duel|com\.excelliance)[^\x00]{0,200}(?!block|reject|detect|alert)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "VirtualApp/Parallel Space references without blocking (app may be vulnerable to cloning via known dual-app frameworks)",
    },
    "shared_storage_clone_leak": {
        "pattern": rb"(?:getExternalStorage|DIRECTORY_DOCUMENTS|Environment\.getExternal|ContentResolver)[^\x00]{0,300}(?:token|session|credential|password|key|auth)[^\x00]{0,200}(?:write|save|store|put|insert)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Sensitive data in shared storage accessible to cloned apps (credentials stored where clone instances can read them)",
    },
    "process_name_spoofable": {
        "pattern": rb"(?:getRunningAppProcesses|ActivityManager|getProcessName)[^\x00]{0,300}(?:check|verify|validate|compare)[^\x00]{0,200}(?!uid|userId|getCallingUid|Binder\.getCallingUid)",
        "severity": "medium",
        "cwe": "CWE-290",
        "description": "Process identity check without UID validation (process name can be spoofed by cloning frameworks)",
    },
    "account_no_device_bind": {
        "pattern": rb"(?:login|authenticate|signIn|createAccount)[^\x00]{0,300}(?:username|email|phone|credential)[^\x00]{0,200}(?!deviceId|ANDROID_ID|fingerprint|attestation|SafetyNet|PlayIntegrity)",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Account not bound to device identity (login works in cloned app without device binding verification)",
    },
}

CLONE_SAFE_PATTERNS = {
    "clone_detection": rb"(?:virtualApp|parallelSpace|isDualApp|isClonedApp|cloneDetect|multiInstance)[^\x00]{0,200}(?:check|detect|block|reject|exit|finish)",
    "device_binding": rb"(?:ANDROID_ID|deviceId|fingerprint|SafetyNet|PlayIntegrity|attestation)[^\x00]{0,200}(?:bind|verify|check|validate|register)",
    "uid_verification": rb"(?:Binder\.getCallingUid|getCallingPid|checkCallingPermission|enforceCallingPermission)[^\x00]{0,200}(?:verify|check|match|compare|enforce)",
}


class DetectCloneInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditWebViewDebugInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_app_cloning_risks", args_schema=DetectCloneInput)
@standardize_tool_output
def detect_app_cloning_risks(apk_path: str) -> Dict[str, Any]:
    """Detect app cloning and multi-instance security risks. Finds
    missing clone detection, VirtualApp/Parallel Space susceptibility,
    shared storage leakage to clones, spoofable process identity,
    and accounts without device binding.

    Maps to CWE-284 (Improper Access Control), CWE-312 (Cleartext Storage),
    CWE-290 (Authentication Bypass by Spoofing).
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
    for name, info in CLONE_DEX_PATTERNS.items():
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
    for name, pattern in CLONE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_clone_detection = any(s["pattern"] == "clone_detection" for s in safe_patterns)
    has_device_binding = any(s["pattern"] == "device_binding" for s in safe_patterns)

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
        "tool": "detect_app_cloning_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_clone_detection": has_clone_detection,
        "has_device_binding": has_device_binding,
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

    if any(v["vulnerability"] == "no_clone_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Implement clone detection by checking for VirtualApp/Parallel Space packages and abnormal data directory paths"
        )
    if any(v["vulnerability"] == "shared_storage_clone_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Store sensitive data only in app-private internal storage; never use external storage for credentials or tokens"
        )
    if any(v["vulnerability"] == "account_no_device_bind" for v in vulnerabilities):
        result["remediation"].append(
            "Bind user sessions to device identity using Play Integrity API or ANDROID_ID; invalidate sessions on device change"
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
    ArtifactRegistry.register("detect_app_cloning_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# WebView Remote Debugging Security Patterns
# ──────────────────────────────────────────────────────────────

WEBVIEW_DEBUG_DEX_PATTERNS = {
    "webcontents_debug_enabled": {
        "pattern": rb"(?:setWebContentsDebuggingEnabled|WebView\.setWebContentsDebugging)[^\x00]{0,200}(?:true|1|enable)",
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "WebView remote debugging enabled in production (setWebContentsDebuggingEnabled(true) exposes DOM/JS to Chrome DevTools)",
    },
    "devtools_port_exposed": {
        "pattern": rb"(?:devtools|chrome-devtools|debugger|remote-debugging-port|inspect)[^\x00]{0,300}(?:9222|9229|8080|port|listen|bind|socket|server)",
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "Chrome DevTools debugging port exposed (remote debugging server accessible on network for WebView inspection)",
    },
    "js_console_production": {
        "pattern": rb"(?:WebChromeClient|onConsoleMessage|console\.log|console\.error)[^\x00]{0,300}(?:Log\.|println|System\.out|write|send|broadcast)[^\x00]{0,200}(?!BuildConfig\.DEBUG|isDebugMode|isDebuggable)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "WebView JavaScript console output in production (JS console messages forwarded to Logcat without debug guard)",
    },
    "debug_bridge_enabled": {
        "pattern": rb"(?:android\.os\.Debug|Debug\.isDebuggerConnected|Debug\.waitForDebugger|debuggable)[^\x00]{0,300}(?:attach|connect|enable|wait|true)[^\x00]{0,200}(?!BuildConfig\.DEBUG|isDebug|assert|test)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "Debug bridge left enabled in release build (debugger attachment allowed without build type check)",
    },
    "webview_file_access_debug": {
        "pattern": rb"(?:setAllowFileAccess|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs)[^\x00]{0,200}(?:true|1|enable)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "WebView file access enabled (local file system accessible from WebView JavaScript, enabling data exfiltration)",
    },
}

WEBVIEW_DEBUG_SAFE_PATTERNS = {
    "debug_guard": rb"(?:BuildConfig\.DEBUG|isDebuggable|isDebugMode)[^\x00]{0,200}(?:setWebContentsDebugging|debug|devtools|console)",
    "file_access_disabled": rb"(?:setAllowFileAccess|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs)[^\x00]{0,200}(?:false|0|disable)",
    "webview_hardened": rb"(?:WebSettings|getSettings)[^\x00]{0,200}(?:setJavaScriptEnabled\(false\)|setAllowFileAccess\(false\)|setSafeBrowsingEnabled\(true\))",
}


@tool("audit_webview_remote_debugging", args_schema=AuditWebViewDebugInput)
@standardize_tool_output
def audit_webview_remote_debugging(apk_path: str) -> Dict[str, Any]:
    """Audit WebView remote debugging security. Detects
    setWebContentsDebuggingEnabled(true), Chrome DevTools port exposure,
    JS console output in production, debug bridge left enabled, and
    WebView file access without restriction.

    Maps to CWE-489 (Active Debug Code), CWE-532 (Log Exposure),
    CWE-200 (Information Exposure).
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
    for name, info in WEBVIEW_DEBUG_DEX_PATTERNS.items():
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
    for name, pattern in WEBVIEW_DEBUG_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_debug_guard = any(s["pattern"] == "debug_guard" for s in safe_patterns)
    has_file_access_disabled = any(s["pattern"] == "file_access_disabled" for s in safe_patterns)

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
        "tool": "audit_webview_remote_debugging",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_debug_guard": has_debug_guard,
        "has_file_access_disabled": has_file_access_disabled,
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

    if any(v["vulnerability"] == "webcontents_debug_enabled" for v in vulnerabilities):
        result["remediation"].append(
            "Gate WebView.setWebContentsDebuggingEnabled behind BuildConfig.DEBUG; never enable in release builds"
        )
    if any(v["vulnerability"] == "devtools_port_exposed" for v in vulnerabilities):
        result["remediation"].append(
            "Remove all DevTools/remote-debugging-port references from production builds; restrict debugging to USB-connected development"
        )
    if any(v["vulnerability"] == "webview_file_access_debug" for v in vulnerabilities):
        result["remediation"].append(
            "Set setAllowFileAccess(false) and setAllowUniversalAccessFromFileURLs(false) on all production WebView instances"
        )
    if any(v["vulnerability"] == "js_console_production" for v in vulnerabilities):
        result["remediation"].append(
            "Override WebChromeClient.onConsoleMessage to suppress in release; guard all JS console forwarding with BuildConfig.DEBUG"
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
    ArtifactRegistry.register("audit_webview_remote_debugging", result)
    return result
