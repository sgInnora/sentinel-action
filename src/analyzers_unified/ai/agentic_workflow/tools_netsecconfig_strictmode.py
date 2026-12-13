#!/usr/bin/env python3
"""
Network Security Config Bypass & StrictMode Violations (iter30 C61)
====================================================================

2 tools:
  - audit_network_security_config: Deep audit of network_security_config.xml
    for cleartext permissiveness, debug trust anchors, pinning expiry,
    user CA trust, and programmatic TrustManager overrides.
  - detect_strictmode_anr_abuse: Detect StrictMode policy suppression,
    ANR weaponization vectors, main-thread I/O, and Intent flooding DoS.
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
# Network Security Config Patterns
# ──────────────────────────────────────────────────────────────

NETSEC_CONFIG_PATTERNS = {
    "cleartext_permitted": {
        "pattern": rb'cleartextTrafficPermitted\s*=\s*"true"',
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Cleartext HTTP traffic permitted (MitM/sniffing risk)",
    },
    "user_ca_trust": {
        "pattern": rb'<certificates\s+src\s*=\s*"user"',
        "severity": "high",
        "cwe": "CWE-295",
        "description": "User-installed CA certificates trusted (proxy interception enabled)",
    },
    "debug_trust_anchors": {
        "pattern": rb"<debug-overrides[^<]*<trust-anchors",
        "severity": "medium",
        "cwe": "CWE-295",
        "description": "Debug trust anchor overrides present (exploitable if debuggable=true)",
    },
    "pin_expiry_set": {
        "pattern": rb'<pin-set\s+expiration\s*=\s*"',
        "severity": "low",
        "cwe": "CWE-295",
        "description": "Certificate pin set with expiration (pins become invalid after date)",
    },
    "base_config_cleartext": {
        "pattern": rb'<base-config\s+cleartextTrafficPermitted\s*=\s*"true"',
        "severity": "critical",
        "cwe": "CWE-319",
        "description": "Base config allows cleartext for ALL domains (global MitM vulnerability)",
    },
}

NETSEC_DEX_PATTERNS = {
    "null_trust_manager": {
        "pattern": rb"SSLContext\.init\([^\)]*null[^\)]*TrustManager|X509TrustManager[^\x00]{0,300}checkServerTrusted[^\x00]{0,100}return",
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "Null/permissive TrustManager (accepts any certificate)",
    },
    "hostname_verifier_bypass": {
        "pattern": rb"(?:ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|HostnameVerifier[^\x00]{0,200}return\s+true)",
        "severity": "critical",
        "cwe": "CWE-297",
        "description": "Hostname verification disabled (certificate for wrong host accepted)",
    },
    "okhttp_pinner_override": {
        "pattern": rb"CertificatePinner\.DEFAULT|certificatePinner\(CertificatePinner\.Builder",
        "severity": "medium",
        "cwe": "CWE-295",
        "description": "OkHttp certificate pinner configured (verify pins match config)",
    },
    "webview_mixed_content": {
        "pattern": rb"MIXED_CONTENT_ALWAYS_ALLOW|setMixedContentMode",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "WebView allows mixed HTTP/HTTPS content (downgrade attack)",
    },
}

NETSEC_SAFE_PATTERNS = {
    "system_ca_only": rb'<certificates\s+src\s*=\s*"system"',
    "pin_set_present": rb"<pin-set[^>]*>[^<]*<pin\s+digest",
    "cleartext_denied": rb'cleartextTrafficPermitted\s*=\s*"false"',
}


class AuditNetSecInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectStrictModeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_network_security_config", args_schema=AuditNetSecInput)
@standardize_tool_output
def audit_network_security_config(apk_path: str) -> Dict[str, Any]:
    """Deep audit of Android Network Security Config. Detects cleartext
    traffic permission, user CA trust, debug overrides, pin expiry,
    null TrustManager, hostname verifier bypass, and mixed content.

    Maps to CWE-295 (Certificate Validation), CWE-297 (Hostname Mismatch),
    CWE-319 (Cleartext Transmission).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    config_data = b""
    manifest_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
                elif "network_security_config" in name:
                    config_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    has_config = len(config_data) > 0
    scan_data = config_data + manifest_data

    config_findings: List[Dict[str, Any]] = []
    for name, info in NETSEC_CONFIG_PATTERNS.items():
        if re.search(info["pattern"], scan_data, re.DOTALL | re.IGNORECASE):
            config_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in NETSEC_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in NETSEC_SAFE_PATTERNS.items():
        if re.search(pattern, scan_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_pinning = any(s["pattern"] == "pin_set_present" for s in safe_patterns)
    has_cleartext_denied = any(s["pattern"] == "cleartext_denied" for s in safe_patterns)

    all_findings = config_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_network_security_config",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_config": has_config,
        "has_pinning": has_pinning,
        "has_cleartext_denied": has_cleartext_denied,
        "config_findings": config_findings,
        "dex_findings": dex_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "config_findings": len(config_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "null_trust_manager" for f in dex_findings):
        result["remediation"].append(
            "Remove null/permissive TrustManager; use system default SSL validation"
        )
    if any(f["pattern"] == "hostname_verifier_bypass" for f in dex_findings):
        result["remediation"].append(
            "Remove ALLOW_ALL_HOSTNAME_VERIFIER; use OkHostnameVerifier or default verifier"
        )
    if any(f["pattern"] == "base_config_cleartext" for f in config_findings):
        result["remediation"].append(
            "Set cleartextTrafficPermitted=false in base-config; whitelist specific domains if needed"
        )
    if any(f["pattern"] == "user_ca_trust" for f in config_findings):
        result["remediation"].append(
            "Remove user CA trust from production config; only allow system CAs"
        )
    if not has_config:
        result["remediation"].append(
            "Add network_security_config.xml with explicit cleartext=false and certificate pins"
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
    ArtifactRegistry.register("audit_network_security_config", result)
    return result


# ──────────────────────────────────────────────────────────────
# StrictMode / ANR Abuse Patterns
# ──────────────────────────────────────────────────────────────

STRICTMODE_VULN_PATTERNS = {
    "strictmode_disabled": {
        "pattern": rb"StrictMode\.setThreadPolicy\([^\)]*permitAll\(\)",
        "severity": "medium",
        "cwe": "CWE-693",
        "description": "StrictMode permitAll() (masks main-thread violations)",
    },
    "strictmode_suppressed": {
        "pattern": rb"(?:catch|suppress)[^\x00]{0,200}(?:NetworkOnMainThread|StrictMode|DiskReadViolation)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "StrictMode violation suppressed in catch block (hidden I/O on main thread)",
    },
    "main_thread_network": {
        "pattern": rb"(?:HttpURLConnection|OkHttpClient|Retrofit)[^\x00]{0,300}(?:MainThread|UI_THREAD|Looper\.getMainLooper)",
        "severity": "high",
        "cwe": "CWE-400",
        "description": "Network call on main thread (ANR trigger / DoS vector)",
    },
    "main_thread_db": {
        "pattern": rb"(?:SQLiteDatabase|Room|ContentResolver)[^\x00]{0,300}(?:MainThread|runOnUiThread|getMainLooper)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Database operation on main thread (ANR trigger)",
    },
    "intent_flood_surface": {
        "pattern": rb"(?:onReceive|onStartCommand)[^\x00]{0,500}(?:while|for\s*\(|loop)[^\x00]{0,300}(?:sendBroadcast|startService|startActivity)",
        "severity": "high",
        "cwe": "CWE-400",
        "description": "Intent loop in receiver/service (DoS via Intent flooding)",
    },
    "death_penalty_crash": {
        "pattern": rb"penaltyDeath\(\)|penaltyFlashScreen\(",
        "severity": "low",
        "cwe": "CWE-248",
        "description": "StrictMode penaltyDeath (app crashes on violation for fingerprinting)",
    },
}

STRICTMODE_SAFE_PATTERNS = {
    "async_executor": rb"(?:AsyncTask|Executor|Coroutine|withContext\(Dispatchers\.IO\)|subscribeOn\(Schedulers\.io)",
    "strictmode_enabled": rb"StrictMode\.setThreadPolicy[^\x00]{0,200}detectAll\(\)",
    "anr_watchdog": rb"ANRWatchDog|AnrSupervisor|WatchDog",
}


@tool("detect_strictmode_anr_abuse", args_schema=DetectStrictModeInput)
@standardize_tool_output
def detect_strictmode_anr_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect StrictMode policy suppression and ANR weaponization vectors.
    Finds permitAll() disabling, violation catch suppression, main-thread
    network/DB calls, Intent flooding loops, and death penalty fingerprinting.

    Maps to CWE-400 (Resource Exhaustion), CWE-693 (Protection Mechanism Failure),
    CWE-248 (Uncaught Exception).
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
    for name, info in STRICTMODE_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in STRICTMODE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_async = any(s["pattern"] == "async_executor" for s in safe_patterns)
    has_strictmode = any(s["pattern"] == "strictmode_enabled" for s in safe_patterns)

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
        "tool": "detect_strictmode_anr_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_async_execution": has_async,
        "has_strictmode_enabled": has_strictmode,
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

    if any(v["vulnerability"] == "strictmode_suppressed" for v in vulnerabilities):
        result["remediation"].append(
            "Do not suppress StrictMode violations; move I/O to background thread using Coroutines/Executor"
        )
    if any(v["vulnerability"] == "main_thread_network" for v in vulnerabilities):
        result["remediation"].append(
            "Move all network calls off main thread; use Retrofit+Coroutines or RxJava schedulers"
        )
    if any(v["vulnerability"] == "intent_flood_surface" for v in vulnerabilities):
        result["remediation"].append(
            "Rate-limit Intent processing in receivers/services; use JobScheduler for batch processing"
        )
    if not has_strictmode:
        result["remediation"].append(
            "Enable StrictMode.detectAll() in debug builds to catch thread/disk violations early"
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
    ArtifactRegistry.register("detect_strictmode_anr_abuse", result)
    return result
