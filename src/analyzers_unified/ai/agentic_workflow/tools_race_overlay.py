#!/usr/bin/env python3
"""
Race Condition & Tapjacking/Overlay Attack Detection (iter30 C52)
==================================================================

2 tools:
  - detect_race_conditions: Find TOCTOU race conditions, SharedPreferences
    data races, Binder IPC races, file operation races, thread pool exhaustion,
    and lifecycle race conditions in Android apps.
  - detect_tapjacking_overlay: Detect tapjacking/overlay attack vulnerabilities
    including missing filterTouchesWhenObscured, SYSTEM_ALERT_WINDOW abuse,
    clickjacking via WebView, and UI redressing attacks.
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
# Race Condition Patterns
# ──────────────────────────────────────────────────────────────

RACE_CONDITION_PATTERNS = {
    "prefs_toctou": {
        "pattern": rb"getSharedPreferences\([^)]*\)[^\x00]{0,300}\.edit\(\)[^\x00]{0,300}\.(?:putString|putInt|putBoolean)",
        "severity": "high",
        "cwe": "CWE-362",
        "description": "SharedPreferences read-modify-write without atomic commit (TOCTOU race)",
    },
    "file_toctou": {
        "pattern": rb"(?:File\.exists|\.exists\(\)|\.isFile\(\))[^\x00]{0,200}(?:FileOutputStream|FileWriter|\.createNewFile|\.write\()",
        "severity": "high",
        "cwe": "CWE-367",
        "description": "File existence check then write (TOCTOU file race condition)",
    },
    "file_delete_race": {
        "pattern": rb"\.delete\(\)[^\x00]{0,200}(?:\.createNewFile|FileOutputStream|\.mkdir)",
        "severity": "medium",
        "cwe": "CWE-367",
        "description": "File delete then create (race window for symlink attack)",
    },
    "binder_async_race": {
        "pattern": rb"(?:onServiceConnected|onBind|Messenger|Handler)[^\x00]{0,300}(?:new Thread|AsyncTask|Executor)",
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Binder callback with async thread spawn (unsynchronized state access)",
    },
    "cursor_leak": {
        "pattern": rb"(?:query|rawQuery)\([^\x00]{0,500}(?!finally|close\(\))",
        "severity": "medium",
        "cwe": "CWE-404",
        "description": "Database cursor without try-finally close (resource leak under race)",
    },
    "thread_pool_unbounded": {
        "pattern": rb"newCachedThreadPool|Executors\.newFixedThreadPool\([^)]*0\)|LinkedBlockingQueue\(\)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Unbounded thread pool or queue (resource exhaustion DoS)",
    },
    "hashmap_concurrent": {
        "pattern": rb"HashMap[^\x00]{0,300}(?:new Thread|Runnable|AsyncTask|Executor)",
        "severity": "high",
        "cwe": "CWE-366",
        "description": "HashMap used in concurrent context (should be ConcurrentHashMap)",
    },
    "singleton_race": {
        "pattern": rb"getInstance\(\)[^\x00]{0,200}(?:if\s*\(\s*instance\s*==\s*null|synchronized)",
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Double-checked locking or lazy singleton (initialization race)",
    },
    "content_provider_race": {
        "pattern": rb"ContentProvider[^\x00]{0,500}(?:insert|update|delete)[^\x00]{0,200}(?!synchronized|ReentrantLock)",
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "ContentProvider write operation without synchronization",
    },
}

SAFE_CONCURRENCY_PATTERNS = {
    "atomic_operations": rb"AtomicInteger|AtomicLong|AtomicReference|AtomicBoolean",
    "concurrent_collections": rb"ConcurrentHashMap|CopyOnWriteArrayList|ConcurrentLinkedQueue",
    "synchronized_blocks": rb"synchronized\s*\(|ReentrantLock|ReadWriteLock|Semaphore",
    "coroutine_safety": rb"Mutex|withContext|Dispatchers\.|suspendCoroutine",
}


class DetectRaceConditionsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectTapjackingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_race_conditions", args_schema=DetectRaceConditionsInput)
@standardize_tool_output
def detect_race_conditions(apk_path: str) -> Dict[str, Any]:
    """Detect race condition vulnerabilities including TOCTOU (Time-of-Check
    Time-of-Use) on files and SharedPreferences, Binder IPC async races,
    HashMap in concurrent context, unbounded thread pools, ContentProvider
    races, and singleton initialization races.

    Maps to CWE-362 (Race Condition), CWE-367 (TOCTOU), CWE-366 (Race in Thread).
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

    # Race condition scan
    race_findings: List[Dict[str, Any]] = []
    for name, info in RACE_CONDITION_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            race_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Safe concurrency patterns
    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in SAFE_CONCURRENCY_PATTERNS.items():
        if re.search(pattern, dex_data):
            safe_patterns.append({"pattern": name})

    has_threading = bool(re.search(rb"Thread|Runnable|AsyncTask|Executor|Handler", dex_data))

    critical_count = sum(1 for f in race_findings if f["severity"] == "critical")
    high_count = sum(1 for f in race_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif race_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_race_conditions",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_threading": has_threading,
        "race_findings": race_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "race_conditions": len(race_findings),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "prefs_toctou" for f in race_findings):
        result["remediation"].append(
            "Use SharedPreferences.Editor.apply() or commit() within synchronized block; consider EncryptedSharedPreferences"
        )
    if any(f["pattern"] == "file_toctou" for f in race_findings):
        result["remediation"].append(
            "Use atomic file operations (AtomicFile) or file locks instead of exists-then-write pattern"
        )
    if any(f["pattern"] == "hashmap_concurrent" for f in race_findings):
        result["remediation"].append(
            "Replace HashMap with ConcurrentHashMap in multi-threaded contexts"
        )
    if any(f["pattern"] == "thread_pool_unbounded" for f in race_findings):
        result["remediation"].append(
            "Use bounded thread pools with explicit queue size limits to prevent resource exhaustion"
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
    ArtifactRegistry.register("detect_race_conditions", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tapjacking / Overlay Attack Patterns
# ──────────────────────────────────────────────────────────────

TAPJACKING_DEX_PATTERNS = {
    "no_filter_touches": {
        "pattern": rb"(?:setContentView|addView|inflate)[^\x00]{0,500}(?!filterTouchesWhenObscured)",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "View creation without filterTouchesWhenObscured (tapjacking vulnerable)",
    },
    "system_alert_window": {
        "pattern": rb"SYSTEM_ALERT_WINDOW|TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "SYSTEM_ALERT_WINDOW usage (overlay attack capability)",
    },
    "draw_over_apps": {
        "pattern": rb"canDrawOverlays|Settings\.canDrawOverlays|ACTION_MANAGE_OVERLAY_PERMISSION",
        "severity": "medium",
        "cwe": "CWE-1021",
        "description": "Draw-over-other-apps permission check (overlay awareness)",
    },
    "webview_clickjacking": {
        "pattern": rb"WebView[^\x00]{0,300}(?:setJavaScriptEnabled\(true\))[^\x00]{0,300}(?!X-Frame-Options|frame-ancestors)",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "WebView with JavaScript enabled without clickjacking protection",
    },
    "flag_secure_missing": {
        "pattern": rb"(?:password|pin|otp|secret|credential)[^\x00]{0,300}(?:EditText|TextInputLayout)(?!.*FLAG_SECURE)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive input field without FLAG_SECURE (screen capture/overlay risk)",
    },
    "accessibility_abuse": {
        "pattern": rb"AccessibilityService|onAccessibilityEvent|AccessibilityNodeInfo",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Accessibility service usage (potential UI manipulation vector)",
    },
}

TAPJACKING_MANIFEST_PATTERNS = {
    "exported_sensitive_activity": {
        "pattern": rb'<activity[^>]*(?:login|payment|auth|transfer|confirm)[^>]*android:exported\s*=\s*"true"',
        "severity": "critical",
        "cwe": "CWE-1021",
        "description": "Sensitive activity exported (overlay attack target)",
    },
    "overlay_permission_declared": {
        "pattern": rb"android\.permission\.SYSTEM_ALERT_WINDOW",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "SYSTEM_ALERT_WINDOW permission declared (overlay capability)",
    },
}

TAPJACKING_SAFE_PATTERNS = {
    "filter_touches": rb"filterTouchesWhenObscured\s*=\s*(?:true|\"true\")|setFilterTouchesWhenObscured\(true\)",
    "flag_secure": rb"FLAG_SECURE|WindowManager\.LayoutParams\.FLAG_SECURE",
    "obscured_check": rb"onFilterTouchEventForSecurity|FLAG_WINDOW_IS_OBSCURED",
}


@tool("detect_tapjacking_overlay", args_schema=DetectTapjackingInput)
@standardize_tool_output
def detect_tapjacking_overlay(apk_path: str) -> Dict[str, Any]:
    """Detect tapjacking and overlay attack vulnerabilities. Finds missing
    filterTouchesWhenObscured protection, SYSTEM_ALERT_WINDOW abuse,
    WebView clickjacking, exposed sensitive activities, FLAG_SECURE gaps,
    and accessibility service manipulation vectors.

    Maps to CWE-1021 (Improper Restriction of Rendered UI Layers),
    CWE-200 (Information Exposure).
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
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # DEX-level tapjacking patterns
    dex_findings: List[Dict[str, Any]] = []
    for name, info in TAPJACKING_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Manifest-level patterns
    manifest_findings: List[Dict[str, Any]] = []
    for name, info in TAPJACKING_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Safe patterns (mitigations in place)
    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in TAPJACKING_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    all_findings = dex_findings + manifest_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    has_filter_touches = any(s["pattern"] == "filter_touches" for s in safe_patterns)
    has_flag_secure = any(s["pattern"] == "flag_secure" for s in safe_patterns)

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 3 or (high_count >= 2 and not has_filter_touches):
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_tapjacking_overlay",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_filter_touches": has_filter_touches,
        "has_flag_secure": has_flag_secure,
        "dex_findings": dex_findings,
        "manifest_findings": manifest_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "dex_findings": len(dex_findings),
            "manifest_findings": len(manifest_findings),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if not has_filter_touches and dex_findings:
        result["remediation"].append(
            "Set android:filterTouchesWhenObscured='true' on all sensitive Views or call setFilterTouchesWhenObscured(true)"
        )
    if not has_flag_secure:
        result["remediation"].append(
            "Add FLAG_SECURE to windows displaying sensitive data (passwords, OTP, financial info)"
        )
    if any(f["pattern"] == "system_alert_window" for f in dex_findings):
        result["remediation"].append(
            "Minimize SYSTEM_ALERT_WINDOW usage; check overlay state before sensitive operations"
        )
    if any(f["pattern"] == "exported_sensitive_activity" for f in manifest_findings):
        result["remediation"].append(
            "Do not export sensitive activities (login, payment); use android:exported='false'"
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
    ArtifactRegistry.register("detect_tapjacking_overlay", result)
    return result
