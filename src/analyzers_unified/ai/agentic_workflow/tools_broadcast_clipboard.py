#!/usr/bin/env python3
"""
Broadcast Receiver Audit & Clipboard Exfiltration Monitor (iter30 C46)
======================================================================

2 tools:
  - audit_broadcast_receivers: Detect exported receivers, broadcast hijacking,
    system broadcast interception, DoS risk, and data leakage in broadcasts.
  - detect_clipboard_exfiltration: Identify clipboard misuse patterns including
    sensitive data exposure, exfiltration chains, and silent monitoring.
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
# Broadcast Receiver Patterns
# ──────────────────────────────────────────────────────────────

# Sensitive system broadcasts that should not be intercepted by third-party apps
SENSITIVE_SYSTEM_BROADCASTS = {
    "SMS_RECEIVED": {
        "action": rb"android\.provider\.Telephony\.SMS_RECEIVED",
        "severity": "critical",
        "cwe": "CWE-927",
    },
    "BOOT_COMPLETED": {
        "action": rb"android\.intent\.action\.BOOT_COMPLETED",
        "severity": "high",
        "cwe": "CWE-927",
    },
    "CONNECTIVITY_CHANGE": {
        "action": rb"android\.net\.conn\.CONNECTIVITY_CHANGE",
        "severity": "medium",
        "cwe": "CWE-927",
    },
    "NEW_OUTGOING_CALL": {
        "action": rb"android\.intent\.action\.NEW_OUTGOING_CALL",
        "severity": "critical",
        "cwe": "CWE-927",
    },
    "PACKAGE_ADDED": {
        "action": rb"android\.intent\.action\.PACKAGE_ADDED",
        "severity": "medium",
        "cwe": "CWE-927",
    },
    "INSTALL_REFERRER": {
        "action": rb"com\.android\.vending\.INSTALL_REFERRER",
        "severity": "medium",
        "cwe": "CWE-927",
    },
    "PHONE_STATE": {
        "action": rb"android\.intent\.action\.PHONE_STATE",
        "severity": "high",
        "cwe": "CWE-200",
    },
    "BATTERY_LOW": {
        "action": rb"android\.intent\.action\.BATTERY_LOW",
        "severity": "low",
        "cwe": "CWE-927",
    },
    "SCREEN_ON": {
        "action": rb"android\.intent\.action\.SCREEN_ON",
        "severity": "low",
        "cwe": "CWE-927",
    },
    "USER_PRESENT": {
        "action": rb"android\.intent\.action\.USER_PRESENT",
        "severity": "medium",
        "cwe": "CWE-927",
    },
}

# Broadcast-related code patterns
BROADCAST_CODE_PATTERNS = {
    "send_implicit": {
        "pattern": rb"sendBroadcast\(|sendOrderedBroadcast\(",
        "description": "Implicit broadcast sending (leaks data)",
        "severity": "high",
    },
    "send_sticky": {
        "pattern": rb"sendStickyBroadcast\(",
        "description": "Sticky broadcast (deprecated, persistent data leak)",
        "severity": "high",
    },
    "register_dynamic": {
        "pattern": rb"registerReceiver\(",
        "description": "Dynamic receiver registration",
        "severity": "medium",
    },
    "local_broadcast": {
        "pattern": rb"LocalBroadcastManager|LocalBroadcast",
        "description": "Local broadcast usage (secure)",
        "severity": "info",
    },
    "pending_intent_broadcast": {
        "pattern": rb"PendingIntent\.getBroadcast",
        "description": "PendingIntent broadcast (hijackable if mutable)",
        "severity": "high",
    },
    "intent_extras": {
        "pattern": rb"getIntent\(\)\.getExtras|intent\.get\w+Extra",
        "description": "Extracting data from broadcast intent",
        "severity": "medium",
    },
}

# Manifest patterns for exported receivers
RECEIVER_MANIFEST_PATTERNS = {
    "exported_receiver": rb"<receiver[^>]*android:exported\s*=\s*\"true\"",
    "receiver_with_filter": rb"<receiver[^>]*>[\s\S]*?<intent-filter",
    "receiver_no_permission": rb"<receiver(?![^>]*android:permission)[^>]*android:exported\s*=\s*\"true\"",
}


class AuditBroadcastInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectClipboardInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


# ──────────────────────────────────────────────────────────────
# Tool 1: audit_broadcast_receivers
# ──────────────────────────────────────────────────────────────


@tool("audit_broadcast_receivers", args_schema=AuditBroadcastInput)
@standardize_tool_output
def audit_broadcast_receivers(apk_path: str) -> Dict[str, Any]:
    """Audit broadcast receivers for security vulnerabilities. Detects exported
    receivers without permission protection, sensitive system broadcast interception,
    implicit broadcast sending (data leaks), sticky broadcasts, and PendingIntent
    broadcast hijacking.

    Scans both AndroidManifest.xml and DEX code for broadcast-related patterns.
    Maps findings to CWE-927 (Improper Verification of Intent) and MITRE ATT&CK.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    manifest_data = b""
    dex_data = b""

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

    # Scan for exported receivers
    exported_receivers: List[Dict[str, Any]] = []
    for pat_name, pattern in RECEIVER_MANIFEST_PATTERNS.items():
        matches = list(re.finditer(pattern, combined))
        if matches:
            exported_receivers.append(
                {
                    "type": pat_name,
                    "count": len(matches),
                    "severity": "high" if "no_permission" in pat_name else "medium",
                }
            )

    # Scan for sensitive system broadcast interception
    broadcast_intercepts: List[Dict[str, Any]] = []
    for name, info in SENSITIVE_SYSTEM_BROADCASTS.items():
        if re.search(info["action"], combined, re.IGNORECASE):
            broadcast_intercepts.append(
                {
                    "broadcast": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                }
            )

    # Scan for broadcast code patterns
    code_findings: List[Dict[str, Any]] = []
    for name, info in BROADCAST_CODE_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            code_findings.append(
                {
                    "pattern": name,
                    "count": len(matches),
                    "description": info["description"],
                    "severity": info["severity"],
                }
            )

    # Check for secure alternatives
    uses_local_broadcast = any(f["pattern"] == "local_broadcast" for f in code_findings)
    uses_implicit = any(f["pattern"] == "send_implicit" for f in code_findings)

    # Risk assessment
    critical_count = sum(1 for b in broadcast_intercepts if b["severity"] == "critical")
    high_count = (
        sum(1 for b in broadcast_intercepts if b["severity"] == "high")
        + sum(1 for e in exported_receivers if e["severity"] == "high")
        + sum(1 for c in code_findings if c["severity"] == "high")
    )

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 3:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif exported_receivers or broadcast_intercepts:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_broadcast_receivers",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "exported_receivers": exported_receivers,
        "system_broadcast_intercepts": broadcast_intercepts,
        "code_findings": code_findings,
        "uses_local_broadcast": uses_local_broadcast,
        "uses_implicit_broadcast": uses_implicit,
        "remediation": [],
        "stats": {
            "exported_receiver_types": len(exported_receivers),
            "system_broadcasts_intercepted": len(broadcast_intercepts),
            "code_patterns_found": len(code_findings),
            "critical_findings": critical_count,
            "high_findings": high_count,
        },
    }

    # Remediation suggestions
    if uses_implicit and not uses_local_broadcast:
        result["remediation"].append(
            "Replace sendBroadcast() with LocalBroadcastManager for internal communication"
        )
    if any(e["type"] == "receiver_no_permission" for e in exported_receivers):
        result["remediation"].append("Add android:permission attribute to exported receivers")
    if broadcast_intercepts:
        result["remediation"].append(
            "Review necessity of intercepting system broadcasts; declare permissions where required"
        )
    if any(f["pattern"] == "send_sticky" for f in code_findings):
        result["remediation"].append(
            "Replace sendStickyBroadcast (deprecated) with LiveData or other observer patterns"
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
    ArtifactRegistry.register("audit_broadcast_receivers", result)
    return result


# ──────────────────────────────────────────────────────────────
# Clipboard Exfiltration Patterns
# ──────────────────────────────────────────────────────────────

CLIPBOARD_ACCESS_PATTERNS = {
    "get_primary_clip": {
        "pattern": rb"getPrimaryClip\(|getPrimaryClipDescription",
        "type": "read",
        "severity": "medium",
    },
    "set_primary_clip": {"pattern": rb"setPrimaryClip\(", "type": "write", "severity": "medium"},
    "clip_listener": {
        "pattern": rb"OnPrimaryClipChangedListener|addPrimaryClipChangedListener",
        "type": "monitor",
        "severity": "high",
    },
    "clipboard_manager": {
        "pattern": rb"ClipboardManager|CLIPBOARD_SERVICE",
        "type": "access",
        "severity": "medium",
    },
    "clip_data_create": {
        "pattern": rb"ClipData\.newPlainText|ClipData\.newUri|ClipData\.newHtmlText",
        "type": "write",
        "severity": "low",
    },
}

# Sensitive data patterns near clipboard operations
CLIPBOARD_SENSITIVE_DATA = {
    "password_clipboard": {
        "pattern": rb"password.*clip|clip.*password|pwd.*clip",
        "severity": "critical",
        "data_type": "credential",
    },
    "token_clipboard": {
        "pattern": rb"token.*clip|clip.*token|api.*key.*clip",
        "severity": "critical",
        "data_type": "credential",
    },
    "otp_clipboard": {
        "pattern": rb"otp.*clip|clip.*otp|verification.*code.*clip",
        "severity": "high",
        "data_type": "otp",
    },
    "credit_card_clip": {
        "pattern": rb"card.*number.*clip|clip.*card|cvv.*clip",
        "severity": "critical",
        "data_type": "financial",
    },
    "private_key_clip": {
        "pattern": rb"private.*key.*clip|clip.*private.*key|secret.*key.*clip",
        "severity": "critical",
        "data_type": "crypto",
    },
    "address_clipboard": {
        "pattern": rb"wallet.*address.*clip|clip.*address|bitcoin.*clip|ethereum.*clip",
        "severity": "high",
        "data_type": "crypto",
    },
}

# Exfiltration chain patterns (clipboard → network)
EXFIL_CHAIN_PATTERNS = {
    "clip_to_network": {
        "pattern": rb"getPrimaryClip[\s\S]{0,500}(HttpURLConnection|OkHttpClient|Retrofit|Volley)",
        "severity": "critical",
        "description": "Clipboard read followed by network call",
    },
    "clip_to_log": {
        "pattern": rb"getPrimaryClip[\s\S]{0,300}(Log\.\w|println|timber)",
        "severity": "high",
        "description": "Clipboard content logged (leakage)",
    },
    "clip_to_storage": {
        "pattern": rb"getPrimaryClip[\s\S]{0,500}(SharedPreferences|SQLiteDatabase|ContentValues)",
        "severity": "high",
        "description": "Clipboard content persisted to storage",
    },
    "background_clip_read": {
        "pattern": rb"(Service|BroadcastReceiver|JobService)[\s\S]{0,2000}getPrimaryClip",
        "severity": "critical",
        "description": "Background clipboard access (silent monitoring)",
    },
}


# ──────────────────────────────────────────────────────────────
# Tool 2: detect_clipboard_exfiltration
# ──────────────────────────────────────────────────────────────


@tool("detect_clipboard_exfiltration", args_schema=DetectClipboardInput)
@standardize_tool_output
def detect_clipboard_exfiltration(apk_path: str) -> Dict[str, Any]:
    """Detect clipboard misuse patterns including sensitive data exposure via
    clipboard, exfiltration chains (clipboard → network/storage), silent
    monitoring via OnPrimaryClipChangedListener, and background clipboard access.

    Maps findings to CWE-200 (Information Exposure) and MITRE T1414 (Clipboard Data).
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

    # Scan clipboard access patterns
    access_findings: List[Dict[str, Any]] = []
    for name, info in CLIPBOARD_ACCESS_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            access_findings.append(
                {
                    "pattern": name,
                    "type": info["type"],
                    "count": len(matches),
                    "severity": info["severity"],
                }
            )

    # Scan sensitive data near clipboard
    sensitive_findings: List[Dict[str, Any]] = []
    for name, info in CLIPBOARD_SENSITIVE_DATA.items():
        if re.search(info["pattern"], dex_data, re.IGNORECASE):
            sensitive_findings.append(
                {
                    "pattern": name,
                    "data_type": info["data_type"],
                    "severity": info["severity"],
                    "cwe": "CWE-200",
                }
            )

    # Scan exfiltration chains
    exfil_findings: List[Dict[str, Any]] = []
    for name, info in EXFIL_CHAIN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            exfil_findings.append(
                {
                    "chain": name,
                    "description": info["description"],
                    "severity": info["severity"],
                    "mitre": "T1414",
                }
            )

    # Check if app has clipboard read permission claim
    has_monitor = any(f["type"] == "monitor" for f in access_findings)
    has_read = any(f["type"] == "read" for f in access_findings)
    has_write = any(f["type"] == "write" for f in access_findings)

    # Risk assessment
    critical_sensitive = sum(1 for s in sensitive_findings if s["severity"] == "critical")
    critical_exfil = sum(1 for e in exfil_findings if e["severity"] == "critical")

    if critical_exfil >= 1 or critical_sensitive >= 2:
        risk_level = "critical"
    elif has_monitor or critical_sensitive >= 1:
        risk_level = "high"
    elif sensitive_findings or exfil_findings:
        risk_level = "medium"
    elif access_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_clipboard_exfiltration",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "clipboard_access": access_findings,
        "sensitive_data_exposure": sensitive_findings,
        "exfiltration_chains": exfil_findings,
        "has_clipboard_monitor": has_monitor,
        "has_clipboard_read": has_read,
        "has_clipboard_write": has_write,
        "remediation": [],
        "stats": {
            "clipboard_access_patterns": len(access_findings),
            "sensitive_data_types": len(sensitive_findings),
            "exfiltration_chains": len(exfil_findings),
            "total_clipboard_operations": sum(f["count"] for f in access_findings),
        },
    }

    if has_monitor:
        result["remediation"].append(
            "Remove OnPrimaryClipChangedListener — clipboard monitoring is a privacy violation on Android 12+"
        )
    if sensitive_findings:
        result["remediation"].append(
            "Never store passwords/tokens/OTPs in clipboard; use secure input fields"
        )
    if exfil_findings:
        result["remediation"].append(
            "Audit clipboard-to-network chains; clipboard data should never be sent to external servers"
        )
    if has_read and not has_write:
        result["remediation"].append(
            "App reads but never writes clipboard — suspicious exfiltration pattern"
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
    ArtifactRegistry.register("detect_clipboard_exfiltration", result)
    return result
