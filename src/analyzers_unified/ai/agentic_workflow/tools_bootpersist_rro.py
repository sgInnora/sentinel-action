#!/usr/bin/env python3
"""
Boot Persistence / Direct Boot Exploitation & Runtime Resource Overlay Abuse (iter30 C79)
=========================================================================================

2 tools:
  - detect_boot_persistence_directboot: Find RECEIVE_BOOT_COMPLETED
    persistence chains, LOCKED_BOOT_COMPLETED pre-unlock exploitation,
    directBootAware credential-encrypted storage access, and boot-time
    service/alarm scheduling for C2 beaconing.
  - audit_resource_overlay_rro_abuse: Detect Runtime Resource Overlay
    (RRO) package abuse, static overlay impersonation of system UI,
    OverlayManager API manipulation, and resource substitution attacks
    against trust indicators.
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
# Boot Persistence / Direct Boot Patterns
# ──────────────────────────────────────────────────────────────

BOOT_MANIFEST_PATTERNS = {
    "boot_completed_receiver": {
        "pattern": rb"(?:RECEIVE_BOOT_COMPLETED|BOOT_COMPLETED)[^\x00]{0,300}(?:BroadcastReceiver|receiver|onReceive)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "BOOT_COMPLETED receiver (auto-start persistence after device reboot)",
    },
    "locked_boot_completed": {
        "pattern": rb"(?:LOCKED_BOOT_COMPLETED|directBootAware.*true|android:directBootAware)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "LOCKED_BOOT_COMPLETED / directBootAware (pre-unlock access to device-encrypted storage)",
    },
    "quickboot_receiver": {
        "pattern": rb"(?:QUICKBOOT_POWERON|HTC_QUICKBOOT|android\.intent\.action\.REBOOT)",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Quick boot / vendor-specific boot receiver (persistence across fast reboot variants)",
    },
}

BOOT_DEX_PATTERNS = {
    "boot_service_start": {
        "pattern": rb"(?:onReceive|BOOT_COMPLETED)[^\x00]{0,300}(?:startService|startForegroundService|startActivity|JobScheduler|enqueueWork)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Service/Activity launch from boot receiver (persistent background execution after reboot)",
    },
    "boot_alarm_schedule": {
        "pattern": rb"(?:onReceive|BOOT_COMPLETED)[^\x00]{0,300}(?:AlarmManager|setExact|setRepeating|setAlarmClock|setExactAndAllowWhileIdle)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Alarm scheduling from boot receiver (periodic wakeup for C2 beaconing or data exfil)",
    },
    "direct_boot_credential": {
        "pattern": rb"(?:createDeviceProtectedStorageContext|deviceProtectedStorage|CREDENTIAL_PROTECTED_STORAGE)[^\x00]{0,300}(?:getSharedPreferences|openFileInput|getDatabasePath)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "Device-protected storage access (credentials/tokens accessible before user unlock)",
    },
    "boot_network_beacon": {
        "pattern": rb"(?:BOOT_COMPLETED|onReceive)[^\x00]{0,300}(?:HttpURLConnection|OkHttp|Retrofit|URLConnection|Socket)[^\x00]{0,200}(?:connect|execute|send|post)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Network beacon on boot (immediate C2 callback or data exfiltration after device start)",
    },
    "boot_install_persist": {
        "pattern": rb"(?:BOOT_COMPLETED|onReceive)[^\x00]{0,300}(?:PackageInstaller|installPackage|pm install|DexClassLoader|loadClass)",
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "Package installation or class loading on boot (payload delivery via boot persistence)",
    },
}

BOOT_SAFE_PATTERNS = {
    "boot_user_consent": rb"(?:BOOT_COMPLETED|onReceive)[^\x00]{0,200}(?:checkPermission|isNotificationEnabled|showNotification|inform)",
    "device_idle_respect": rb"(?:isDeviceIdleMode|isIgnoringBatteryOptimizations|DOZE|ACTION_DEVICE_IDLE_MODE_CHANGED)",
    "boot_version_check": rb"(?:Build\.VERSION|SDK_INT)[^\x00]{0,200}(?:BOOT_COMPLETED|directBootAware|>=|>)",
}


class DetectBootPersistInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditRroInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_boot_persistence_directboot", args_schema=DetectBootPersistInput)
@standardize_tool_output
def detect_boot_persistence_directboot(apk_path: str) -> Dict[str, Any]:
    """Detect boot persistence and Direct Boot exploitation patterns. Finds
    RECEIVE_BOOT_COMPLETED auto-start chains, LOCKED_BOOT_COMPLETED
    pre-unlock access, directBootAware device-encrypted storage theft,
    boot-time alarm scheduling for C2 beaconing, and package installation
    on boot for payload delivery.

    Maps to CWE-269 (Privilege Management), CWE-312 (Cleartext Storage),
    CWE-200 (Info Exposure), CWE-94 (Code Injection).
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

    combined = manifest_data + dex_data

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in BOOT_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in BOOT_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in BOOT_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_user_consent = any(s["pattern"] == "boot_user_consent" for s in safe_patterns)
    has_idle_respect = any(s["pattern"] == "device_idle_respect" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_boot_persistence_directboot",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_user_consent": has_user_consent,
        "has_idle_respect": has_idle_respect,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "locked_boot_completed" for f in manifest_findings):
        result["remediation"].append(
            "Avoid directBootAware unless essential; never store sensitive data in device-protected storage"
        )
    if any(f["pattern"] == "boot_network_beacon" for f in dex_findings):
        result["remediation"].append(
            "Never initiate network connections from boot receivers; defer to user-visible activity or foreground service"
        )
    if any(f["pattern"] == "boot_alarm_schedule" for f in dex_findings):
        result["remediation"].append(
            "Use WorkManager with constraints instead of AlarmManager from boot; respect Doze mode restrictions"
        )
    if any(f["pattern"] == "boot_install_persist" for f in dex_findings):
        result["remediation"].append(
            "Never install packages or load classes from boot receiver; this is a strong malware indicator"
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
    ArtifactRegistry.register("detect_boot_persistence_directboot", result)
    return result


# ──────────────────────────────────────────────────────────────
# Runtime Resource Overlay (RRO) Abuse Patterns
# ──────────────────────────────────────────────────────────────

RRO_MANIFEST_PATTERNS = {
    "rro_overlay_package": {
        "pattern": rb"(?:android:isStaticOverlay|android:resourceOverlay|<overlay\s)[^\x00]{0,300}(?:android:targetPackage|android:targetName)",
        "severity": "critical",
        "cwe": "CWE-451",
        "description": "RRO overlay package declaration (can substitute system resources to impersonate UI)",
    },
    "overlay_target_system": {
        "pattern": rb"(?:targetPackage.*(?:android|com\.android\.|com\.google\.android))[^\x00]{0,200}(?:overlay|isStaticOverlay|resourceOverlay)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "Overlay targeting system package (modify system app resources for UI impersonation)",
    },
}

RRO_DEX_PATTERNS = {
    "overlay_manager_api": {
        "pattern": rb"(?:OverlayManager|IOverlayManager|getOverlayInfosForTarget)[^\x00]{0,300}(?:setEnabled|setEnabledExclusiveInCategory|getOverlayInfo)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "OverlayManager API usage (programmatic control of resource overlays)",
    },
    "resource_substitution": {
        "pattern": rb"(?:Resources|AssetManager)[^\x00]{0,300}(?:addOverlayPath|addAssetPath|getResourceEntryName)[^\x00]{0,200}(?:overlay|substitute|replace)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "Resource path injection (add overlay asset paths to modify resource resolution)",
    },
    "layout_inflation_hook": {
        "pattern": rb"(?:LayoutInflater|setFactory2|onCreateView)[^\x00]{0,300}(?:replace|substitute|override|inject|intercept)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "LayoutInflater factory hook (intercept view creation to inject malicious UI elements)",
    },
    "theme_overlay_spoof": {
        "pattern": rb"(?:Theme|applyStyle|setTheme)[^\x00]{0,300}(?:android\.R\.style|Theme_DeviceDefault|Theme_Material)[^\x00]{0,200}(?:overlay|force|override)",
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "Theme overlay spoofing (apply system theme to impersonate OS dialogs)",
    },
    "string_resource_tamper": {
        "pattern": rb"(?:getString|getText|getQuantityString)[^\x00]{0,300}(?:overlay|substitute|replace|R\.string)[^\x00]{0,200}(?:password|credential|login|update|security)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "String resource tampering via overlay (modify trust indicator text for phishing)",
    },
}

RRO_SAFE_PATTERNS = {
    "overlay_signature_check": rb"(?:overlay|OverlayManager)[^\x00]{0,200}(?:checkSignature|getSigningInfo|PackageManager\.GET_SIGNING)",
    "overlay_target_self": rb"(?:targetPackage.*getPackageName|overlay.*self|ownPackage)",
    "resource_integrity": rb"(?:Resources|AssetManager)[^\x00]{0,200}(?:verify|checkIntegrity|hash|digest)",
}


@tool("audit_resource_overlay_rro_abuse", args_schema=AuditRroInput)
@standardize_tool_output
def audit_resource_overlay_rro_abuse(apk_path: str) -> Dict[str, Any]:
    """Audit Runtime Resource Overlay (RRO) abuse patterns. Detects overlay
    package declarations targeting system apps, OverlayManager API manipulation,
    resource path injection, LayoutInflater factory hooks for UI injection,
    theme spoofing, and string resource tampering for phishing attacks.

    Maps to CWE-451 (UI Misrepresentation), CWE-269 (Privilege Management),
    CWE-94 (Code Injection).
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

    combined = manifest_data + dex_data

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in RRO_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in RRO_DEX_PATTERNS.items():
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
    for name, pattern in RRO_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_signature_check = any(s["pattern"] == "overlay_signature_check" for s in safe_patterns)
    has_self_target = any(s["pattern"] == "overlay_target_self" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_resource_overlay_rro_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_signature_check": has_signature_check,
        "has_self_target": has_self_target,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "rro_overlay_package" for f in manifest_findings):
        result["remediation"].append(
            "Resource overlays should only target own package; never overlay system or third-party app resources"
        )
    if any(f["pattern"] == "overlay_manager_api" for f in dex_findings):
        result["remediation"].append(
            "Restrict OverlayManager API usage; validate overlay signatures before enabling"
        )
    if any(f["pattern"] == "layout_inflation_hook" for f in dex_findings):
        result["remediation"].append(
            "Avoid LayoutInflater.Factory2 hooks that replace system views; use standard inflation"
        )
    if any(f["pattern"] == "string_resource_tamper" for f in dex_findings):
        result["remediation"].append(
            "Never overlay security-critical string resources; use hardcoded strings for trust indicators"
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
    ArtifactRegistry.register("audit_resource_overlay_rro_abuse", result)
    return result
