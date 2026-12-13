#!/usr/bin/env python3
"""
Device Fingerprinting / Analytics Tracking & Clipboard Sniffing / Keylogging (iter30 C85)
=========================================================================================

2 tools:
  - audit_device_fingerprinting_tracking: Detect excessive device
    fingerprinting (IMEI, MAC, serial, advertising ID), cross-app
    tracking via identifiers, analytics SDK data exfiltration, and
    user profiling without consent.
  - detect_clipboard_keylogging_abuse: Find clipboard monitoring/theft,
    accessibility service keylogging, input method (IME) interception,
    screen recording without consent, and screenshot capture of
    sensitive data.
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

# Backend integration: APK analyzer + AI integration (Batch3)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.ai_integration import AIIntegrationManager

    _HAS_AI_INTEGRATION = True
except ImportError:
    _HAS_AI_INTEGRATION = False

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
# Device Fingerprinting / Analytics Tracking Patterns
# ──────────────────────────────────────────────────────────────

FINGERPRINT_DEX_PATTERNS = {
    "imei_collection": {
        "pattern": rb"(?:getDeviceId|getImei|IMEI|TelephonyManager)[^\x00]{0,300}(?:getDeviceId|getImei|getSubscriberId|getSimSerialNumber)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "IMEI/device ID collection (persistent hardware identifier used for cross-app tracking)",
    },
    "mac_address_tracking": {
        "pattern": rb"(?:getMacAddress|WifiInfo|NetworkInterface)[^\x00]{0,300}(?:getHardwareAddress|getMacAddress|macAddress)[^\x00]{0,200}(?:track|send|upload|analytics|store)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "MAC address collection for tracking (WiFi hardware address harvested for device fingerprinting)",
    },
    "advertising_id_abuse": {
        "pattern": rb"(?:AdvertisingIdClient|getAdvertisingIdInfo|advertisingId)[^\x00]{0,300}(?:getId|getAdId)[^\x00]{0,200}(?:SharedPreferences|putString|server|send|upload|http)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": "Advertising ID stored/transmitted persistently (user-resettable ID used as permanent tracker)",
    },
    "serial_number_harvest": {
        "pattern": rb"(?:Build\.SERIAL|getSerial|android\.os\.Build)[^\x00]{0,300}(?:SERIAL|serial|serialNumber)[^\x00]{0,200}(?:send|upload|track|store|analytics)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "Device serial number harvesting (non-resettable identifier for permanent device tracking)",
    },
    "canvas_fingerprint": {
        "pattern": rb"(?:Canvas|WebView|evaluateJavascript)[^\x00]{0,300}(?:toDataURL|getImageData|canvas\.toBlob)[^\x00]{0,200}(?:fingerprint|hash|track|identify)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": "Canvas fingerprinting via WebView (renders unique pixel patterns for browser-style device identification)",
    },
    "analytics_exfiltration": {
        "pattern": rb"(?:Analytics|Tracker|Amplitude|Mixpanel|AppsFlyer|Adjust|Branch)[^\x00]{0,300}(?:logEvent|track|send|setUserProperty)[^\x00]{0,200}(?:location|contacts|phone|email|name|ssn)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Analytics SDK exfiltrating PII (personal data sent to third-party analytics without consent)",
    },
    # ── China ecosystem cross-app tracking IDs ──────────────────────────────
    # NOTE: OAID is a legitimate advertising identifier sanctioned by Chinese
    # device manufacturers (MIIT mandate). Detection is informational — the
    # finding is annotated with context so a human analyst can distinguish
    # legitimate ad attribution from privacy-invasive cross-app tracking.
    # FP risk: any app using the official MIIT OAID SDK will match; severity
    # is kept MEDIUM (single ID) / HIGH (aggregation ≥3 IDs) rather than
    # CRITICAL to reflect this dual-use nature.
    "china_oaid_tracking": {
        "pattern": rb"(?:getOAID|com\.bun\.miitmdid|MdidSdkHelper"
        rb"|com\.miui\.common\.parameter|IMSAdid"
        rb"|com\.huawei\.hms\.ads\.identifier|com\.oplus\.device\.OplusDeviceManager"
        rb"|com\.vivo\.ad\.identifier)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": (
            "China OAID / manufacturer ad ID collection "
            "(MIIT-sanctioned device-level identifier used by Xiaomi/Huawei/OPPO/VIVO "
            "for cross-app tracking; GDPR/PIPL require explicit consent and purpose limitation). "
            "Context: legitimate ad attribution SDKs will also match — analyst review required."
        ),
        "compliance": ["GDPR Art.5(1)(b) purpose limitation", "PIPL Art.6 minimum necessary"],
        "category": "china_ecosystem_tracking",
        "fp_note": "OAID use may be legitimate ad attribution; review whether user has consented",
    },
    "china_utdid_tracking": {
        "pattern": rb"(?:getUtdid|com\.ut\.device|UTDevice"
        rb"|com\.alibaba\.wireless\.security\.utdid"
        rb"|com\.taobao\.accs\.utdid)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": (
            "Alibaba UTDID (Unique Terminal Device ID) collection "
            "(non-resettable device fingerprint shared across Alibaba-ecosystem apps; "
            "enables persistent cross-app user tracking without consent). "
            "GDPR/PIPL: requires lawful basis and transparent disclosure."
        ),
        "compliance": [
            "GDPR Art.6 lawful basis",
            "PIPL Art.13 lawful basis",
            "PIPL Art.17 notification",
        ],
        "category": "china_ecosystem_tracking",
        "fp_note": "Primarily used inside Alibaba/Taobao/Alipay group apps",
    },
    "china_umid_tracking": {
        "pattern": rb"(?:getUmidToken|security\.umid|com\.alibaba\.security\.umid"
        rb"|UmidManager|umidToken|UMIDManager)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": (
            "Alibaba UMID (User-Machine ID) token collection "
            "(hardware-bound risk fingerprint token used for fraud detection and "
            "persistent cross-app identity binding; shares device identity across "
            "Alibaba services without user visibility). "
            "GDPR/PIPL: sensitive identifier requiring explicit consent."
        ),
        "compliance": ["GDPR Art.6 lawful basis", "PIPL Art.13 lawful basis"],
        "category": "china_ecosystem_tracking",
        "fp_note": "Primarily Alibaba/Ant Financial security stack",
    },
    "open_udid_tracking": {
        "pattern": rb"(?:OpenUDID|com\.yozio\.android\.OpenUDID" rb"|openudid|open_udid)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": (
            "OpenUDID cross-app device tracking "
            "(shared persistent identifier stored in device storage and shared "
            "across apps using the same scheme; circumvents OS privacy controls). "
            "Deprecated but still found in older SDKs."
        ),
        "compliance": ["GDPR Art.5(1)(c) data minimisation"],
        "category": "china_ecosystem_tracking",
        "fp_note": "Legacy SDK pattern; low FP risk in modern apps",
    },
    "wifi_rtt_location_fingerprint": {
        "pattern": rb"(?:RangingRequest|startRanging|WifiRttManager"
        rb"|WIFI_RTT_RANGING_RESULTS_ACTION"
        rb"|RangingResult|WifiRttSession)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": (
            "WiFi-RTT (802.11mc) ranging used for indoor location fingerprinting "
            "(sub-meter positioning enables persistent location tracking of users "
            "inside buildings; requires ACCESS_FINE_LOCATION but provides "
            "finer granularity than GPS). "
            "GDPR/PIPL: location data is sensitive personal data requiring explicit consent."
        ),
        "compliance": ["GDPR Art.9 sensitive data", "PIPL Art.28 sensitive personal info"],
        "category": "china_ecosystem_tracking",
        "fp_note": "Legitimate use: indoor navigation; review purpose and consent mechanism",
    },
}

FINGERPRINT_SAFE_PATTERNS = {
    "advertising_id_reset": rb"(?:AdvertisingIdClient|isLimitAdTrackingEnabled)[^\x00]{0,200}(?:isLimitAdTrackingEnabled|optOut|reset|respectLimit)",
    "privacy_dashboard": rb"(?:privacy|consent|gdpr|ccpa)[^\x00]{0,200}(?:dialog|preference|setting|opt|permission|agree)",
    "android_id_scoped": rb"(?:Settings\.Secure|ANDROID_ID)[^\x00]{0,200}(?:scope|app-specific|per-app)",
}


class AuditFingerprintInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectClipboardInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_device_fingerprinting_tracking", args_schema=AuditFingerprintInput)
@standardize_tool_output
def audit_device_fingerprinting_tracking(apk_path: str) -> Dict[str, Any]:
    """Audit device fingerprinting and analytics tracking privacy. Detects
    IMEI/device ID collection, MAC address tracking, advertising ID abuse,
    serial number harvesting, canvas fingerprinting via WebView, and
    analytics SDK PII exfiltration.

    Maps to CWE-359 (Privacy Violation), CWE-200 (Info Exposure).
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
    _china_eco_hits: List[str] = []  # track china_ecosystem_tracking matches for aggregation
    for name, info in FINGERPRINT_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            finding: Dict[str, Any] = {
                "vulnerability": name,
                "severity": info["severity"],
                "cwe": info["cwe"],
                "description": info["description"],
                "backend_status": "static",
            }
            # Propagate optional fields present on china ecosystem patterns
            if "compliance" in info:
                finding["compliance"] = info["compliance"]
            if "category" in info:
                finding["category"] = info["category"]
            if "fp_note" in info:
                finding["fp_note"] = info["fp_note"]
            vulnerabilities.append(finding)
            if info.get("category") == "china_ecosystem_tracking":
                _china_eco_hits.append(name)

    # Aggregation upgrade: ≥3 distinct china ecosystem IDs → HIGH (cross-app
    # profile assembly is a materially greater privacy risk than any single ID).
    # We only upgrade findings whose base severity is below HIGH to avoid
    # downgrading anything already rated HIGH/CRITICAL.
    if len(_china_eco_hits) >= 3:
        for v in vulnerabilities:
            if v.get("category") == "china_ecosystem_tracking" and v["severity"] == "medium":
                v["severity"] = "high"
                v["aggregation_note"] = (
                    f"Severity upgraded: {len(_china_eco_hits)} distinct china ecosystem "
                    "tracking IDs detected — aggregated cross-app fingerprint profile (GDPR Art.4(1) "
                    "singling-out risk; PIPL Art.28 sensitive personal info threshold)."
                )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in FINGERPRINT_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_ad_limit = any(s["pattern"] == "advertising_id_reset" for s in safe_patterns)
    has_privacy_consent = any(s["pattern"] == "privacy_dashboard" for s in safe_patterns)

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
        "tool": "audit_device_fingerprinting_tracking",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_ad_tracking_limit": has_ad_limit,
        "has_privacy_consent": has_privacy_consent,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
            "china_ecosystem_ids": len(_china_eco_hits),
        },
    }

    if any(v["vulnerability"] == "imei_collection" for v in vulnerabilities):
        result["remediation"].append(
            "Replace IMEI/device ID with app-scoped ANDROID_ID or Firebase Installation ID; hardware IDs restricted since Android 10"
        )
    if any(v["vulnerability"] == "mac_address_tracking" for v in vulnerabilities):
        result["remediation"].append(
            "Do not collect MAC addresses; use randomized MAC (default since Android 10) and app-scoped identifiers instead"
        )
    if any(v["vulnerability"] == "analytics_exfiltration" for v in vulnerabilities):
        result["remediation"].append(
            "Audit analytics SDK data collection; never send PII to third-party analytics without explicit user consent"
        )
    if any(v["vulnerability"] == "serial_number_harvest" for v in vulnerabilities):
        result["remediation"].append(
            "Stop collecting Build.SERIAL; use Instance ID or app-scoped identifiers for non-tracking purposes"
        )
    if any(v["vulnerability"] == "china_oaid_tracking" for v in vulnerabilities):
        result["remediation"].append(
            "OAID (MIIT): if used for ad attribution ensure user has explicitly consented (PIPL Art.13 lawful basis); "
            "honour opt-out via isLimitAdTrackingEnabled(); do not combine with other hardware IDs"
        )
    if any(v["vulnerability"] == "china_utdid_tracking" for v in vulnerabilities):
        result["remediation"].append(
            "Alibaba UTDID is a non-resettable cross-app identifier: obtain explicit PIPL consent, "
            "disclose in privacy policy, and provide a deletion mechanism (PIPL Art.47)"
        )
    if any(v["vulnerability"] == "china_umid_tracking" for v in vulnerabilities):
        result["remediation"].append(
            "Alibaba UMID binds hardware to user identity across services: restrict to fraud-prevention "
            "purpose, implement data minimisation, and do not share outside Alibaba group (PIPL Art.23)"
        )
    if any(v["vulnerability"] == "open_udid_tracking" for v in vulnerabilities):
        result["remediation"].append(
            "OpenUDID is deprecated and circumvents OS privacy controls: remove and replace with "
            "app-scoped identifiers (ANDROID_ID per-app scope, Android 8+)"
        )
    if any(v["vulnerability"] == "wifi_rtt_location_fingerprint" for v in vulnerabilities):
        result["remediation"].append(
            "WiFi-RTT ranging provides sub-meter indoor location: requires ACCESS_FINE_LOCATION, "
            "explicit user consent, and purpose limitation disclosure (GDPR Art.9 / PIPL Art.28 sensitive data)"
        )
    if len(_china_eco_hits) >= 3:
        result["remediation"].append(
            f"CRITICAL aggregation risk: {len(_china_eco_hits)} china ecosystem tracking IDs detected simultaneously — "
            "combined fingerprint enables singling-out users across apps (GDPR Art.4(1)); "
            "conduct DPIA and implement purpose separation or removal of non-essential IDs"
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
    ArtifactRegistry.register("audit_device_fingerprinting_tracking", result)
    return result


# ──────────────────────────────────────────────────────────────
# Clipboard Sniffing / Keylogging Detection Patterns
# ──────────────────────────────────────────────────────────────

CLIPBOARD_DEX_PATTERNS = {
    "clipboard_monitoring": {
        "pattern": rb"(?:ClipboardManager|addPrimaryClipChangedListener|getPrimaryClip)[^\x00]{0,300}(?:getText|getItemAt|getItem|coerceToText)[^\x00]{0,200}(?:send|upload|log|store|SharedPreferences|server)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Clipboard monitoring and exfiltration (app reads clipboard content and sends to external destination)",
    },
    "clipboard_background_read": {
        "pattern": rb"(?:ClipboardManager|getPrimaryClip)[^\x00]{0,300}(?:Service|BroadcastReceiver|JobScheduler|WorkManager)[^\x00]{0,200}(?:getText|getItemAt|coerceToText)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Background clipboard access (reads clipboard from service/receiver without user interaction)",
    },
    "accessibility_keylog": {
        "pattern": rb"(?:AccessibilityService|onAccessibilityEvent|AccessibilityEvent)[^\x00]{0,300}(?:TYPE_VIEW_TEXT_CHANGED|getText|getBeforeText|getContentDescription)[^\x00]{0,200}(?:log|send|store|upload|server)",
        "severity": "critical",
        "cwe": "CWE-522",
        "description": "Accessibility service keylogging (captures text input events via accessibility API for credential theft)",
    },
    "ime_interception": {
        "pattern": rb"(?:InputMethodService|onUpdateSelection|InputConnection)[^\x00]{0,300}(?:commitText|getTextBeforeCursor|getTextAfterCursor|getSelectedText)[^\x00]{0,200}(?:log|send|store|upload|buffer)",
        "severity": "high",
        "cwe": "CWE-522",
        "description": "IME input interception (custom keyboard captures keystrokes and buffers for exfiltration)",
    },
    "screen_recording_hidden": {
        "pattern": rb"(?:MediaProjection|createVirtualDisplay|MediaRecorder)[^\x00]{0,300}(?:SCREEN_CAPTURE|setVideoSource|setOutputFile)[^\x00]{0,200}(?:Service|background|silent|hidden)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Hidden screen recording (captures screen content via MediaProjection in background service)",
    },
    "screenshot_sensitive": {
        "pattern": rb"(?:Screenshot|takeScreenshot|Bitmap|View\.draw)[^\x00]{0,300}(?:password|pin|otp|credit_card|token|sensitive)[^\x00]{0,200}(?:save|store|send|upload)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Screenshot of sensitive data (captures screen containing credentials/financial data)",
    },
}

CLIPBOARD_SAFE_PATTERNS = {
    "secure_flag_window": rb"(?:FLAG_SECURE|setFlags|WindowManager\.LayoutParams)[^\x00]{0,200}(?:FLAG_SECURE|addFlags|setSecure)",
    "clipboard_clear_sensitive": rb"(?:ClipboardManager|setPrimaryClip|clearPrimaryClip)[^\x00]{0,200}(?:clear|empty|null|ClipData\.newPlainText\(\"\",\s*\"\"\))",
    "input_no_suggest": rb"(?:inputType|TYPE_TEXT_FLAG_NO_SUGGESTIONS|textNoSuggestions)[^\x00]{0,200}(?:password|sensitive|secure)",
}


@tool("detect_clipboard_keylogging_abuse", args_schema=DetectClipboardInput)
@standardize_tool_output
def detect_clipboard_keylogging_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect clipboard sniffing and keylogging abuse patterns. Finds
    clipboard monitoring and exfiltration, background clipboard access,
    accessibility service keylogging, IME input interception, hidden screen
    recording, and screenshot capture of sensitive data.

    Maps to CWE-200 (Info Exposure), CWE-522 (Insufficiently Protected Credentials).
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
    for name, info in CLIPBOARD_DEX_PATTERNS.items():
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
    for name, pattern in CLIPBOARD_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_secure_flag = any(s["pattern"] == "secure_flag_window" for s in safe_patterns)
    has_clipboard_clear = any(s["pattern"] == "clipboard_clear_sensitive" for s in safe_patterns)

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
        "tool": "detect_clipboard_keylogging_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_secure_flag": has_secure_flag,
        "has_clipboard_clear": has_clipboard_clear,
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

    if any(v["vulnerability"] == "clipboard_monitoring" for v in vulnerabilities):
        result["remediation"].append(
            "Remove clipboard listeners; Android 12+ shows toast when apps read clipboard in background"
        )
    if any(v["vulnerability"] == "accessibility_keylog" for v in vulnerabilities):
        result["remediation"].append(
            "Accessibility services must not capture or transmit text input; use FLAG_SECURE on sensitive screens"
        )
    if any(v["vulnerability"] == "screen_recording_hidden" for v in vulnerabilities):
        result["remediation"].append(
            "MediaProjection requires user consent dialog; never run screen capture in background without visible notification"
        )
    if any(v["vulnerability"] == "ime_interception" for v in vulnerabilities):
        result["remediation"].append(
            "Custom IMEs must not buffer or transmit keystroke data; implement InputConnection without logging"
        )

    # Backend integration (quality deepening)
    if _HAS_AI_INTEGRATION:
        try:
            _aim = AIIntegrationManager()
            _enhanced = _aim.enhance_analysis_result(result)
            if isinstance(_enhanced, dict):
                result.update({k: v for k, v in _enhanced.items() if k not in result})
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_clipboard_keylogging_abuse", result)
    return result
