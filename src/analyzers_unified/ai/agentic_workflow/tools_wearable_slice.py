#!/usr/bin/env python3
"""
WearOS Data Layer Security + Slice Provider Security (iter48 C137 + C138)
=========================================================================
- audit_wearable_data_layer: WearOS/Wearable数据通道安全审计 (C137)
- audit_slice_provider_security: Slice Provider数据暴露审计 (C138)
"""

import logging
import os
import time
import zipfile
from typing import Any, Dict

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch4-6 quality deepening)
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
except ImportError:
    from langchain.tools import tool


# =============================================================================
# C137: audit_wearable_data_layer
# =============================================================================


class WearableDataLayerInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_WEARABLE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "data_layer_plaintext_sync": {
        "indicators": [
            "DataClient",
            "DataItem",
            "PutDataMapRequest",
            "putDataItem",
            "DataMap",
            "Asset",
            "getDataItems",
        ],
        "trigger_indicators": ["DataClient", "PutDataMapRequest", "putDataItem"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-319",
        "description": "WearOS Data Layer plaintext sync — sensitive data (health metrics, "
        "credentials, tokens) synced between phone and watch via Data Layer API "
        "without encryption, exposed to Bluetooth sniffing attacks",
        "remediation": "Encrypt data payloads before syncing via Data Layer; use AES-GCM "
        "for DataMap values; validate data integrity with HMAC on receive",
    },
    "message_channel_interception": {
        "indicators": [
            "MessageClient",
            "sendMessage",
            "ChannelClient",
            "openChannel",
            "getInputStream",
            "getOutputStream",
            "RpcCallback",
        ],
        "trigger_indicators": ["MessageClient", "sendMessage", "ChannelClient"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-300",
        "description": "WearOS message/channel interception — real-time message channels "
        "between phone and wearable carry commands (lock/unlock, payment "
        "confirmation) that can be intercepted or replayed via rogue node",
        "remediation": "Implement message authentication codes; add sequence numbers to "
        "prevent replay; encrypt channel payloads end-to-end",
    },
    "capability_discovery_leak": {
        "indicators": [
            "CapabilityClient",
            "getCapability",
            "addListener",
            "CapabilityInfo",
            "getNodes",
            "NodeClient",
            "getConnectedNodes",
        ],
        "trigger_indicators": ["CapabilityClient", "getCapability"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "WearOS capability discovery leak — capability queries expose connected "
        "device topology, watch model, and available features to any app with "
        "Wearable API access, enabling device fingerprinting",
        "remediation": "Minimize capability advertisements; use specific capability names "
        "instead of broad queries; restrict node discovery scope",
    },
    "wearable_listener_hijack": {
        "indicators": [
            "WearableListenerService",
            "onDataChanged",
            "onMessageReceived",
            "onChannelOpened",
            "onCapabilityChanged",
            "DataEventBuffer",
            "MessageEvent",
        ],
        "trigger_indicators": ["WearableListenerService", "onDataChanged", "onMessageReceived"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-923",
        "description": "WearOS listener service hijack — exported WearableListenerService "
        "receives all data/message events without sender validation, allowing "
        "malicious companion apps to inject fake health data or commands",
        "remediation": "Validate sender node ID in onDataChanged/onMessageReceived; "
        "implement app-level authentication for wearable messages; "
        "use capability tokens for sender verification",
    },
    "health_data_exfiltration": {
        "indicators": [
            "HealthClient",
            "HealthDataTypes",
            "SensorManager",
            "HeartRate",
            "StepCount",
            "ExerciseClient",
            "PassiveMonitoringClient",
        ],
        "trigger_indicators": ["HealthClient", "ExerciseClient", "PassiveMonitoringClient"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-359",
        "description": "WearOS health data exfiltration — health/fitness data (heart rate, "
        "steps, exercise sessions) collected from wearable sensors synced to "
        "phone without consent verification or access controls",
        "remediation": "Implement granular health data permissions; encrypt health data "
        "at rest and in transit; require explicit user consent for each data type",
    },
    "tile_data_exposure": {
        "indicators": [
            "TileService",
            "onTileRequest",
            "Tile",
            "TimelineEntry",
            "Layout",
            "TileRenderer",
            "ResourcesRequest",
        ],
        "trigger_indicators": ["TileService", "onTileRequest"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "WearOS Tile data exposure — custom watch face tiles display sensitive "
        "information (balances, messages, health stats) that remain visible "
        "on wrist without authentication or screen lock verification",
        "remediation": "Mask sensitive tile content when wrist-off detected; require "
        "authentication before showing financial/health data on tiles; "
        "implement tile content timeout",
    },
    "companion_app_impersonation": {
        "indicators": [
            "RemoteActivityHelper",
            "startRemoteActivity",
            "PhoneTypeHelper",
            "getPhoneDeviceType",
            "PlayStoreAvailability",
            "getPlayStoreAvailabilityOnPhone",
            "RemoteIntent",
        ],
        "trigger_indicators": ["RemoteActivityHelper", "startRemoteActivity"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-290",
        "description": "WearOS companion app impersonation — remote activity launch on phone "
        "from watch without verifying companion app authenticity, enabling "
        "rogue watch apps to trigger phishing activities on paired phone",
        "remediation": "Validate companion app package signature before remote launch; "
        "require user confirmation for cross-device activity starts; "
        "verify Play Store installation source",
    },
}


@tool("audit_wearable_data_layer", args_schema=WearableDataLayerInput)
@standardize_tool_output
def audit_wearable_data_layer(apk_path: str = "") -> Dict[str, Any]:
    """
    WearOS/Wearable数据通道安全审计 (C137).

    检测维度:
    - Data Layer明文同步(健康/凭证数据暴露)
    - Message/Channel通道拦截(命令重放)
    - Capability发现泄露(设备拓扑指纹)
    - WearableListenerService劫持(伪造数据注入)
    - 健康数据外泄(传感器数据未授权同步)
    - Tile数据暴露(手表表盘敏感信息)
    - Companion App仿冒(跨设备活动启动)
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    dex_data += raw.decode("utf-8", errors="ignore")
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    has_wearable = any(
        p in dex_data
        for p in [
            "DataClient",
            "MessageClient",
            "ChannelClient",
            "CapabilityClient",
            "WearableListenerService",
            "HealthClient",
            "ExerciseClient",
            "TileService",
            "RemoteActivityHelper",
            "NodeClient",
        ]
    )

    if not has_wearable:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_wearable_api": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_WEARABLE_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _WEARABLE_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        trigger = pattern_info.get("trigger_indicators", [])

        matches = sum(1 for ind in indicators if ind in dex_data)
        trigger_present = any(t in dex_data for t in trigger) if trigger else True

        if matches >= min_matches and trigger_present:
            vulnerabilities.append(
                {
                    "vulnerability": vuln_id,
                    "severity": pattern_info["severity"],
                    "cwe": pattern_info["cwe"],
                    "description": pattern_info["description"],
                    "confidence": round(min(matches / len(indicators), 1.0), 2),
                    "matched_indicators": matches,
                }
            )

    safe_patterns = []
    if "encryptData" in dex_data or "AES" in dex_data or "encrypt" in dex_data:
        safe_patterns.append("data_encryption")
    if "verifyNode" in dex_data or "getLocalNode" in dex_data:
        safe_patterns.append("node_verification")
    if "BODY_SENSORS" in dex_data or "healthPermission" in dex_data:
        safe_patterns.append("health_permission_check")
    if "isDeviceLocked" in dex_data or "KeyguardManager" in dex_data:
        safe_patterns.append("lock_screen_check")

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulnerabilities:
        sev = v.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

    if severity_counts["critical"] > 0:
        risk_level = "critical"
    elif severity_counts["high"] >= 2:
        risk_level = "critical"
    elif severity_counts["high"] >= 1:
        risk_level = "high"
    elif severity_counts["medium"] >= 2:
        risk_level = "medium"
    elif severity_counts["medium"] >= 1 or severity_counts["low"] >= 1:
        risk_level = "low"
    else:
        risk_level = "info"

    remediation = []
    for v in vulnerabilities:
        rem = _WEARABLE_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_wearable_api": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_WEARABLE_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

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
    ArtifactRegistry.register("audit_wearable_data_layer", output)
    return output


# =============================================================================
# C138: audit_slice_provider_security
# =============================================================================


class SliceProviderSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_SLICE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "slice_data_exposure": {
        "indicators": [
            "SliceProvider",
            "onBindSlice",
            "SliceAction",
            "Slice.Builder",
            "ListBuilder",
            "GridRowBuilder",
            "addRow",
        ],
        "trigger_indicators": ["SliceProvider", "onBindSlice"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Slice Provider data exposure — SliceProvider exposes app content "
        "(account info, messages, settings) to external apps via slice URIs "
        "without proper access control, enabling data harvesting",
        "remediation": "Implement onSlicePinned/onSliceUnpinned to track consumers; "
        "validate calling package in onBindSlice; restrict slice URIs "
        "to specific authorized packages",
    },
    "slice_action_hijack": {
        "indicators": [
            "SliceAction",
            "createToggle",
            "create",
            "PendingIntent",
            "setAction",
            "setInputAction",
            "InputRange",
        ],
        "trigger_indicators": ["SliceAction", "PendingIntent"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-862",
        "description": "Slice action hijack — SliceAction callbacks using PendingIntents "
        "can be triggered by any app that pins the slice, executing privileged "
        "actions (toggle settings, modify preferences) without user knowledge",
        "remediation": "Use FLAG_IMMUTABLE for slice PendingIntents; validate action "
        "source in broadcast receiver; add user confirmation for sensitive "
        "slice actions",
    },
    "slice_uri_traversal": {
        "indicators": [
            "SliceProvider",
            "onMapIntentToUri",
            "onCreateSliceProvider",
            "content://",
            "Uri.parse",
            "getPathSegments",
            "matchesUri",
        ],
        "trigger_indicators": ["SliceProvider", "onMapIntentToUri"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-22",
        "description": "Slice URI path traversal — SliceProvider onMapIntentToUri maps "
        "arbitrary intents to content URIs without path validation, enabling "
        "path traversal attacks to access unauthorized slice data",
        "remediation": "Validate and sanitize URI paths in onMapIntentToUri; use allowlisted "
        "URI patterns; reject URIs with path traversal characters",
    },
    "slice_permission_bypass": {
        "indicators": [
            "SliceManager",
            "grantSlicePermission",
            "revokeSlicePermission",
            "checkSlicePermission",
            "pinSlice",
            "SliceViewManager",
            "registerSliceCallback",
        ],
        "trigger_indicators": ["SliceManager", "grantSlicePermission"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-863",
        "description": "Slice permission bypass — programmatic slice permission grants "
        "using grantSlicePermission without proper caller verification, "
        "allowing unauthorized apps to access protected slices",
        "remediation": "Only grant slice permissions to verified packages; implement "
        "signature-level permission checks; audit grantSlicePermission calls",
    },
    "slice_content_injection": {
        "indicators": [
            "Slice.Builder",
            "addHint",
            "HINT_LARGE",
            "HINT_TITLE",
            "HINT_PARTIAL",
            "addSubSlice",
            "addTimestamp",
        ],
        "trigger_indicators": ["Slice.Builder", "addSubSlice"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-74",
        "description": "Slice content injection — dynamic slice content built from "
        "untrusted input (user data, network responses) without sanitization, "
        "enabling content injection in slice displays across system surfaces",
        "remediation": "Sanitize all dynamic content before adding to Slice.Builder; "
        "validate data types and lengths; escape special characters in "
        "slice text content",
    },
    "slice_pinning_tracking": {
        "indicators": [
            "onSlicePinned",
            "onSliceUnpinned",
            "SliceSpec",
            "getSliceDescendants",
            "SliceMetrics",
            "SliceView",
            "setSlice",
        ],
        "trigger_indicators": ["onSlicePinned", "onSliceUnpinned"],
        "min_matches": 2,
        "severity": "low",
        "cwe": "CWE-359",
        "description": "Slice pinning tracking — onSlicePinned/onSliceUnpinned callbacks "
        "used to track which apps pin and view slices, creating cross-app "
        "activity profile without user awareness",
        "remediation": "Do not use slice pinning callbacks for analytics; limit pinning "
        "tracking to essential functionality; inform users about slice sharing",
    },
    "dynamic_slice_update_abuse": {
        "indicators": [
            "ContentResolver",
            "notifyChange",
            "SliceProvider",
            "getContext",
            "registerContentObserver",
            "onBindSlice",
            "Handler",
        ],
        "trigger_indicators": ["notifyChange", "registerContentObserver"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Dynamic slice update abuse — excessive slice content updates via "
        "ContentResolver.notifyChange trigger repeated rendering cycles in "
        "consuming apps, enabling DoS through resource exhaustion",
        "remediation": "Rate-limit slice content updates; use debounce mechanisms for "
        "notifyChange calls; implement update throttling in SliceProvider",
    },
}


@tool("audit_slice_provider_security", args_schema=SliceProviderSecurityInput)
@standardize_tool_output
def audit_slice_provider_security(apk_path: str = "") -> Dict[str, Any]:
    """
    Slice Provider数据暴露审计 (C138).

    检测维度:
    - Slice数据暴露(跨应用内容泄露)
    - SliceAction劫持(PendingIntent回调)
    - Slice URI路径穿越(未授权数据访问)
    - Slice权限绕过(grantSlicePermission滥用)
    - Slice内容注入(动态内容污染)
    - Slice Pinning追踪(跨应用活动画像)
    - 动态Slice更新滥用(DoS资源耗尽)
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    dex_data += raw.decode("utf-8", errors="ignore")
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    has_slice = any(
        p in dex_data
        for p in [
            "SliceProvider",
            "SliceAction",
            "Slice.Builder",
            "SliceManager",
            "onBindSlice",
            "SliceViewManager",
            "ListBuilder",
            "onSlicePinned",
        ]
    )

    if not has_slice:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_slice_api": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_SLICE_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _SLICE_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        trigger = pattern_info.get("trigger_indicators", [])

        matches = sum(1 for ind in indicators if ind in dex_data)
        trigger_present = any(t in dex_data for t in trigger) if trigger else True

        if matches >= min_matches and trigger_present:
            vulnerabilities.append(
                {
                    "vulnerability": vuln_id,
                    "severity": pattern_info["severity"],
                    "cwe": pattern_info["cwe"],
                    "description": pattern_info["description"],
                    "confidence": round(min(matches / len(indicators), 1.0), 2),
                    "matched_indicators": matches,
                }
            )

    safe_patterns = []
    if "checkCallingPermission" in dex_data or "enforceCallingPermission" in dex_data:
        safe_patterns.append("caller_permission_enforcement")
    if "FLAG_IMMUTABLE" in dex_data:
        safe_patterns.append("immutable_pending_intent")
    if "signaturePermission" in dex_data or "signature" in dex_data:
        safe_patterns.append("signature_level_protection")
    if "sanitize" in dex_data or "escapeHtml" in dex_data:
        safe_patterns.append("content_sanitization")

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulnerabilities:
        sev = v.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

    if severity_counts["critical"] > 0:
        risk_level = "critical"
    elif severity_counts["high"] >= 2:
        risk_level = "critical"
    elif severity_counts["high"] >= 1:
        risk_level = "high"
    elif severity_counts["medium"] >= 2:
        risk_level = "medium"
    elif severity_counts["medium"] >= 1 or severity_counts["low"] >= 1:
        risk_level = "low"
    else:
        risk_level = "info"

    remediation = []
    for v in vulnerabilities:
        rem = _SLICE_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_slice_api": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_SLICE_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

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
    ArtifactRegistry.register("audit_slice_provider_security", output)
    return output
