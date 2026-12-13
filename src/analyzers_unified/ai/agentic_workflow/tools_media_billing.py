#!/usr/bin/env python3
"""
MediaProjection Security & In-App Billing Audit Tools (iter30 Cycle 18)
========================================================================

2 tools:
  - audit_media_projection_security: Screen capture consent, foreground service, recording abuse
  - audit_inapp_billing_security: Purchase verification, receipt validation, billing client misuse
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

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

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# =========================================================================
# Tool A: audit_media_projection_security
# =========================================================================

# MediaProjection API patterns
_MEDIA_PROJECTION_PATTERNS = [
    (
        re.compile(rb"MediaProjectionManager\b"),
        "media_projection_manager",
        "Uses MediaProjectionManager API",
    ),
    (
        re.compile(rb"createScreenCaptureIntent\b"),
        "create_screen_capture",
        "Creates screen capture intent",
    ),
    (re.compile(rb"MediaProjection\b"), "media_projection", "Uses MediaProjection API"),
    (re.compile(rb"getMediaProjection\b"), "get_media_projection", "Obtains MediaProjection token"),
    (
        re.compile(rb"VirtualDisplay\b"),
        "virtual_display",
        "Creates VirtualDisplay for screen capture",
    ),
    (
        re.compile(rb"ImageReader\b.*createImageReader|createImageReader\b"),
        "image_reader",
        "Uses ImageReader for screen capture frames",
    ),
    (
        re.compile(rb"MediaRecorder\b"),
        "media_recorder",
        "Uses MediaRecorder (audio/video recording)",
    ),
    (re.compile(rb"AudioRecord\b"), "audio_record", "Uses AudioRecord API"),
]

# Foreground service for MediaProjection (required on Android 10+)
_FG_SERVICE_MEDIA_PATTERNS = [
    (
        re.compile(rb"FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION\b"),
        "fg_media_projection",
        "Declares foreground service type for media projection",
    ),
    (
        re.compile(
            rb"mediaProjection\b.*foregroundServiceType|foregroundServiceType.*mediaProjection",
            re.DOTALL | re.IGNORECASE,
        ),
        "fg_type_declared",
        "Foreground service type includes mediaProjection",
    ),
]

# Consent validation patterns
_CONSENT_PATTERNS = [
    (
        re.compile(rb"onActivityResult\b"),
        "on_activity_result",
        "Handles activity result (consent check)",
    ),
    (re.compile(rb"RESULT_OK\b"), "result_ok_check", "Checks for RESULT_OK"),
]


class MediaProjectionInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_media_projection_security", args_schema=MediaProjectionInput)
@standardize_tool_output
def audit_media_projection_security(apk_path: str) -> Dict[str, Any]:
    """Audit MediaProjection security: screen capture consent validation, foreground service declaration, recording abuse detection."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        dex_data = b""

        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()
            if "AndroidManifest.xml" in entries:
                manifest_data = zf.read("AndroidManifest.xml")
            for name in entries:
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []
        api_usage: List[Dict[str, Any]] = []

        # Check MediaProjection API usage
        has_media_projection = False
        has_screen_capture = False
        has_virtual_display = False
        has_media_recorder = False
        has_audio_record = False

        for pattern, name, description in _MEDIA_PROJECTION_PATTERNS:
            if pattern.search(dex_data):
                api_usage.append(
                    {
                        "api": name,
                        "description": description,
                    }
                )
                if name in ("media_projection_manager", "media_projection", "get_media_projection"):
                    has_media_projection = True
                if name == "create_screen_capture":
                    has_screen_capture = True
                if name == "virtual_display":
                    has_virtual_display = True
                if name == "media_recorder":
                    has_media_recorder = True
                if name == "audio_record":
                    has_audio_record = True

        if not api_usage:
            return {
                "has_media_projection": False,
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "risk_level": "none",
                "api_usage": [],
                "recommendations": [],
            }

        # Check foreground service declaration
        has_fg_service_type = False
        for pattern, name, description in _FG_SERVICE_MEDIA_PATTERNS:
            if pattern.search(manifest_data) or pattern.search(dex_data):
                has_fg_service_type = True

        # Check consent validation
        has_consent_check = False
        for pattern, name, description in _CONSENT_PATTERNS:
            if pattern.search(dex_data):
                has_consent_check = True

        # Vulnerability analysis
        if has_media_projection and not has_fg_service_type:
            vulnerabilities.append(
                {
                    "type": "missing_fg_service_type",
                    "severity": "high",
                    "cwe": "CWE-862",
                    "description": "MediaProjection used without FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION — will crash on Android 10+ and bypasses user notification",
                }
            )

        if has_screen_capture and not has_consent_check:
            vulnerabilities.append(
                {
                    "type": "missing_consent_validation",
                    "severity": "high",
                    "cwe": "CWE-862",
                    "description": "Screen capture intent created without visible consent validation in onActivityResult",
                }
            )

        if has_virtual_display and has_media_projection:
            vulnerabilities.append(
                {
                    "type": "screen_capture_active",
                    "severity": "medium",
                    "cwe": "CWE-200",
                    "description": "App captures screen via VirtualDisplay — ensure user is clearly notified during capture",
                }
            )

        if has_audio_record and has_media_projection:
            vulnerabilities.append(
                {
                    "type": "audio_with_projection",
                    "severity": "high",
                    "cwe": "CWE-200",
                    "description": "App combines audio recording with screen capture — potential eavesdropping capability",
                }
            )

        # Cross-reference with privacy violations
        privacy_artifact = ArtifactRegistry.find("detect_privacy_violations")
        privacy_count = 0
        if privacy_artifact:
            privacy_count = len(privacy_artifact.get("violations", []))

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif high_count > 0 or len(vulnerabilities) > 2:
            risk_level = "medium"
        elif len(vulnerabilities) > 0:
            risk_level = "low"
        else:
            risk_level = "low" if has_media_projection else "none"

        recommendations: List[str] = []
        if any(v["type"] == "missing_fg_service_type" for v in vulnerabilities):
            recommendations.append(
                "Declare android:foregroundServiceType='mediaProjection' in manifest and call startForeground() with FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION"
            )
        if any(v["type"] == "missing_consent_validation" for v in vulnerabilities):
            recommendations.append(
                "Always validate RESULT_OK in onActivityResult before obtaining MediaProjection token"
            )
        if any(v["type"] == "audio_with_projection" for v in vulnerabilities):
            recommendations.append(
                "Display persistent notification during audio+screen capture and provide clear stop mechanism"
            )
        if has_media_projection:
            recommendations.append(
                "Release MediaProjection callback and stop capture when app goes to background"
            )

        return {
            "has_media_projection": has_media_projection,
            "has_screen_capture": has_screen_capture,
            "has_virtual_display": has_virtual_display,
            "has_fg_service_type": has_fg_service_type,
            "has_consent_check": has_consent_check,
            "has_audio_record": has_audio_record,
            "api_usage": api_usage,
            "privacy_violation_count": privacy_count,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_media_projection_security failed: %s", e)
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
        return {"error": str(e)}


# =========================================================================
# Tool B: audit_inapp_billing_security
# =========================================================================

# In-App Billing API patterns
_BILLING_PATTERNS = [
    (re.compile(rb"BillingClient\b"), "billing_client", "Uses Google Play Billing Library"),
    (
        re.compile(rb"BillingFlowParams\b"),
        "billing_flow_params",
        "Uses BillingFlowParams for purchase flow",
    ),
    (
        re.compile(rb"queryPurchases\b|queryPurchasesAsync\b"),
        "query_purchases",
        "Queries existing purchases",
    ),
    (re.compile(rb"launchBillingFlow\b"), "launch_billing_flow", "Launches purchase flow"),
    (re.compile(rb"acknowledgePurchase\b"), "acknowledge_purchase", "Acknowledges purchase"),
    (re.compile(rb"consumeAsync\b|consumePurchase\b"), "consume_purchase", "Consumes purchase"),
    (
        re.compile(rb"PurchasesUpdatedListener\b"),
        "purchases_listener",
        "Implements purchase callback",
    ),
    (re.compile(rb"com\.android\.vending\b"), "play_store_ref", "References Play Store package"),
    (
        re.compile(rb"InAppBillingService\b|IInAppBillingService\b"),
        "legacy_billing",
        "Uses legacy AIDL billing (deprecated)",
    ),
]

# Purchase verification patterns
_VERIFICATION_PATTERNS = [
    (
        re.compile(rb"verifyPurchase\b|verifySignature\b"),
        "local_verification",
        "Performs local purchase verification",
    ),
    (
        re.compile(rb"Security\.verifyPurchase\b"),
        "security_verify",
        "Uses Security.verifyPurchase helper",
    ),
    (
        re.compile(rb"BASE_64_ENCODED_PUBLIC_KEY\b|base64EncodedPublicKey\b"),
        "public_key_embedded",
        "Embeds public key for verification",
    ),
    (
        re.compile(rb"server.*verify|verify.*server", re.IGNORECASE),
        "server_verification",
        "Server-side purchase verification",
    ),
]

# Anti-tampering for billing
_BILLING_SECURITY_PATTERNS = [
    (
        re.compile(rb"isAcknowledged\b"),
        "acknowledged_check",
        "Checks purchase acknowledgment status",
    ),
    (re.compile(rb"getPurchaseState\b"), "purchase_state_check", "Checks purchase state"),
    (
        re.compile(rb"PURCHASED\b.*?getPurchaseState|getPurchaseState\b.*?PURCHASED"),
        "state_validation",
        "Validates purchase state is PURCHASED",
    ),
    (re.compile(rb"getOrderId\b"), "order_id_check", "Retrieves order ID for verification"),
]


class BillingSecurityInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_inapp_billing_security", args_schema=BillingSecurityInput)
@standardize_tool_output
def audit_inapp_billing_security(apk_path: str) -> Dict[str, Any]:
    """Audit In-App Billing security: purchase verification bypass, receipt validation, billing client misuse, server-side verification check."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []
        billing_usage: List[Dict[str, Any]] = []
        verification_findings: List[Dict[str, Any]] = []
        security_checks: List[Dict[str, Any]] = []

        # Check billing API usage
        has_billing = False
        has_legacy_billing = False
        has_purchase_flow = False

        for pattern, name, description in _BILLING_PATTERNS:
            if pattern.search(dex_data):
                billing_usage.append(
                    {
                        "api": name,
                        "description": description,
                    }
                )
                if name in ("billing_client", "billing_flow_params", "launch_billing_flow"):
                    has_billing = True
                if name == "legacy_billing":
                    has_legacy_billing = True
                if name in ("launch_billing_flow", "purchases_listener"):
                    has_purchase_flow = True

        if not billing_usage:
            return {
                "has_billing": False,
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "risk_level": "none",
                "billing_usage": [],
                "recommendations": [],
            }

        # Check verification patterns
        has_local_verification = False
        has_server_verification = False
        has_public_key = False

        for pattern, name, description in _VERIFICATION_PATTERNS:
            if pattern.search(dex_data):
                verification_findings.append(
                    {
                        "type": name,
                        "description": description,
                    }
                )
                if name in ("local_verification", "security_verify"):
                    has_local_verification = True
                if name == "server_verification":
                    has_server_verification = True
                if name == "public_key_embedded":
                    has_public_key = True

        # Check security patterns
        has_state_check = False
        for pattern, name, description in _BILLING_SECURITY_PATTERNS:
            if pattern.search(dex_data):
                security_checks.append(
                    {
                        "check": name,
                        "description": description,
                    }
                )
                if name in ("purchase_state_check", "state_validation"):
                    has_state_check = True

        # Vulnerability analysis
        if has_purchase_flow and not has_local_verification and not has_server_verification:
            vulnerabilities.append(
                {
                    "type": "no_purchase_verification",
                    "severity": "critical",
                    "cwe": "CWE-345",
                    "description": "In-app purchases without any verification — purchases can be trivially faked with Freedom/LuckyPatcher",
                }
            )

        if has_local_verification and not has_server_verification:
            vulnerabilities.append(
                {
                    "type": "client_only_verification",
                    "severity": "high",
                    "cwe": "CWE-345",
                    "description": "Purchase verification is client-side only — can be bypassed by patching the APK",
                }
            )

        if has_public_key:
            vulnerabilities.append(
                {
                    "type": "embedded_public_key",
                    "severity": "medium",
                    "cwe": "CWE-798",
                    "description": "Base64 public key embedded in app — can be extracted and replaced for fake verification",
                }
            )

        if has_legacy_billing:
            vulnerabilities.append(
                {
                    "type": "legacy_billing_api",
                    "severity": "high",
                    "cwe": "CWE-477",
                    "description": "Uses deprecated AIDL billing API — vulnerable to known attacks, migrate to Google Play Billing Library v5+",
                }
            )

        if has_purchase_flow and not has_state_check:
            vulnerabilities.append(
                {
                    "type": "missing_state_validation",
                    "severity": "medium",
                    "cwe": "CWE-754",
                    "description": "Purchase flow without purchase state validation — may process pending or canceled purchases",
                }
            )

        # Cross-reference with supply chain
        supply_artifact = ArtifactRegistry.find("analyze_supply_chain")
        supply_risk = None
        if supply_artifact:
            supply_risk = supply_artifact.get("risk_level")

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif high_count > 0 or len(vulnerabilities) > 2:
            risk_level = "medium"
        elif len(vulnerabilities) > 0:
            risk_level = "low"
        else:
            risk_level = "low" if has_billing else "none"

        recommendations: List[str] = []
        if any(v["type"] == "no_purchase_verification" for v in vulnerabilities):
            recommendations.append(
                "Implement server-side purchase verification using Google Play Developer API"
            )
        if any(v["type"] == "client_only_verification" for v in vulnerabilities):
            recommendations.append(
                "Move purchase verification to your backend server — client-side verification alone is insufficient"
            )
        if any(v["type"] == "embedded_public_key" for v in vulnerabilities):
            recommendations.append(
                "Obfuscate the public key or fetch it from server to prevent easy extraction and replacement"
            )
        if any(v["type"] == "legacy_billing_api" for v in vulnerabilities):
            recommendations.append(
                "Migrate to Google Play Billing Library v5+ for improved security and fraud prevention"
            )
        if any(v["type"] == "missing_state_validation" for v in vulnerabilities):
            recommendations.append(
                "Always check purchase.getPurchaseState() == PURCHASED before granting entitlements"
            )

        return {
            "has_billing": has_billing,
            "has_legacy_billing": has_legacy_billing,
            "has_purchase_flow": has_purchase_flow,
            "has_local_verification": has_local_verification,
            "has_server_verification": has_server_verification,
            "has_public_key_embedded": has_public_key,
            "has_state_check": has_state_check,
            "billing_usage": billing_usage,
            "verification_findings": verification_findings,
            "security_checks": security_checks,
            "supply_chain_risk": supply_risk,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_inapp_billing_security failed: %s", e)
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
        return {"error": str(e)}
