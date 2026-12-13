#!/usr/bin/env python3
"""
OAuth/JWT Token Security & FCM Push Notification Abuse (iter30 C84)
====================================================================

2 tools:
  - audit_oauth_jwt_token_security: Detect insecure OAuth/OIDC flows,
    JWT token storage in plaintext, missing token expiry validation,
    PKCE bypass, implicit grant usage, and refresh token leakage.
  - detect_fcm_push_notification_abuse: Find Firebase Cloud Messaging
    misconfigurations, FCM server key exposure, push notification
    data leakage, notification channel hijacking, and message
    tampering via insecure transport.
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
# OAuth / JWT Token Security Patterns
# ──────────────────────────────────────────────────────────────

OAUTH_DEX_PATTERNS = {
    "implicit_grant_flow": {
        "pattern": rb"(?:response_type|grant_type)[^\x00]{0,300}(?:token|implicit)[^\x00]{0,200}(?:access_token|id_token|redirect)",
        "severity": "critical",
        "cwe": "CWE-346",
        "description": "OAuth implicit grant flow detected (access token exposed in URL fragment, no PKCE protection)",
    },
    "jwt_plaintext_storage": {
        "pattern": rb"(?:jwt|JsonWebToken|eyJ)[^\x00]{0,300}(?:SharedPreferences|putString|getSharedPreferences|SQLite|Room|FileWriter)[^\x00]{0,200}(?:token|access|refresh|bearer)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "JWT token stored in plaintext (SharedPreferences/SQLite without encryption)",
    },
    "no_token_expiry_check": {
        "pattern": rb"(?:access_token|bearer|Authorization)[^\x00]{0,300}(?:http|retrofit|okhttp|request|header)[^\x00]{0,200}(?!exp|expires|isExpired|expiresAt|expirationTime)",
        "severity": "high",
        "cwe": "CWE-613",
        "description": "Token used without expiry validation (expired tokens may be replayed)",
    },
    "pkce_missing": {
        "pattern": rb"(?:authorization_code|code_challenge|oauth|authorize)[^\x00]{0,300}(?:redirect_uri|code|callback)[^\x00]{0,200}(?!code_verifier|code_challenge|S256|plain)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "OAuth authorization code flow without PKCE (vulnerable to code interception attack)",
    },
    "refresh_token_leak": {
        "pattern": rb"(?:refresh_token|refreshToken)[^\x00]{0,300}(?:log|Log\.|println|print|toast|broadcast|SharedPreferences|putString)",
        "severity": "critical",
        "cwe": "CWE-532",
        "description": "Refresh token leaked to logs/storage (long-lived credential exposed)",
    },
    "hardcoded_client_secret": {
        "pattern": rb"(?:client_secret|clientSecret|CLIENT_SECRET)[^\x00]{0,100}(?:=\s*[\"'][a-zA-Z0-9_\-]{16,}|BuildConfig)",
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "Hardcoded OAuth client secret in application code (enables token forging)",
    },
}

OAUTH_SAFE_PATTERNS = {
    "pkce_implementation": rb"(?:code_verifier|code_challenge|S256|CodeVerifier|CodeChallenge)[^\x00]{0,200}(?:generate|create|random|SecureRandom)",
    "encrypted_token_storage": rb"(?:EncryptedSharedPreferences|AndroidKeyStore|KeyStore|SecretKey)[^\x00]{0,200}(?:token|jwt|access|refresh)",
    "token_refresh_mechanism": rb"(?:refresh|renewToken|refreshAccessToken|TokenRefresher)[^\x00]{0,200}(?:expire|isExpired|expiresAt|interceptor)",
}


class AuditOAuthInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectFcmInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_oauth_jwt_token_security", args_schema=AuditOAuthInput)
@standardize_tool_output
def audit_oauth_jwt_token_security(apk_path: str) -> Dict[str, Any]:
    """Audit OAuth/OIDC/JWT token security. Detects implicit grant flow
    usage, plaintext JWT storage, missing token expiry validation, PKCE
    bypass in authorization code flow, refresh token leakage to logs,
    and hardcoded client secrets.

    Maps to CWE-346 (Origin Validation), CWE-312 (Cleartext Storage),
    CWE-613 (Session Expiration), CWE-345 (Verification),
    CWE-532 (Log Insertion), CWE-798 (Hardcoded Credentials).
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
    for name, info in OAUTH_DEX_PATTERNS.items():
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
    for name, pattern in OAUTH_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_pkce = any(s["pattern"] == "pkce_implementation" for s in safe_patterns)
    has_encrypted_storage = any(s["pattern"] == "encrypted_token_storage" for s in safe_patterns)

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
        "tool": "audit_oauth_jwt_token_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_pkce": has_pkce,
        "has_encrypted_storage": has_encrypted_storage,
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

    if any(v["vulnerability"] == "implicit_grant_flow" for v in vulnerabilities):
        result["remediation"].append(
            "Migrate from implicit grant to authorization code flow with PKCE; never expose tokens in URL fragments"
        )
    if any(v["vulnerability"] == "jwt_plaintext_storage" for v in vulnerabilities):
        result["remediation"].append(
            "Store JWT tokens in EncryptedSharedPreferences or Android Keystore; never use plaintext SharedPreferences"
        )
    if any(v["vulnerability"] == "refresh_token_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Never log refresh tokens; store in encrypted storage and transmit only over TLS"
        )
    if any(v["vulnerability"] == "hardcoded_client_secret" for v in vulnerabilities):
        result["remediation"].append(
            "Remove client_secret from mobile app code; use PKCE instead of client credentials for public clients"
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
    ArtifactRegistry.register("audit_oauth_jwt_token_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# FCM / Push Notification Abuse Patterns
# ──────────────────────────────────────────────────────────────

FCM_DEX_PATTERNS = {
    "fcm_server_key_exposed": {
        "pattern": rb"(?:server_key|serverKey|API_KEY|fcm_key|AAAA)[^\x00]{0,100}(?:[a-zA-Z0-9_\-:]{30,}|BuildConfig\.FCM|getString)",
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "FCM server key exposed in app (allows sending push notifications to any device token)",
    },
    "fcm_data_leakage": {
        "pattern": rb"(?:FirebaseMessagingService|onMessageReceived|RemoteMessage)[^\x00]{0,300}(?:getData|getNotification|getBody)[^\x00]{0,200}(?:log|Log\.|println|SharedPreferences|broadcast|intent)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "FCM message data leaked to logs/storage/broadcast (push notification content exposure)",
    },
    "notification_intent_injection": {
        "pattern": rb"(?:PendingIntent|NotificationCompat|setContentIntent)[^\x00]{0,300}(?:getActivity|getBroadcast|getService)[^\x00]{0,200}(?:FLAG_MUTABLE|FLAG_UPDATE_CURRENT)[^\x00]{0,100}(?!FLAG_IMMUTABLE)",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Notification PendingIntent with mutable flags (allows intent hijacking via notification tap)",
    },
    "fcm_token_broadcast": {
        "pattern": rb"(?:onNewToken|getToken|FirebaseInstanceId|FirebaseMessaging)[^\x00]{0,300}(?:token|registrationToken)[^\x00]{0,200}(?:broadcast|sendBroadcast|log|Log\.|SharedPreferences|putString)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "FCM registration token leaked via broadcast/logs (device targeting information exposed)",
    },
    "notification_data_cleartext": {
        "pattern": rb"(?:RemoteMessage|notification|push)[^\x00]{0,300}(?:password|token|secret|credential|ssn|credit_card|otp|pin)[^\x00]{0,200}(?:display|show|toast|setText)",
        "severity": "critical",
        "cwe": "CWE-319",
        "description": "Sensitive data in push notification displayed as cleartext (OTP/credentials visible in notification)",
    },
    "topic_subscription_abuse": {
        "pattern": rb"(?:subscribeToTopic|FirebaseMessaging)[^\x00]{0,300}(?:topic|channel)[^\x00]{0,200}(?:admin|debug|internal|test|all_users)",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Subscription to sensitive FCM topics (admin/debug channels accessible to regular users)",
    },
}

# === G-5 Fix: FCM C2通道检测模式 ===
FCM_C2_PATTERNS = {
    "fcm_command_dispatch": {
        "pattern": rb"(?:onMessageReceived|RemoteMessage)[^\x00]{0,400}(?:getData|getBody)[^\x00]{0,400}(?:switch|case|command|cmd|action|type|execute|run|op_code|opcode)",
        "severity": "critical",
        "cwe": "CWE-940",
        "description": "FCM messages used as command dispatch (push notification as C2 channel — receives commands via Firebase)",
    },
    "fcm_dynamic_url_loading": {
        "pattern": rb"(?:onMessageReceived|RemoteMessage)[^\x00]{0,400}(?:getData|getBody)[^\x00]{0,300}(?:URL|HttpURLConnection|OkHttp|Retrofit|download|load|update)",
        "severity": "high",
        "cwe": "CWE-829",
        "description": "FCM triggers dynamic URL/payload loading (C2 server pushes new payload URL via Firebase)",
    },
    "fcm_exfil_trigger": {
        "pattern": rb"(?:onMessageReceived|RemoteMessage)[^\x00]{0,400}(?:getData|getBody)[^\x00]{0,300}(?:upload|send|post|exfil|collect|harvest|steal|gather)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "FCM message triggers data exfiltration (C2 commands device to upload stolen data)",
    },
}

FCM_SAFE_PATTERNS = {
    "immutable_pending_intent": rb"(?:PendingIntent|FLAG_IMMUTABLE)[^\x00]{0,200}(?:NotificationCompat|setContentIntent|notification)",
    "encrypted_notification": rb"(?:RemoteMessage|onMessageReceived)[^\x00]{0,200}(?:decrypt|Cipher|SecretKey|EncryptedSharedPreferences)",
    "fcm_token_validation": rb"(?:onNewToken|getToken)[^\x00]{0,200}(?:validate|verify|server|https|api|authenticate)",
}


@tool("detect_fcm_push_notification_abuse", args_schema=DetectFcmInput)
@standardize_tool_output
def detect_fcm_push_notification_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect Firebase Cloud Messaging and push notification security issues.
    Finds FCM server key exposure, notification data leakage, PendingIntent
    injection via mutable flags, FCM token broadcast, cleartext sensitive
    data in notifications, and sensitive topic subscription.

    Maps to CWE-798 (Hardcoded Credentials), CWE-200 (Info Exposure),
    CWE-927 (Implicit Intent), CWE-319 (Cleartext), CWE-284 (Access Control).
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
    for name, info in FCM_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # G-5 Fix: FCM C2通道检测
    c2_indicators = []
    for name, info in FCM_C2_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            c2_indicators.append(
                {
                    "indicator": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # G-5: 检测 google-services.json + FirebaseMessagingService子类
    has_google_services = False
    has_fcm_service = False
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if "google-services" in entry and entry.endswith(".json"):
                    has_google_services = True
                if entry == "AndroidManifest.xml":
                    _mdata = zf.read(entry)
                    if b"FirebaseMessagingService" in _mdata:
                        has_fcm_service = True
    except Exception:
        pass

    # google-services.json + FirebaseMessagingService + 任何C2 indicator = FCM C2标记
    if has_google_services and has_fcm_service:
        c2_indicators.append(
            {
                "indicator": "fcm_infrastructure_present",
                "severity": "medium",
                "description": "google-services.json + FirebaseMessagingService — FCM infrastructure active, potential C2 backup channel",
            }
        )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in FCM_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_immutable_intent = any(s["pattern"] == "immutable_pending_intent" for s in safe_patterns)
    has_encrypted_notification = any(
        s["pattern"] == "encrypted_notification" for s in safe_patterns
    )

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
        "tool": "detect_fcm_push_notification_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_immutable_intent": has_immutable_intent,
        "has_encrypted_notification": has_encrypted_notification,
        "fcm_c2_indicators": c2_indicators,
        "has_google_services": has_google_services,
        "has_fcm_service": has_fcm_service,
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

    if any(v["vulnerability"] == "fcm_server_key_exposed" for v in vulnerabilities):
        result["remediation"].append(
            "Never embed FCM server key in client app; use Firebase Admin SDK server-side only"
        )
    if any(v["vulnerability"] == "fcm_data_leakage" for v in vulnerabilities):
        result["remediation"].append(
            "Do not log or broadcast push notification data; process sensitive payloads in memory only"
        )
    if any(v["vulnerability"] == "notification_intent_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Use FLAG_IMMUTABLE for notification PendingIntents; avoid FLAG_MUTABLE unless required for inline replies"
        )
    if any(v["vulnerability"] == "notification_data_cleartext" for v in vulnerabilities):
        result["remediation"].append(
            "Never include sensitive data (OTP/credentials) in notification body; use data-only messages with in-app decryption"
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
    ArtifactRegistry.register("detect_fcm_push_notification_abuse", result)
    return result
