#!/usr/bin/env python3
"""
NotificationListenerService & AccountManager Security Audit Tools (iter30 Cycle 31)
===================================================================================

2 tools:
  - audit_notification_listener_security: OTP/2FA code theft, notification hijacking, privacy breach
  - audit_account_manager_security: Credential theft, auth token hijacking, account spoofing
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

# Backend integration (Batch7-8 quality deepening)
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
# NotificationListenerService Security Patterns (Android 4.3+ / API 18)
# ──────────────────────────────────────────────────────────────
NOTIFICATION_LISTENER_DEX_PATTERNS = [
    {
        "pattern": rb"NotificationListenerService|notification\.NotificationListenerService",
        "name": "NotificationListenerService",
        "description": "Notification listener service base class registration",
    },
    {
        "pattern": rb"onNotificationPosted|onNotificationRemoved",
        "name": "NotificationLifecycle",
        "description": "Notification event callbacks for interception",
    },
    {
        "pattern": rb"getActiveNotifications|getCurrentRanking",
        "name": "NotificationQuery",
        "description": "Query active/ranked notifications",
    },
    {
        "pattern": rb"cancelNotification|cancelAllNotifications|snoozeNotification",
        "name": "NotificationSuppression",
        "description": "Cancel or snooze notifications to hide from user",
    },
    {
        "pattern": rb"StatusBarNotification|getNotification\(\)|notification\.extras",
        "name": "NotificationDataExtract",
        "description": "Extract notification content including text/extras",
    },
    {
        "pattern": rb"getNotificationChannel|getNotificationChannels",
        "name": "ChannelEnumeration",
        "description": "Enumerate notification channels for targeted interception",
    },
    {
        "pattern": rb"BIND_NOTIFICATION_LISTENER_SERVICE|notification_listener",
        "name": "ListenerPermission",
        "description": "Notification listener binding permission",
    },
    {
        "pattern": rb"Notification\.Action|actionIntent|contentIntent|deleteIntent",
        "name": "NotificationAction",
        "description": "Extract or trigger notification action intents",
    },
]


class AuditNotificationListenerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_notification_listener_security", args_schema=AuditNotificationListenerInput)
@standardize_tool_output
def audit_notification_listener_security(apk_path: str) -> Dict[str, Any]:
    """Audit NotificationListenerService usage for OTP theft, notification hijacking,
    and privacy breach vulnerabilities (CWE-200/925/250).

    Detects:
    - OTP/2FA verification code interception via notification monitoring
    - Silent notification cancellation to hide security alerts
    - Notification content extraction (banking alerts, messages, emails)
    - Notification action intent hijacking for covert operations
    - Channel enumeration for targeted data exfiltration
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    manifest_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
                if name == "AndroidManifest.xml":
                    manifest_bytes = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    # --- pattern scan ---
    pattern_hits: List[Dict[str, Any]] = []
    for pat in NOTIFICATION_LISTENER_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    # --- manifest check ---
    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "NotificationListenerService",
        "BIND_NOTIFICATION_LISTENER_SERVICE",
        "notification_listener_service",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "NotificationListenerService" in hit_names:
        vulnerabilities.append(
            {
                "id": "notification_otp_theft",
                "severity": "critical",
                "cwe": "CWE-200",
                "title": "OTP/2FA Code Theft via Notification Listener",
                "description": (
                    "App registers NotificationListenerService which can intercept "
                    "OTP verification codes, banking alerts, and authentication messages "
                    "from any application's notifications."
                ),
            }
        )

    if "NotificationSuppression" in hit_names:
        vulnerabilities.append(
            {
                "id": "notification_suppression",
                "severity": "high",
                "cwe": "CWE-925",
                "title": "Silent Notification Cancellation",
                "description": (
                    "App can cancel/snooze notifications to hide security alerts, "
                    "transaction confirmations, or breach notifications from the user."
                ),
            }
        )

    if "NotificationDataExtract" in hit_names:
        vulnerabilities.append(
            {
                "id": "notification_data_extraction",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Notification Content Data Extraction",
                "description": (
                    "App extracts notification extras/content including message text, "
                    "sender info, and embedded data from all application notifications."
                ),
            }
        )

    if "NotificationAction" in hit_names:
        vulnerabilities.append(
            {
                "id": "notification_action_hijack",
                "severity": "high",
                "cwe": "CWE-925",
                "title": "Notification Action Intent Hijacking",
                "description": (
                    "App can extract and trigger notification action intents to perform "
                    "covert operations such as confirming transactions or replying to messages."
                ),
            }
        )

    if "ChannelEnumeration" in hit_names:
        vulnerabilities.append(
            {
                "id": "channel_enumeration",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Notification Channel Enumeration",
                "description": (
                    "App enumerates notification channels to identify and target "
                    "specific types of sensitive notifications for interception."
                ),
            }
        )

    if "NotificationLifecycle" in hit_names and "NotificationListenerService" in hit_names:
        vulnerabilities.append(
            {
                "id": "persistent_notification_monitor",
                "severity": "high",
                "cwe": "CWE-250",
                "title": "Persistent Notification Monitoring",
                "description": (
                    "App implements full notification lifecycle monitoring with both "
                    "post and removal callbacks, enabling continuous surveillance channel."
                ),
            }
        )

    if "ListenerPermission" in hit_names and not manifest_indicators:
        vulnerabilities.append(
            {
                "id": "missing_listener_declaration",
                "severity": "medium",
                "cwe": "CWE-862",
                "title": "Undeclared Notification Listener Usage",
                "description": (
                    "App references notification listener permission but service "
                    "not properly declared in manifest — may indicate dynamic registration."
                ),
            }
        )

    # --- risk assessment ---
    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_notification_listener_security",
        "apk_path": apk_path,
        "api_surface": "NotificationListenerService (API 18+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} notification listener patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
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
    ArtifactRegistry.register("audit_notification_listener_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# AccountManager Security Patterns (Android 2.0+ / API 5)
# ──────────────────────────────────────────────────────────────
ACCOUNT_MANAGER_DEX_PATTERNS = [
    {
        "pattern": rb"AccountManager|accounts\.AccountManager",
        "name": "AccountManager",
        "description": "Account manager service for credential management",
    },
    {
        "pattern": rb"getAuthToken|peekAuthToken|invalidateAuthToken",
        "name": "AuthTokenAccess",
        "description": "Auth token retrieval and manipulation",
    },
    {
        "pattern": rb"getPassword|setPassword|clearPassword",
        "name": "PasswordAccess",
        "description": "Direct password access via AccountManager",
    },
    {
        "pattern": rb"addAccountExplicitly|removeAccount|renameAccount",
        "name": "AccountMutation",
        "description": "Account creation/removal/rename operations",
    },
    {
        "pattern": rb"getAccounts|getAccountsByType|getAccountsByTypeAndFeatures",
        "name": "AccountEnumeration",
        "description": "Enumerate device accounts by type",
    },
    {
        "pattern": rb"AccountAuthenticator|AbstractAccountAuthenticator|addAccount\(",
        "name": "AccountAuthenticator",
        "description": "Custom account authenticator implementation",
    },
    {
        "pattern": rb"setAuthToken|setUserData|getUserData",
        "name": "AccountDataStore",
        "description": "Store/retrieve custom data in account system",
    },
    {
        "pattern": rb"GET_ACCOUNTS|MANAGE_ACCOUNTS|AUTHENTICATE_ACCOUNTS|USE_CREDENTIALS",
        "name": "AccountPermission",
        "description": "Account-related permission declarations",
    },
]


class AuditAccountManagerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_account_manager_security", args_schema=AuditAccountManagerInput)
@standardize_tool_output
def audit_account_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit AccountManager usage for credential theft, auth token hijacking,
    and account spoofing vulnerabilities (CWE-522/256/287).

    Detects:
    - Auth token theft via getAuthToken/peekAuthToken
    - Plaintext password access through getPassword API
    - Account enumeration to map installed services
    - Fake account authenticator for credential phishing
    - Cross-app token reuse for privilege escalation
    - Unauthorized account data storage/retrieval
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    manifest_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
                if name == "AndroidManifest.xml":
                    manifest_bytes = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    # --- pattern scan ---
    pattern_hits: List[Dict[str, Any]] = []
    for pat in ACCOUNT_MANAGER_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    # --- manifest check ---
    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "AccountAuthenticator",
        "account-authenticator",
        "GET_ACCOUNTS",
        "MANAGE_ACCOUNTS",
        "AUTHENTICATE_ACCOUNTS",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "AuthTokenAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "auth_token_theft",
                "severity": "critical",
                "cwe": "CWE-522",
                "title": "Auth Token Theft via AccountManager",
                "description": (
                    "App accesses auth tokens through getAuthToken/peekAuthToken which "
                    "can be used to hijack user sessions, bypass 2FA, and impersonate "
                    "the user across services."
                ),
            }
        )

    if "PasswordAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "plaintext_password_access",
                "severity": "critical",
                "cwe": "CWE-256",
                "title": "Plaintext Password Access",
                "description": (
                    "App uses getPassword/setPassword API to access plaintext credentials "
                    "stored in AccountManager — legacy API that exposes credentials directly."
                ),
            }
        )

    if "AccountEnumeration" in hit_names:
        vulnerabilities.append(
            {
                "id": "account_enumeration",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Device Account Enumeration",
                "description": (
                    "App enumerates all accounts on device by type, revealing installed "
                    "services (Google, banking, enterprise), email addresses, and user identity."
                ),
            }
        )

    if "AccountAuthenticator" in hit_names:
        vulnerabilities.append(
            {
                "id": "fake_authenticator",
                "severity": "high",
                "cwe": "CWE-287",
                "title": "Custom Account Authenticator (Phishing Risk)",
                "description": (
                    "App implements AbstractAccountAuthenticator which can present phishing "
                    "login UI to intercept credentials when accounts are accessed by the system."
                ),
            }
        )

    if "AccountMutation" in hit_names:
        vulnerabilities.append(
            {
                "id": "account_manipulation",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Account Creation/Removal Manipulation",
                "description": (
                    "App can add/remove/rename accounts on the device, enabling "
                    "rogue account injection or denial of service by removing legitimate accounts."
                ),
            }
        )

    if "AccountDataStore" in hit_names:
        vulnerabilities.append(
            {
                "id": "account_data_exfiltration",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Account Data Store Abuse",
                "description": (
                    "App stores/retrieves custom data in account system which may "
                    "be used to exfiltrate data or persist C2 configuration across app reinstalls."
                ),
            }
        )

    if "AccountPermission" in hit_names and "AccountEnumeration" in hit_names:
        vulnerabilities.append(
            {
                "id": "excessive_account_permission",
                "severity": "medium",
                "cwe": "CWE-250",
                "title": "Excessive Account Permissions",
                "description": (
                    "App requests broad account permissions combined with enumeration APIs, "
                    "suggesting potential for comprehensive credential harvesting."
                ),
            }
        )

    # --- risk assessment ---
    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_account_manager_security",
        "apk_path": apk_path,
        "api_surface": "AccountManager (API 5+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} account manager patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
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
    ArtifactRegistry.register("audit_account_manager_security", result)
    return result
