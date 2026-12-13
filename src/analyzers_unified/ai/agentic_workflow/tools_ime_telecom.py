#!/usr/bin/env python3
"""
InputMethod & TelecomManager Security Audit Tools (iter30 Cycle 29)
===================================================================

2 tools:
  - audit_input_method_security: Keylogging, input injection, data exfiltration via custom IME
  - audit_telecom_security: Call hijacking, premium rate dialing, phone account abuse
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

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# InputMethodService Security Patterns (Android 1.5+ / API 3)
# ──────────────────────────────────────────────────────────────
IME_DEX_PATTERNS = [
    {
        "pattern": rb"InputMethodService|InputMethodManager",
        "name": "InputMethodService",
        "description": "Input method service / manager API",
    },
    {
        "pattern": rb"onStartInput|onFinishInput|onStartInputView",
        "name": "InputLifecycle",
        "description": "Input session lifecycle callbacks",
    },
    {
        "pattern": rb"getCurrentInputEditorInfo|EditorInfo",
        "name": "EditorInfo",
        "description": "Editor info access (field type, package)",
    },
    {
        "pattern": rb"sendDownUpKeyEvents|sendKeyEvent|commitText",
        "name": "InputInjection",
        "description": "Key event / text injection into editor",
    },
    {
        "pattern": rb"onKey|onPress|onRelease|KeyEvent",
        "name": "KeyCapture",
        "description": "Key press/release event capture",
    },
    {
        "pattern": rb"InputConnection|getExtractedText|getTextBeforeCursor|getTextAfterCursor",
        "name": "InputConnection",
        "description": "Direct text extraction from input field",
    },
    {
        "pattern": rb"BIND_INPUT_METHOD|android\.permission\.BIND_INPUT_METHOD",
        "name": "BindPermission",
        "description": "Input method binding permission",
    },
]


class AuditInputMethodInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_input_method_security", args_schema=AuditInputMethodInput)
@standardize_tool_output
def audit_input_method_security(apk_path: str) -> Dict[str, Any]:
    """Audit InputMethodService security in an APK (Android 1.5+).

    Detects custom keyboard/IME security issues:
    - Keylogging via input event capture (CWE-200)
    - Input injection / UI manipulation (CWE-74)
    - Text extraction from sensitive fields (CWE-200)
    - Credential harvesting via EditorInfo (CWE-522)
    - Data exfiltration via network (CWE-200)
    - Missing BIND_INPUT_METHOD permission (CWE-862)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for ip in IME_DEX_PATTERNS:
                if re.search(ip["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": ip["name"],
                            "description": ip["description"],
                        }
                    )

            has_ime = any(a["name"] == "InputMethodService" for a in api_usage)

            if not has_ime:
                return {
                    "has_input_method": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_lifecycle = any(a["name"] == "InputLifecycle" for a in api_usage)
            has_editor = any(a["name"] == "EditorInfo" for a in api_usage)
            has_injection = any(a["name"] == "InputInjection" for a in api_usage)
            has_key_capture = any(a["name"] == "KeyCapture" for a in api_usage)
            has_input_conn = any(a["name"] == "InputConnection" for a in api_usage)
            has_bind_perm = any(a["name"] == "BindPermission" for a in api_usage)

            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )

            # Keylogging via key capture
            if has_key_capture:
                vulnerabilities.append(
                    {
                        "type": "keylogging",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "IME captures key press/release events — can record "
                            "all user keystrokes including passwords and PII"
                        ),
                    }
                )

            # Text extraction from sensitive fields
            if has_input_conn:
                vulnerabilities.append(
                    {
                        "type": "text_extraction",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "IME uses InputConnection to extract text from fields — "
                            "can read passwords, messages, and sensitive data directly"
                        ),
                    }
                )

            # Input injection
            if has_injection:
                vulnerabilities.append(
                    {
                        "type": "input_injection",
                        "severity": "high",
                        "cwe": "CWE-74",
                        "description": (
                            "IME injects key events or text into editor — can "
                            "manipulate UI, auto-fill forms, or execute commands"
                        ),
                    }
                )

            # Credential harvesting via EditorInfo
            if has_editor and has_key_capture:
                vulnerabilities.append(
                    {
                        "type": "credential_harvesting",
                        "severity": "critical",
                        "cwe": "CWE-522",
                        "description": (
                            "IME accesses EditorInfo (field type/package) + captures "
                            "keys — can identify password fields and harvest credentials"
                        ),
                    }
                )

            # Data exfiltration via network
            if has_key_capture and has_network:
                vulnerabilities.append(
                    {
                        "type": "ime_data_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "IME captures keystrokes and has network access — "
                            "captured input data may be exfiltrated to remote server"
                        ),
                    }
                )

            # Missing BIND_INPUT_METHOD permission
            if not has_bind_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_bind_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": (
                            "IME service without BIND_INPUT_METHOD permission — "
                            "may be improperly bound or lack system protection"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_key_capture:
                recommendations.append(
                    "Never log or transmit raw keystroke data — "
                    "process only what's needed for input prediction"
                )
            if has_input_conn:
                recommendations.append(
                    "Minimize InputConnection usage — avoid extracting text "
                    "from password or sensitive fields"
                )
            if has_injection:
                recommendations.append("Validate all injected key events originate from user input")
            recommendations.append(
                "Declare BIND_INPUT_METHOD permission to prevent unauthorized binding"
            )
            recommendations.append("Implement data-at-rest encryption for any cached input data")
            recommendations.append("Follow Google's IME security best practices for keyboard apps")

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_input_method": True,
                "has_lifecycle": has_lifecycle,
                "has_editor_info": has_editor,
                "has_input_injection": has_injection,
                "has_key_capture": has_key_capture,
                "has_input_connection": has_input_conn,
                "has_bind_permission": has_bind_perm,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_input_method_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_input_method_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# TelecomManager Security (Android 5.0+ / API 21)
# ──────────────────────────────────────────────────────────────
TELECOM_DEX_PATTERNS = [
    {
        "pattern": rb"TelecomManager",
        "name": "TelecomManager",
        "description": "Telecom management API",
    },
    {
        "pattern": rb"placeCall|silenceRinger|acceptRingingCall",
        "name": "CallControl",
        "description": "Call placement/acceptance/silence",
    },
    {
        "pattern": rb"InCallService|onCallAdded|onCallRemoved",
        "name": "InCallService",
        "description": "In-call UI service",
    },
    {
        "pattern": rb"PhoneAccountHandle|registerPhoneAccount",
        "name": "PhoneAccount",
        "description": "Phone account registration",
    },
    {
        "pattern": rb"addNewIncomingCall|isIncomingCallPermitted",
        "name": "IncomingCall",
        "description": "Incoming call injection/check",
    },
    {
        "pattern": rb"endCall|disconnectCall|holdCall",
        "name": "CallTermination",
        "description": "Call termination/hold control",
    },
    {
        "pattern": rb"ConnectionService|BIND_CONNECTION_SERVICE",
        "name": "ConnectionService",
        "description": "Telephony connection service",
    },
]


class AuditTelecomInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_telecom_security", args_schema=AuditTelecomInput)
@standardize_tool_output
def audit_telecom_security(apk_path: str) -> Dict[str, Any]:
    """Audit TelecomManager usage in an APK (Android 5.0+).

    Detects telephony security issues:
    - Premium rate auto-dialing (CWE-284)
    - Call hijacking/interception (CWE-200)
    - Fake incoming call injection (CWE-20)
    - Phone account abuse (CWE-269)
    - Call data exfiltration (CWE-200)
    - Unauthorized call termination (CWE-284)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for tp in TELECOM_DEX_PATTERNS:
                if re.search(tp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": tp["name"],
                            "description": tp["description"],
                        }
                    )

            has_telecom = any(a["name"] == "TelecomManager" for a in api_usage)

            if not has_telecom:
                return {
                    "has_telecom": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_call_control = any(a["name"] == "CallControl" for a in api_usage)
            has_incall = any(a["name"] == "InCallService" for a in api_usage)
            has_phone_account = any(a["name"] == "PhoneAccount" for a in api_usage)
            has_incoming = any(a["name"] == "IncomingCall" for a in api_usage)
            has_termination = any(a["name"] == "CallTermination" for a in api_usage)
            has_connection = any(a["name"] == "ConnectionService" for a in api_usage)

            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )

            # Premium rate auto-dialing
            has_tel_uri = bool(re.search(rb"tel:|sip:|Uri\.parse", dex_data, re.IGNORECASE))
            if has_call_control and has_tel_uri:
                vulnerabilities.append(
                    {
                        "type": "premium_rate_dialing",
                        "severity": "critical",
                        "cwe": "CWE-284",
                        "description": (
                            "App can place calls with URI patterns — may auto-dial "
                            "premium rate or toll numbers causing financial loss"
                        ),
                    }
                )

            # Call interception via InCallService
            if has_incall:
                vulnerabilities.append(
                    {
                        "type": "call_interception",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App implements InCallService — can monitor, record, "
                            "or manipulate active calls and call metadata"
                        ),
                    }
                )

            # Fake incoming call injection
            if has_incoming:
                vulnerabilities.append(
                    {
                        "type": "fake_incoming_call",
                        "severity": "high",
                        "cwe": "CWE-20",
                        "description": (
                            "App can inject fake incoming calls — may be used for "
                            "social engineering or UI disruption attacks"
                        ),
                    }
                )

            # Phone account registration abuse
            if has_phone_account:
                vulnerabilities.append(
                    {
                        "type": "phone_account_abuse",
                        "severity": "high",
                        "cwe": "CWE-269",
                        "description": (
                            "App registers custom phone accounts — may intercept "
                            "calls or create unauthorized telephony channels"
                        ),
                    }
                )

            # Unauthorized call termination
            if has_termination and not has_incall:
                vulnerabilities.append(
                    {
                        "type": "unauthorized_call_termination",
                        "severity": "medium",
                        "cwe": "CWE-284",
                        "description": (
                            "App can terminate calls without InCallService — "
                            "may silently drop calls or block incoming calls"
                        ),
                    }
                )

            # Call data exfiltration
            if has_incall and has_network:
                vulnerabilities.append(
                    {
                        "type": "call_data_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "InCallService with network access — call metadata, "
                            "recordings, or DTMF tones may be exfiltrated"
                        ),
                    }
                )

            # Connection service abuse
            if has_connection:
                vulnerabilities.append(
                    {
                        "type": "connection_service_abuse",
                        "severity": "high",
                        "cwe": "CWE-269",
                        "description": (
                            "App implements ConnectionService — controls telephony "
                            "connections, may redirect or manipulate call routing"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_call_control:
                recommendations.append("Require explicit user confirmation before placing calls")
            if has_incall:
                recommendations.append(
                    "Audit InCallService for unauthorized call recording or logging"
                )
            if has_phone_account:
                recommendations.append(
                    "Validate PhoneAccount registrations are legitimate and necessary"
                )
            recommendations.append("Declare CALL_PHONE permission and request at runtime")
            recommendations.append("Implement call intent verification to prevent URI injection")
            recommendations.append("Follow Android Telecom security guidelines for VoIP apps")

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_telecom": True,
                "has_call_control": has_call_control,
                "has_incall_service": has_incall,
                "has_phone_account": has_phone_account,
                "has_incoming_call": has_incoming,
                "has_call_termination": has_termination,
                "has_connection_service": has_connection,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_telecom_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_telecom_security failed: %s", e)
        return {"error": str(e)}
