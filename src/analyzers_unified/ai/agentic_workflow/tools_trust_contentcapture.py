#!/usr/bin/env python3
"""
TrustAgent & ContentCaptureService Security Audit Tools (iter30 Cycle 20)
=========================================================================

2 tools:
  - audit_trust_agent_security: Lock screen bypass via TrustAgentService abuse
  - audit_content_capture_security: Silent UI content harvesting via ContentCaptureService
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
# TrustAgent patterns
# ──────────────────────────────────────────────────────────────
TRUST_AGENT_MANIFEST_PATTERNS = [
    rb"BIND_TRUST_AGENT",
    rb"android\.service\.trust\.TrustAgentService",
    rb"TrustAgentService",
]

TRUST_AGENT_DEX_PATTERNS = [
    {
        "pattern": rb"TrustAgentService",
        "name": "TrustAgentService",
        "description": "Extends TrustAgentService base class",
    },
    {
        "pattern": rb"grantTrust",
        "name": "grantTrust",
        "description": "Programmatically grants device trust (unlocks device)",
    },
    {
        "pattern": rb"revokeTrust",
        "name": "revokeTrust",
        "description": "Revokes device trust (re-locks device)",
    },
    {
        "pattern": rb"setManagingTrust",
        "name": "setManagingTrust",
        "description": "Declares this agent is managing trust state",
    },
    {
        "pattern": rb"onTrustTimeout",
        "name": "onTrustTimeout",
        "description": "Trust timeout callback",
    },
    {
        "pattern": rb"KeyguardManager|isKeyguardSecure|dismissKeyguard",
        "name": "KeyguardManager",
        "description": "Keyguard/lock screen interaction",
    },
]


class AuditTrustAgentInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_trust_agent_security", args_schema=AuditTrustAgentInput)
@standardize_tool_output
def audit_trust_agent_security(apk_path: str) -> Dict[str, Any]:
    """Audit TrustAgentService security in an APK.

    Detects trust agent implementations that can bypass lock screen:
    - TrustAgentService declaration without proper permission (CWE-862)
    - Unconditional grantTrust() calls (CWE-287)
    - Missing trust timeout configuration (CWE-613)
    - Keyguard dismissal patterns
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            # Read manifest
            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            # Read DEX
            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # ── Step 1: Check manifest for TrustAgent declaration ──
            has_manifest_declaration = any(
                re.search(pat, manifest_data, re.IGNORECASE)
                for pat in TRUST_AGENT_MANIFEST_PATTERNS
            )

            # ── Step 2: Check DEX for TrustAgent API usage ──
            api_usage: List[Dict[str, str]] = []
            for tp in TRUST_AGENT_DEX_PATTERNS:
                if re.search(tp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": tp["name"],
                            "description": tp["description"],
                        }
                    )

            has_trust_agent = has_manifest_declaration or any(
                a["name"] == "TrustAgentService" for a in api_usage
            )

            if not has_trust_agent:
                return {
                    "has_trust_agent": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # ── Step 3: Build vulnerabilities ──
            vulnerabilities: List[Dict[str, Any]] = []

            # Check for grantTrust without conditions
            has_grant = any(a["name"] == "grantTrust" for a in api_usage)
            has_timeout = any(a["name"] == "onTrustTimeout" for a in api_usage)
            has_revoke = any(a["name"] == "revokeTrust" for a in api_usage)

            if has_grant:
                # Check if grantTrust has conditions (biometric, location, etc.)
                has_conditions = bool(
                    re.search(
                        rb"biometric|fingerprint|face|location|bluetooth|wifi|proximity",
                        dex_data,
                        re.IGNORECASE,
                    )
                )
                if not has_conditions:
                    vulnerabilities.append(
                        {
                            "type": "unconditional_grant_trust",
                            "severity": "critical",
                            "cwe": "CWE-287",
                            "description": (
                                "grantTrust() called without apparent conditional checks — "
                                "may unconditionally bypass lock screen"
                            ),
                        }
                    )

            if has_grant and not has_timeout:
                vulnerabilities.append(
                    {
                        "type": "missing_trust_timeout",
                        "severity": "high",
                        "cwe": "CWE-613",
                        "description": (
                            "TrustAgent grants trust without timeout handling — "
                            "device may remain unlocked indefinitely"
                        ),
                    }
                )

            if has_grant and not has_revoke:
                vulnerabilities.append(
                    {
                        "type": "missing_trust_revocation",
                        "severity": "high",
                        "cwe": "CWE-613",
                        "description": (
                            "TrustAgent grants trust but never revokes — "
                            "no mechanism to re-lock device when conditions change"
                        ),
                    }
                )

            # Check for missing BIND_TRUST_AGENT permission
            has_bind_perm = bool(re.search(rb"BIND_TRUST_AGENT", manifest_data, re.IGNORECASE))
            if has_trust_agent and not has_bind_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_bind_permission",
                        "severity": "high",
                        "cwe": "CWE-862",
                        "description": (
                            "TrustAgentService without BIND_TRUST_AGENT permission — "
                            "may be bindable by unauthorized apps"
                        ),
                    }
                )

            # Keyguard dismissal
            has_keyguard = any(a["name"] == "KeyguardManager" for a in api_usage)
            if has_keyguard:
                vulnerabilities.append(
                    {
                        "type": "keyguard_manipulation",
                        "severity": "medium",
                        "cwe": "CWE-287",
                        "description": (
                            "Direct KeyguardManager interaction detected — "
                            "may attempt to dismiss lock screen programmatically"
                        ),
                    }
                )

            # ── Step 4: Recommendations ──
            recommendations: List[str] = []
            if has_grant:
                recommendations.append(
                    "Require strong authentication factors (biometric/proximity) before grantTrust()"
                )
            if not has_timeout:
                recommendations.append(
                    "Implement onTrustTimeout() and set reasonable trust duration limits"
                )
            if not has_revoke:
                recommendations.append(
                    "Implement revokeTrust() when unlock conditions are no longer met"
                )
            recommendations.append(
                "Ensure TrustAgentService is protected with BIND_TRUST_AGENT permission"
            )
            recommendations.append("Test trust agent behavior under device policy restrictions")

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

            # Cross-reference
            auth_data = ArtifactRegistry.find("detect_authentication_bypass")
            auth_note = None
            if auth_data:
                auth_note = "Auth bypass artifact available for cross-referencing trust agent"

            result = {
                "has_trust_agent": True,
                "has_manifest_declaration": has_manifest_declaration,
                "has_grant_trust": has_grant,
                "has_revoke_trust": has_revoke,
                "has_trust_timeout": has_timeout,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            if auth_note:
                result["auth_crossref"] = auth_note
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
            ArtifactRegistry.register("audit_trust_agent_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_trust_agent_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# ContentCaptureService Security
# ──────────────────────────────────────────────────────────────
CONTENT_CAPTURE_MANIFEST_PATTERNS = [
    rb"BIND_CONTENT_CAPTURE_SERVICE",
    rb"ContentCaptureService",
    rb"android\.service\.contentcapture",
    rb"content.capture",
]

CONTENT_CAPTURE_DEX_PATTERNS = [
    {
        "pattern": rb"ContentCaptureService",
        "name": "ContentCaptureService",
        "description": "Extends ContentCaptureService base class",
    },
    {
        "pattern": rb"onCreateContentCaptureSession",
        "name": "onCreateContentCaptureSession",
        "description": "Creates content capture session",
    },
    {
        "pattern": rb"onDestroyContentCaptureSession",
        "name": "onDestroyContentCaptureSession",
        "description": "Destroys content capture session",
    },
    {
        "pattern": rb"ContentCaptureEvent",
        "name": "ContentCaptureEvent",
        "description": "Processes captured content events",
    },
    {
        "pattern": rb"ContentCaptureManager",
        "name": "ContentCaptureManager",
        "description": "Content capture system manager",
    },
    {
        "pattern": rb"ContentCaptureCondition",
        "name": "ContentCaptureCondition",
        "description": "Conditions for content capture activation",
    },
    {
        "pattern": rb"setContentCaptureEnabled|isContentCaptureEnabled",
        "name": "ContentCaptureToggle",
        "description": "Enables/disables content capture",
    },
]


class AuditContentCaptureInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_content_capture_security", args_schema=AuditContentCaptureInput)
@standardize_tool_output
def audit_content_capture_security(apk_path: str) -> Dict[str, Any]:
    """Audit ContentCaptureService security in an APK.

    Detects content capture implementations that can harvest UI content:
    - ContentCaptureService with wildcard package access (CWE-200)
    - Missing BIND_CONTENT_CAPTURE_SERVICE permission (CWE-862)
    - Content event logging without user consent (CWE-359)
    - Data exfiltration via captured content
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            # Read manifest
            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            # Read DEX
            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Read XML config files
            xml_configs = {}
            for entry in entry_names:
                if entry.startswith("res/xml/") and entry.endswith(".xml"):
                    xml_configs[entry] = zf.read(entry)

            # ── Step 1: Check manifest for ContentCapture declaration ──
            has_manifest_declaration = any(
                re.search(pat, manifest_data, re.IGNORECASE)
                for pat in CONTENT_CAPTURE_MANIFEST_PATTERNS
            )

            # ── Step 2: Check DEX for ContentCapture API usage ──
            api_usage: List[Dict[str, str]] = []
            for cp in CONTENT_CAPTURE_DEX_PATTERNS:
                if re.search(cp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": cp["name"],
                            "description": cp["description"],
                        }
                    )

            has_content_capture = has_manifest_declaration or any(
                a["name"] == "ContentCaptureService" for a in api_usage
            )

            if not has_content_capture:
                return {
                    "has_content_capture": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # ── Step 3: Check for wildcard access in XML config ──
            has_wildcard_access = False
            config_details: List[str] = []
            for path, data in xml_configs.items():
                if re.search(rb"content.capture|ContentCapture", data, re.IGNORECASE):
                    config_details.append(path)
                    if b"*" in data or re.search(rb"allowedPackages.*\*", data, re.IGNORECASE):
                        has_wildcard_access = True

            # ── Step 4: Build vulnerabilities ──
            vulnerabilities: List[Dict[str, Any]] = []

            # Wildcard package access
            if has_wildcard_access:
                vulnerabilities.append(
                    {
                        "type": "wildcard_content_capture",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "ContentCaptureService config allows wildcard (*) package access — "
                            "can harvest UI content from ALL apps on the device"
                        ),
                    }
                )

            # Content capture service without bind permission
            has_bind_perm = bool(
                re.search(rb"BIND_CONTENT_CAPTURE_SERVICE", manifest_data, re.IGNORECASE)
            )
            if has_content_capture and not has_bind_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_bind_permission",
                        "severity": "high",
                        "cwe": "CWE-862",
                        "description": (
                            "ContentCaptureService without BIND_CONTENT_CAPTURE_SERVICE permission — "
                            "may be accessible to unauthorized apps"
                        ),
                    }
                )

            # Content event processing (data harvesting)
            has_event_processing = any(a["name"] == "ContentCaptureEvent" for a in api_usage)
            if has_event_processing:
                # Check for network/storage in conjunction
                has_network = bool(
                    re.search(
                        rb"HttpURLConnection|OkHttp|Retrofit|HttpClient|URLConnection",
                        dex_data,
                        re.IGNORECASE,
                    )
                )
                has_file_write = bool(
                    re.search(
                        rb"FileOutputStream|FileWriter|BufferedWriter", dex_data, re.IGNORECASE
                    )
                )
                if has_network:
                    vulnerabilities.append(
                        {
                            "type": "content_exfiltration_network",
                            "severity": "critical",
                            "cwe": "CWE-359",
                            "description": (
                                "ContentCaptureService processes events AND has network access — "
                                "captured UI content may be exfiltrated to remote server"
                            ),
                        }
                    )
                if has_file_write:
                    vulnerabilities.append(
                        {
                            "type": "content_logging_to_file",
                            "severity": "high",
                            "cwe": "CWE-532",
                            "description": (
                                "ContentCaptureService writes captured events to file — "
                                "sensitive content may be logged persistently"
                            ),
                        }
                    )

            # Session creation without consent check
            has_session = any(a["name"] == "onCreateContentCaptureSession" for a in api_usage)
            has_consent = bool(
                re.search(
                    rb"consent|permission.*dialog|user.*agree|opt.in", dex_data, re.IGNORECASE
                )
            )
            if has_session and not has_consent:
                vulnerabilities.append(
                    {
                        "type": "no_user_consent",
                        "severity": "high",
                        "cwe": "CWE-359",
                        "description": (
                            "Content capture session created without user consent mechanism — "
                            "UI content harvested silently"
                        ),
                    }
                )

            # ── Step 5: Recommendations ──
            recommendations: List[str] = []
            if has_wildcard_access:
                recommendations.append(
                    "Restrict allowedPackages to specific apps instead of wildcard (*)"
                )
            if has_event_processing:
                recommendations.append("Minimize captured content to strictly necessary fields")
                recommendations.append(
                    "Never transmit captured content over network without user consent"
                )
            recommendations.append(
                "Ensure ContentCaptureService is protected with BIND_CONTENT_CAPTURE_SERVICE"
            )
            recommendations.append(
                "Implement user-visible consent flow before activating content capture"
            )
            recommendations.append(
                "Use setContentCaptureEnabled(false) to disable capture in sensitive views"
            )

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

            # Cross-reference
            privacy_data = ArtifactRegistry.find("detect_privacy_violations")
            privacy_note = None
            if privacy_data:
                privacy_note = "Privacy artifact available for cross-referencing content capture"

            result = {
                "has_content_capture": True,
                "has_manifest_declaration": has_manifest_declaration,
                "has_wildcard_access": has_wildcard_access,
                "has_event_processing": has_event_processing,
                "config_files": config_details,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            if privacy_note:
                result["privacy_crossref"] = privacy_note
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
            ArtifactRegistry.register("audit_content_capture_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_content_capture_security failed: %s", e)
        return {"error": str(e)}
