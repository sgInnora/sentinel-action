#!/usr/bin/env python3
"""
TextToSpeech/SpeechRecognizer & RestrictionsManager Security Audit Tools (iter30 Cycle 33)
==========================================================================================

2 tools:
  - audit_speech_security: TTS data exfiltration, voice command injection, speech eavesdropping
  - audit_restrictions_manager_security: Enterprise restriction bypass, MDM policy evasion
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
# Speech Security Patterns (TextToSpeech API 4+ / SpeechRecognizer API 3+)
# ──────────────────────────────────────────────────────────────
SPEECH_DEX_PATTERNS = [
    {
        "pattern": rb"TextToSpeech|tts\.TextToSpeech",
        "name": "TextToSpeech",
        "description": "Text-to-speech engine for audio output",
    },
    {
        "pattern": rb"SpeechRecognizer|speech\.SpeechRecognizer|createSpeechRecognizer",
        "name": "SpeechRecognizer",
        "description": "Speech recognition for voice input capture",
    },
    {
        "pattern": rb"synthesizeToFile|speak\(|setOnUtteranceProgressListener",
        "name": "TTSSynthesize",
        "description": "TTS synthesis operations",
    },
    {
        "pattern": rb"startListening|onResults|onPartialResults|RESULTS_RECOGNITION",
        "name": "VoiceCapture",
        "description": "Voice recognition capture and results",
    },
    {
        "pattern": rb"RecognizerIntent|ACTION_RECOGNIZE_SPEECH|EXTRA_LANGUAGE",
        "name": "RecognizerIntent",
        "description": "Speech recognizer intent for voice input",
    },
    {
        "pattern": rb"setEngineByPackageName|getEngines|getDefaultEngine",
        "name": "TTSEngine",
        "description": "TTS engine selection and enumeration",
    },
    {
        "pattern": rb"VoiceInteractionService|VoiceInteraction|isActiveService",
        "name": "VoiceInteraction",
        "description": "Voice interaction service for system-level voice access",
    },
]


class AuditSpeechInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_speech_security", args_schema=AuditSpeechInput)
@standardize_tool_output
def audit_speech_security(apk_path: str) -> Dict[str, Any]:
    """Audit TextToSpeech and SpeechRecognizer usage for data exfiltration,
    voice eavesdropping, and command injection (CWE-200/319/829).

    Detects:
    - TTS data exfiltration (sensitive text converted to audio files for covert transfer)
    - Voice eavesdropping via continuous speech recognition
    - TTS engine manipulation for data interception
    - Voice interaction service abuse for system-level access
    - Speech recognition result harvesting for credential theft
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
    for pat in SPEECH_DEX_PATTERNS:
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
        "VoiceInteractionService",
        "RecognitionService",
        "TextToSpeechService",
        "RECORD_AUDIO",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "SpeechRecognizer" in hit_names and "VoiceCapture" in hit_names:
        vulnerabilities.append(
            {
                "id": "voice_eavesdropping",
                "severity": "critical",
                "cwe": "CWE-200",
                "title": "Voice Eavesdropping via Speech Recognizer",
                "description": (
                    "App implements continuous speech recognition with result callbacks, "
                    "enabling ambient voice eavesdropping and conversation capture "
                    "when microphone access is granted."
                ),
            }
        )

    if "TTSSynthesize" in hit_names:
        vulnerabilities.append(
            {
                "id": "tts_data_exfiltration",
                "severity": "high",
                "cwe": "CWE-319",
                "title": "TTS Data Exfiltration Channel",
                "description": (
                    "App synthesizes text to audio files which can be used as a covert "
                    "data exfiltration channel — sensitive text converted to audio "
                    "bypasses text-based DLP controls."
                ),
            }
        )

    if "VoiceCapture" in hit_names:
        vulnerabilities.append(
            {
                "id": "speech_result_harvesting",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Speech Recognition Result Harvesting",
                "description": (
                    "App captures speech recognition results which may include "
                    "passwords, PINs, or sensitive verbal communications dictated by the user."
                ),
            }
        )

    if "VoiceInteraction" in hit_names:
        vulnerabilities.append(
            {
                "id": "voice_interaction_abuse",
                "severity": "high",
                "cwe": "CWE-829",
                "title": "Voice Interaction Service Abuse",
                "description": (
                    "App registers as VoiceInteractionService gaining system-level "
                    "voice access, potentially intercepting all voice commands and "
                    "assistant interactions device-wide."
                ),
            }
        )

    if "TTSEngine" in hit_names:
        vulnerabilities.append(
            {
                "id": "tts_engine_manipulation",
                "severity": "medium",
                "cwe": "CWE-284",
                "title": "TTS Engine Selection Manipulation",
                "description": (
                    "App enumerates or selects specific TTS engines which may be "
                    "malicious custom engines that log all synthesized text."
                ),
            }
        )

    if "RecognizerIntent" in hit_names:
        vulnerabilities.append(
            {
                "id": "recognizer_intent_leak",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Speech Recognizer Intent Data Leak",
                "description": (
                    "App uses recognizer intents that may expose recognized text "
                    "to third-party speech recognition services."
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
        "tool": "audit_speech_security",
        "apk_path": apk_path,
        "api_surface": "TextToSpeech (API 4+) / SpeechRecognizer (API 3+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} speech patterns, "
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
    ArtifactRegistry.register("audit_speech_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# RestrictionsManager/UserManager Security Patterns (Android 4.3+ / API 18)
# ──────────────────────────────────────────────────────────────
RESTRICTIONS_DEX_PATTERNS = [
    {
        "pattern": rb"RestrictionsManager|restrictions\.RestrictionsManager",
        "name": "RestrictionsManager",
        "description": "Restrictions manager for enterprise policy access",
    },
    {
        "pattern": rb"UserManager|os\.UserManager|getUserRestrictions",
        "name": "UserManager",
        "description": "User manager for user profile and restriction queries",
    },
    {
        "pattern": rb"addUserRestriction|clearUserRestriction|setUserRestriction",
        "name": "RestrictionMutation",
        "description": "Modify user restrictions",
    },
    {
        "pattern": rb"DISALLOW_INSTALL_APPS|DISALLOW_UNINSTALL_APPS|DISALLOW_DEBUGGING",
        "name": "InstallRestriction",
        "description": "App install/uninstall restriction policies",
    },
    {
        "pattern": rb"DISALLOW_USB_FILE_TRANSFER|DISALLOW_SHARE_LOCATION|DISALLOW_CONFIG_WIFI",
        "name": "DataRestriction",
        "description": "Data transfer and sharing restriction policies",
    },
    {
        "pattern": rb"getApplicationRestrictions|requestPermission|hasRestrictionsProvider",
        "name": "AppRestrictionQuery",
        "description": "Query application-specific restrictions",
    },
    {
        "pattern": rb"isAdminUser|isSystemUser|isGuestUser|getUserProfiles",
        "name": "UserProfileQuery",
        "description": "Query user profile type and enumerate profiles",
    },
]


class AuditRestrictionsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_restrictions_manager_security", args_schema=AuditRestrictionsInput)
@standardize_tool_output
def audit_restrictions_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit RestrictionsManager/UserManager usage for enterprise restriction bypass,
    MDM policy evasion, and user profile abuse (CWE-269/284/863).

    Detects:
    - Enterprise restriction query for DLP/MDM policy evasion
    - User restriction modification to bypass security controls
    - Admin/system user check for privilege escalation
    - App restriction query to discover and circumvent corporate policies
    - User profile enumeration for cross-profile data access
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
    for pat in RESTRICTIONS_DEX_PATTERNS:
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
        "RestrictionsManager",
        "MANAGE_USERS",
        "CREATE_USERS",
        "restrictions_provider",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "RestrictionMutation" in hit_names:
        vulnerabilities.append(
            {
                "id": "restriction_bypass",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Enterprise Restriction Modification",
                "description": (
                    "App modifies user restrictions to bypass enterprise security "
                    "controls — can re-enable app installation, USB transfer, debugging, "
                    "and other restricted capabilities."
                ),
            }
        )

    if "InstallRestriction" in hit_names:
        vulnerabilities.append(
            {
                "id": "install_restriction_evasion",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Install/Uninstall Restriction Evasion",
                "description": (
                    "App queries DISALLOW_INSTALL/UNINSTALL_APPS restrictions to detect "
                    "and potentially circumvent app installation controls set by MDM."
                ),
            }
        )

    if "DataRestriction" in hit_names:
        vulnerabilities.append(
            {
                "id": "data_restriction_evasion",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Data Transfer Restriction Evasion",
                "description": (
                    "App queries data transfer restrictions (USB, location sharing, WiFi config) "
                    "to identify and bypass DLP controls on sensitive data movement."
                ),
            }
        )

    if "UserProfileQuery" in hit_names:
        vulnerabilities.append(
            {
                "id": "user_profile_enumeration",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "User Profile Enumeration",
                "description": (
                    "App queries user profile types (admin/system/guest) and enumerates "
                    "all user profiles — enables targeted attacks against privileged users "
                    "or cross-profile data access."
                ),
            }
        )

    if "AppRestrictionQuery" in hit_names:
        vulnerabilities.append(
            {
                "id": "app_restriction_discovery",
                "severity": "medium",
                "cwe": "CWE-863",
                "title": "Application Restriction Discovery",
                "description": (
                    "App queries application-specific restrictions to discover corporate "
                    "policy configuration and identify circumvention opportunities."
                ),
            }
        )

    if "RestrictionsManager" in hit_names and "UserManager" in hit_names:
        vulnerabilities.append(
            {
                "id": "comprehensive_policy_probe",
                "severity": "medium",
                "cwe": "CWE-284",
                "title": "Comprehensive MDM Policy Probe",
                "description": (
                    "App uses both RestrictionsManager and UserManager to comprehensively "
                    "probe device management policies, user configurations, and restriction state."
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
        "tool": "audit_restrictions_manager_security",
        "apk_path": apk_path,
        "api_surface": "RestrictionsManager/UserManager (API 18+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} restriction patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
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
    ArtifactRegistry.register("audit_restrictions_manager_security", result)
    return result
