#!/usr/bin/env python3
"""
PlayIntegrity Bypass Detection & WebRTC Data Channel Leaks (iter30 C60)
========================================================================

2 tools:
  - detect_play_integrity_bypass: Detect SafetyNet/PlayIntegrity attestation
    bypass via Magisk hooks, spoofed device properties, mock attestation
    responses, and root hiding libraries.
  - detect_webrtc_data_leaks: Find WebRTC IP leakage via ICE candidates,
    insecure DataChannel usage, missing SRTP, unencrypted SDP exchange,
    and getUserMedia permission abuse.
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
# PlayIntegrity / SafetyNet Bypass Patterns
# ──────────────────────────────────────────────────────────────

INTEGRITY_VULN_PATTERNS = {
    "magisk_fingerprint": {
        "pattern": rb"(?:libMagisk|/sbin/magisk|magisk\.db|MagiskHide|magisk_patched|com\.topjohnwu\.magisk)",
        "severity": "critical",
        "cwe": "CWE-697",
        "description": "Magisk root hiding framework detected (PlayIntegrity bypass tool)",
    },
    "mock_attestation": {
        "pattern": rb"(?:mock|fake|spoof)[^\x00]{0,100}(?:attestation|SafetyNet|PlayIntegrity|integrity)",
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "Mocked/spoofed attestation response (integrity verification bypass)",
    },
    "device_prop_spoof": {
        "pattern": rb"(?:ro\.build\.fingerprint|ro\.product\.model|ro\.secure|ro\.debuggable)[^\x00]{0,100}(?:set|put|spoof|override)",
        "severity": "high",
        "cwe": "CWE-697",
        "description": "Device property spoofing (fake device attestation profile)",
    },
    "xposed_hook": {
        "pattern": rb"(?:de\.robv\.android\.xposed|XposedBridge|XposedHelpers|lspd|LSPosed)",
        "severity": "critical",
        "cwe": "CWE-697",
        "description": "Xposed/LSPosed framework detected (method hooking for bypass)",
    },
    "shamiko_hide": {
        "pattern": rb"(?:shamiko|zygisk|riru)[^\x00]{0,100}(?:hide|deny|exclude)",
        "severity": "high",
        "cwe": "CWE-697",
        "description": "Shamiko/Zygisk hiding module (undetectable root)",
    },
    "integrity_always_pass": {
        "pattern": rb"(?:MEETS_BASIC_INTEGRITY|MEETS_DEVICE_INTEGRITY|MEETS_STRONG_INTEGRITY)[^\x00]{0,100}(?:true|always|force)",
        "severity": "critical",
        "cwe": "CWE-697",
        "description": "Hardcoded integrity verdict pass (attestation bypass)",
    },
}

INTEGRITY_SAFE_PATTERNS = {
    "play_integrity_api": rb"PlayIntegrityManager|IntegrityTokenRequest|StandardIntegrityManager",
    "safetynet_api": rb"SafetyNetClient|SafetyNet\.getClient|attest\(",
    "nonce_validation": rb"(?:nonce|requestHash)[^\x00]{0,200}(?:verify|validate|check)",
}


class DetectIntegrityInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectWebrtcInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_play_integrity_bypass", args_schema=DetectIntegrityInput)
@standardize_tool_output
def detect_play_integrity_bypass(apk_path: str) -> Dict[str, Any]:
    """Detect PlayIntegrity/SafetyNet attestation bypass indicators. Finds
    Magisk/Xposed/Shamiko root hiding, mocked attestation responses, device
    property spoofing, and hardcoded integrity verdicts.

    Maps to CWE-697 (Incorrect Comparison), CWE-295 (Improper Certificate Validation).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    lib_names: List[str] = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name.startswith("lib/") and name.endswith(".so"):
                    lib_names.append(os.path.basename(name))
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in INTEGRITY_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Check native libs for known bypass libraries
    bypass_libs = {"libmagisk.so", "libriru.so", "libzygisk.so", "libxposed.so"}
    found_bypass_libs = [l for l in lib_names if l.lower() in bypass_libs]
    if found_bypass_libs:
        vulnerabilities.append(
            {
                "vulnerability": "bypass_native_lib",
                "severity": "critical",
                "cwe": "CWE-697",
                "description": f"Root bypass native library: {', '.join(found_bypass_libs)}",
            }
        )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in INTEGRITY_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_integrity_api = any(s["pattern"] == "play_integrity_api" for s in safe_patterns)
    has_nonce = any(s["pattern"] == "nonce_validation" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_play_integrity_bypass",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_integrity_api": has_integrity_api,
        "has_nonce_validation": has_nonce,
        "bypass_libs": found_bypass_libs,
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

    if any(v["vulnerability"] == "magisk_fingerprint" for v in vulnerabilities):
        result["remediation"].append(
            "Use Play Integrity API with server-side nonce verification; do not rely on client-side root checks"
        )
    if any(v["vulnerability"] == "mock_attestation" for v in vulnerabilities):
        result["remediation"].append(
            "Validate attestation token on server; verify certificate chain against Google root CA"
        )
    if not has_nonce and has_integrity_api:
        result["remediation"].append(
            "Always include server-generated nonce in integrity requests to prevent replay attacks"
        )
    if found_bypass_libs:
        result["remediation"].append(
            "Strip root bypass libraries from APK; implement tamper detection for native libraries"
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
    ArtifactRegistry.register("detect_play_integrity_bypass", result)
    return result


# ──────────────────────────────────────────────────────────────
# WebRTC Data Channel / IP Leak Patterns
# ──────────────────────────────────────────────────────────────

WEBRTC_VULN_PATTERNS = {
    "ice_candidate_leak": {
        "pattern": rb"(?:onIceCandidate|iceCandidate|candidate:)[^\x00]{0,300}(?:srflx|relay|host|prflx)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "ICE candidate exposure (local/public IP leak via WebRTC)",
    },
    "datachannel_unencrypted": {
        "pattern": rb"createDataChannel\([^\)]*\)(?!.*(?:ordered|maxRetransmits|protocol.*SCTP))",
        "severity": "medium",
        "cwe": "CWE-319",
        "description": "WebRTC DataChannel without explicit security configuration",
    },
    "stun_public": {
        "pattern": rb"stun:[^\x00]{0,100}(?:stun\.l\.google|stun[0-9]\.l\.google|turn\.)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Public STUN server usage (IP address resolution to external server)",
    },
    "sdp_unencrypted": {
        "pattern": rb"(?:setLocalDescription|setRemoteDescription)[^\x00]{0,300}(?!.*a=fingerprint|DTLS|SRTP)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "SDP exchange without DTLS/SRTP enforcement (unencrypted media)",
    },
    "getusermedia_broad": {
        "pattern": rb"getUserMedia\([^\)]*(?:audio:\s*true|video:\s*true)",
        "severity": "medium",
        "cwe": "CWE-250",
        "description": "Broad getUserMedia request (camera/microphone access without constraints)",
    },
    "webrtc_stats_leak": {
        "pattern": rb"getStats\(\)[^\x00]{0,300}(?:localCandidate|remoteCandidate|candidatePair)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "WebRTC stats API leaking connection metadata (IP fingerprinting)",
    },
}

WEBRTC_SAFE_PATTERNS = {
    "dtls_srtp": rb"(?:a=fingerprint|DtlsSrtpKeyAgreement|DTLS|SRTP_AES128_CM_SHA1_80)",
    "ice_candidate_filter": rb"(?:filterIceCandidates|iceCandidatePolicy|candidatePoolSize)",
    "turn_only": rb"(?:iceTransportPolicy.*relay|IceTransportsType\.RELAY)",
}


@tool("detect_webrtc_data_leaks", args_schema=DetectWebrtcInput)
@standardize_tool_output
def detect_webrtc_data_leaks(apk_path: str) -> Dict[str, Any]:
    """Detect WebRTC data channel and IP leak vulnerabilities. Finds ICE
    candidate IP exposure, unencrypted DataChannel, public STUN server usage,
    SDP without DTLS/SRTP, broad getUserMedia, and stats API metadata leaks.

    Maps to CWE-200 (Information Exposure), CWE-319 (Cleartext Transmission),
    CWE-250 (Execution with Unnecessary Privileges).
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

    has_webrtc = bool(
        re.search(
            rb"(?:org\.webrtc|WebRTC|PeerConnection|RTCPeerConnection)", dex_data, re.IGNORECASE
        )
    )

    if not has_webrtc:
        result = {
            "tool": "detect_webrtc_data_leaks",
            "apk_path": apk_path,
            "risk_level": "info",
            "has_webrtc": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "stats": {"vulnerabilities": 0, "safe_patterns": 0},
            "summary": "No WebRTC usage detected",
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
        ArtifactRegistry.register("detect_webrtc_data_leaks", result)
        return result

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in WEBRTC_VULN_PATTERNS.items():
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
    for name, pattern in WEBRTC_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_dtls = any(s["pattern"] == "dtls_srtp" for s in safe_patterns)
    has_ice_filter = any(s["pattern"] == "ice_candidate_filter" for s in safe_patterns)
    has_turn_only = any(s["pattern"] == "turn_only" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2 or (high_count >= 1 and not has_dtls):
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_webrtc_data_leaks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_webrtc": True,
        "has_dtls_srtp": has_dtls,
        "has_ice_filter": has_ice_filter,
        "has_turn_only": has_turn_only,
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

    if any(v["vulnerability"] == "ice_candidate_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Filter ICE candidates to remove host/srflx types; use TURN relay-only mode to prevent IP leaks"
        )
    if not has_dtls:
        result["remediation"].append(
            "Enforce DTLS-SRTP for all WebRTC connections; verify a=fingerprint in SDP"
        )
    if any(v["vulnerability"] == "stun_public" for v in vulnerabilities) and not has_turn_only:
        result["remediation"].append(
            "Use TURN relay-only (iceTransportPolicy: relay) to prevent STUN IP resolution leaks"
        )
    if any(v["vulnerability"] == "getusermedia_broad" for v in vulnerabilities):
        result["remediation"].append(
            "Use constrained getUserMedia with specific resolution/fps; request minimum necessary permissions"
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
    ArtifactRegistry.register("detect_webrtc_data_leaks", result)
    return result
