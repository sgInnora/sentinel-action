#!/usr/bin/env python3
"""
CrossProfileApps & WifiP2pManager Security Audit Tools (iter30 Cycle 30)
=========================================================================

2 tools:
  - audit_cross_profile_security: Work/personal profile boundary bypass, DLP evasion
  - audit_wifi_p2p_security: P2P network hijacking, peer discovery tracking, MitM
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

# Backend integration: APK analyzer + enhanced security engine (Batch3)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.enhanced_security_engine import EnhancedSecurityEngine

    _HAS_SECURITY_ENGINE = True
except ImportError:
    _HAS_SECURITY_ENGINE = False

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
# CrossProfileApps Security Patterns (Android 9+ / API 28)
# ──────────────────────────────────────────────────────────────
CROSSPROFILE_DEX_PATTERNS = [
    {
        "pattern": rb"CrossProfileApps|crossProfileApps",
        "name": "CrossProfileApps",
        "description": "Cross-profile apps API for work/personal boundary",
    },
    {
        "pattern": rb"startMainActivity|startActivity.*profile",
        "name": "CrossLaunch",
        "description": "Launch activity across profile boundary",
    },
    {
        "pattern": rb"getTargetUserProfiles|getProfileSwitchingLabel",
        "name": "ProfileDiscovery",
        "description": "Discover available user profiles",
    },
    {
        "pattern": rb"CrossProfileIntentFilter|addCrossProfileIntentFilter",
        "name": "IntentFilter",
        "description": "Cross-profile intent filtering",
    },
    {
        "pattern": rb"INTERACT_ACROSS_PROFILES|INTERACT_ACROSS_USERS",
        "name": "CrossPermission",
        "description": "Cross-profile interaction permission",
    },
    {
        "pattern": rb"CrossProfileContentProvider|canRequestInteractAcrossProfiles",
        "name": "CrossContent",
        "description": "Cross-profile content access",
    },
]


class AuditCrossProfileInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_cross_profile_security", args_schema=AuditCrossProfileInput)
@standardize_tool_output
def audit_cross_profile_security(apk_path: str) -> Dict[str, Any]:
    """Audit CrossProfileApps usage in an APK (Android 9+).

    Detects work/personal profile boundary issues:
    - DLP policy bypass via cross-profile launch (CWE-269)
    - Data exfiltration across profile boundary (CWE-200)
    - Unauthorized profile enumeration (CWE-200)
    - Intent filter manipulation (CWE-284)
    - Cross-profile content access (CWE-284)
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
            for cp in CROSSPROFILE_DEX_PATTERNS:
                if re.search(cp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": cp["name"],
                            "description": cp["description"],
                        }
                    )

            has_crossprofile = any(a["name"] == "CrossProfileApps" for a in api_usage)

            if not has_crossprofile:
                return {
                    "has_cross_profile": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_launch = any(a["name"] == "CrossLaunch" for a in api_usage)
            has_discovery = any(a["name"] == "ProfileDiscovery" for a in api_usage)
            has_filter = any(a["name"] == "IntentFilter" for a in api_usage)
            has_perm = any(a["name"] == "CrossPermission" for a in api_usage)
            has_content = any(a["name"] == "CrossContent" for a in api_usage)

            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )

            # DLP bypass via cross-profile launch
            if has_launch:
                vulnerabilities.append(
                    {
                        "type": "dlp_bypass",
                        "severity": "critical",
                        "cwe": "CWE-269",
                        "description": (
                            "App launches activities across profile boundary — "
                            "can bypass Data Loss Prevention policies to move "
                            "corporate data to personal profile"
                        ),
                    }
                )

            # Profile enumeration
            if has_discovery:
                vulnerabilities.append(
                    {
                        "type": "profile_enumeration",
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "description": (
                            "App enumerates available user profiles — can discover "
                            "work profile existence and configuration"
                        ),
                    }
                )

            # Cross-profile data exfiltration
            if has_launch and has_network:
                vulnerabilities.append(
                    {
                        "type": "cross_profile_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "Cross-profile launch with network — work profile data "
                            "may be exfiltrated via personal profile network access"
                        ),
                    }
                )

            # Intent filter manipulation
            if has_filter:
                vulnerabilities.append(
                    {
                        "type": "cross_profile_intent_hijack",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "App adds cross-profile intent filters — can intercept "
                            "intents crossing profile boundary to steal data"
                        ),
                    }
                )

            # Cross-profile content access
            if has_content:
                vulnerabilities.append(
                    {
                        "type": "cross_profile_content_access",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "App accesses content providers across profiles — "
                            "can read work profile data from personal context"
                        ),
                    }
                )

            # Missing cross-profile permission
            if has_launch and not has_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_cross_profile_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": (
                            "Cross-profile activity launch without INTERACT_ACROSS_PROFILES — "
                            "may exploit implicit cross-profile access"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_launch:
                recommendations.append(
                    "Validate cross-profile activity launches are user-initiated"
                )
            if has_content:
                recommendations.append(
                    "Restrict cross-profile content provider access to minimum needed"
                )
            recommendations.append("Declare INTERACT_ACROSS_PROFILES permission explicitly")
            recommendations.append("Implement DLP checks before cross-profile data transfer")
            recommendations.append("Audit cross-profile intent filters for data leak paths")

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
                "has_cross_profile": True,
                "has_cross_launch": has_launch,
                "has_profile_discovery": has_discovery,
                "has_intent_filter": has_filter,
                "has_cross_permission": has_perm,
                "has_cross_content": has_content,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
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
            ArtifactRegistry.register("audit_cross_profile_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_cross_profile_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# WifiP2pManager Security (Android 4.0+ / API 14)
# ──────────────────────────────────────────────────────────────
WIFIP2P_DEX_PATTERNS = [
    {
        "pattern": rb"WifiP2pManager",
        "name": "WifiP2pManager",
        "description": "Wi-Fi Direct/P2P manager API",
    },
    {
        "pattern": rb"discoverPeers|requestPeers|PeerListListener",
        "name": "PeerDiscovery",
        "description": "Discover nearby Wi-Fi P2P peers",
    },
    {
        "pattern": rb"connect\(|WifiP2pConfig",
        "name": "P2PConnect",
        "description": "Connect to Wi-Fi P2P peer",
    },
    {
        "pattern": rb"createGroup|removeGroup|requestGroupInfo",
        "name": "GroupOwner",
        "description": "P2P group owner management",
    },
    {
        "pattern": rb"requestConnectionInfo|WifiP2pInfo|groupOwnerAddress",
        "name": "ConnectionInfo",
        "description": "P2P connection info with IP addresses",
    },
    {
        "pattern": rb"discoverServices|addServiceRequest|WifiP2pServiceInfo",
        "name": "ServiceDiscovery",
        "description": "P2P service discovery (Bonjour/UPnP)",
    },
]


class AuditWifiP2pInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_wifi_p2p_security", args_schema=AuditWifiP2pInput)
@standardize_tool_output
def audit_wifi_p2p_security(apk_path: str) -> Dict[str, Any]:
    """Audit WifiP2pManager usage in an APK (Android 4.0+).

    Detects Wi-Fi Direct/P2P security issues:
    - Peer discovery for location tracking (CWE-200)
    - Unencrypted P2P data transfer (CWE-319)
    - Group owner MitM attack (CWE-300)
    - P2P data exfiltration (CWE-200)
    - Service discovery information leak (CWE-200)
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

            # Read manifest for permission check
            manifest_data = b""
            for entry in entry_names:
                if entry.endswith("AndroidManifest.xml"):
                    manifest_data = zf.read(entry)
                    break

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for wp in WIFIP2P_DEX_PATTERNS:
                if re.search(wp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": wp["name"],
                            "description": wp["description"],
                        }
                    )

            has_p2p = any(a["name"] == "WifiP2pManager" for a in api_usage)

            if not has_p2p:
                return {
                    "has_wifi_p2p": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_peer_discovery = any(a["name"] == "PeerDiscovery" for a in api_usage)
            has_connect = any(a["name"] == "P2PConnect" for a in api_usage)
            has_group = any(a["name"] == "GroupOwner" for a in api_usage)
            has_conn_info = any(a["name"] == "ConnectionInfo" for a in api_usage)
            has_service = any(a["name"] == "ServiceDiscovery" for a in api_usage)

            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )

            # Check fine location permission (required for P2P since Android 10)
            has_location_perm = bool(
                re.search(
                    rb"ACCESS_FINE_LOCATION|NEARBY_WIFI_DEVICES",
                    manifest_data + dex_data,
                    re.IGNORECASE,
                )
            )

            # Peer discovery for tracking
            if has_peer_discovery:
                vulnerabilities.append(
                    {
                        "type": "peer_tracking",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App discovers nearby Wi-Fi P2P peers — can track "
                            "nearby devices, infer user location and social graph"
                        ),
                    }
                )

            # Group owner MitM
            if has_group:
                vulnerabilities.append(
                    {
                        "type": "p2p_mitm",
                        "severity": "critical",
                        "cwe": "CWE-300",
                        "description": (
                            "App creates P2P group as owner — controls all group "
                            "traffic, can perform MitM on connected peers"
                        ),
                    }
                )

            # Unencrypted P2P transfer
            has_encrypt = bool(
                re.search(rb"SSLSocket|TLSv1|encrypt|Cipher|SecretKey", dex_data, re.IGNORECASE)
            )
            if has_connect and not has_encrypt:
                vulnerabilities.append(
                    {
                        "type": "unencrypted_p2p_transfer",
                        "severity": "high",
                        "cwe": "CWE-319",
                        "description": (
                            "P2P connection without apparent encryption — data "
                            "transferred via Wi-Fi Direct may be intercepted"
                        ),
                    }
                )

            # P2P data exfiltration
            if has_connect and has_network:
                vulnerabilities.append(
                    {
                        "type": "p2p_data_exfiltration",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "P2P connection with internet network — data received "
                            "via P2P may be forwarded to remote server"
                        ),
                    }
                )

            # Service discovery info leak
            if has_service:
                vulnerabilities.append(
                    {
                        "type": "service_discovery_leak",
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "description": (
                            "App uses P2P service discovery — can enumerate nearby "
                            "services and device capabilities"
                        ),
                    }
                )

            # Connection info IP address exposure
            if has_conn_info:
                vulnerabilities.append(
                    {
                        "type": "ip_address_exposure",
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "description": (
                            "App reads P2P connection info including IP addresses — "
                            "exposes network topology of connected devices"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_group:
                recommendations.append("Encrypt all P2P group traffic with TLS/DTLS")
            if has_peer_discovery:
                recommendations.append("Minimize peer discovery duration to reduce tracking window")
            if has_connect:
                recommendations.append("Implement mutual authentication for P2P connections")
            recommendations.append(
                "Request NEARBY_WIFI_DEVICES (Android 13+) instead of FINE_LOCATION"
            )
            recommendations.append("Validate peer identity before exchanging sensitive data")
            recommendations.append(
                "Implement P2P session timeout to prevent persistent connections"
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

            result = {
                "has_wifi_p2p": True,
                "has_peer_discovery": has_peer_discovery,
                "has_p2p_connect": has_connect,
                "has_group_owner": has_group,
                "has_connection_info": has_conn_info,
                "has_service_discovery": has_service,
                "has_location_permission": has_location_perm,
                "has_encryption": has_encrypt,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            # Backend integration (quality deepening)
            if _HAS_SECURITY_ENGINE:
                try:
                    _be = EnhancedSecurityEngine()
                    _br = _be.analyze_apk(apk_path)
                    if isinstance(_br, dict):
                        result.setdefault("backend_findings", []).extend(
                            _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                        )
                        result["backend_enhanced"] = True
                except Exception:
                    pass
            ArtifactRegistry.register("audit_wifi_p2p_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_wifi_p2p_security failed: %s", e)
        return {"error": str(e)}
