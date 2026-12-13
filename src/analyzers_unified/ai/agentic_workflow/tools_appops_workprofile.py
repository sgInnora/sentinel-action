#!/usr/bin/env python3
"""
AppOpsManager & WorkProfile Security Audit Tools (iter30 Cycle 37)
==================================================================

2 tools:
  - audit_appops_security: Runtime permission bypass, covert operation monitoring evasion
  - audit_work_profile_security: Enterprise profile abuse, BYOD data exfiltration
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
# AppOpsManager Security Patterns (Android 4.3+ / API 19)
# ──────────────────────────────────────────────────────────────
APPOPS_DEX_PATTERNS = [
    {
        "pattern": rb"AppOpsManager|app\.AppOpsManager",
        "name": "AppOpsManager",
        "description": "Application operations manager for permission enforcement",
    },
    {
        "pattern": rb"checkOp\b|checkOpNoThrow|noteOp\b|noteOpNoThrow",
        "name": "OpCheck",
        "description": "Operation permission check and recording",
    },
    {
        "pattern": rb"startOp\b|finishOp\b|startWatchingMode|stopWatchingMode",
        "name": "OpLifecycle",
        "description": "Operation lifecycle tracking and monitoring",
    },
    {
        "pattern": rb"setMode\b|setUidMode|setRestriction|OP_COARSE_LOCATION|OP_FINE_LOCATION",
        "name": "OpMutation",
        "description": "Operation mode modification for permission bypass",
    },
    {
        "pattern": rb"OPSTR_CAMERA|OPSTR_RECORD_AUDIO|OPSTR_READ_CONTACTS|OPSTR_GPS",
        "name": "SensitiveOps",
        "description": "Sensitive operation string constants",
    },
    {
        "pattern": rb"unsafeCheckOp|noteProxyOp|MODE_ALLOWED|MODE_IGNORED",
        "name": "OpBypass",
        "description": "Operation bypass and proxy patterns",
    },
    {
        "pattern": rb"getOpsForPackage|getPackagesForOps|getHistoricalOps",
        "name": "OpEnumeration",
        "description": "Operation enumeration across packages",
    },
]


class AuditAppOpsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_appops_security", args_schema=AuditAppOpsInput)
@standardize_tool_output
def audit_appops_security(apk_path: str) -> Dict[str, Any]:
    """Audit AppOpsManager usage for runtime permission bypass, operation monitoring
    evasion, and covert data access (CWE-269/284/862).

    Detects:
    - Runtime permission mode modification to bypass user denials
    - Operation check bypass for covert camera/microphone/location access
    - AppOps monitoring evasion to hide permission usage from privacy dashboards
    - Cross-package operation enumeration for fingerprinting
    - Proxy operation execution to disguise permission usage source
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    pattern_hits: List[Dict[str, Any]] = []
    for pat in APPOPS_DEX_PATTERNS:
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

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "OpMutation" in hit_names:
        vulnerabilities.append(
            {
                "id": "permission_mode_bypass",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Runtime Permission Mode Modification",
                "description": (
                    "App modifies AppOps modes to bypass user-denied permissions — "
                    "can re-enable camera, microphone, or location access that user "
                    "explicitly revoked in settings."
                ),
            }
        )

    if "OpBypass" in hit_names:
        vulnerabilities.append(
            {
                "id": "op_check_bypass",
                "severity": "high",
                "cwe": "CWE-862",
                "title": "Operation Check Bypass",
                "description": (
                    "App uses unsafeCheckOp or proxy operations to bypass normal "
                    "permission enforcement, accessing sensitive resources without "
                    "proper authorization checks."
                ),
            }
        )

    if "SensitiveOps" in hit_names and "OpCheck" in hit_names:
        vulnerabilities.append(
            {
                "id": "covert_sensitive_access",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Covert Sensitive Resource Access",
                "description": (
                    "App checks sensitive operation permissions (camera/audio/location/contacts) "
                    "via AppOps before access — pattern used to silently access resources "
                    "only when permission state allows, avoiding detection."
                ),
            }
        )

    if "OpEnumeration" in hit_names:
        vulnerabilities.append(
            {
                "id": "cross_package_fingerprint",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Cross-Package Operation Fingerprinting",
                "description": (
                    "App enumerates operations across packages to fingerprint installed "
                    "apps and their permission usage patterns."
                ),
            }
        )

    if "OpLifecycle" in hit_names:
        vulnerabilities.append(
            {
                "id": "op_monitoring_evasion",
                "severity": "medium",
                "cwe": "CWE-284",
                "title": "Operation Monitoring Evasion",
                "description": (
                    "App manages operation lifecycle (startOp/finishOp) and watches mode "
                    "changes to time sensitive accesses when monitoring is reduced."
                ),
            }
        )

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
        "tool": "audit_appops_security",
        "apk_path": apk_path,
        "api_surface": "AppOpsManager (API 19+)",
        "pattern_hits": pattern_hits,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} appops patterns, "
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
    ArtifactRegistry.register("audit_appops_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# WorkProfile/ManagedProfile Security Patterns (Android 5.0+ / API 21)
# ──────────────────────────────────────────────────────────────
WORK_PROFILE_DEX_PATTERNS = [
    {
        "pattern": rb"ACTION_PROVISION_MANAGED_PROFILE|ACTION_PROVISION_MANAGED_DEVICE",
        "name": "ProfileProvisioning",
        "description": "Managed profile/device provisioning trigger",
    },
    {
        "pattern": rb"isManagedProfile|isProfile|getManagedProfileId",
        "name": "ProfileDetection",
        "description": "Managed profile detection and identification",
    },
    {
        "pattern": rb"setCrossProfileIntentFilter|addCrossProfileWidgetProvider",
        "name": "CrossProfileConfig",
        "description": "Cross-profile communication configuration",
    },
    {
        "pattern": rb"MANAGED_PROVISIONING|DEVICE_OWNER|PROFILE_OWNER",
        "name": "EnterpriseProvisioning",
        "description": "Enterprise provisioning constants",
    },
    {
        "pattern": rb"getParentProfileInstance|setMasterVolumeMuted|setStatusBarDisabled",
        "name": "ParentProfileAccess",
        "description": "Parent profile access from managed profile",
    },
    {
        "pattern": rb"setSecureSetting|setGlobalSetting|getContentResolverForUser",
        "name": "CrossUserSettings",
        "description": "Cross-user settings access and modification",
    },
    {
        "pattern": rb"UserHandle\.of|myUserId|getSerialNumberForUser",
        "name": "UserIdentification",
        "description": "User/profile identification and enumeration",
    },
]


class AuditWorkProfileInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_work_profile_security", args_schema=AuditWorkProfileInput)
@standardize_tool_output
def audit_work_profile_security(apk_path: str) -> Dict[str, Any]:
    """Audit Work/Managed Profile usage for enterprise data exfiltration,
    BYOD boundary bypass, and profile provisioning abuse (CWE-269/200/284).

    Detects:
    - Unauthorized managed profile provisioning for enterprise hijacking
    - Cross-profile data flow bypassing DLP controls
    - Parent profile access from managed container
    - Cross-user settings modification for security downgrade
    - Profile detection for targeted BYOD attacks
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

    pattern_hits: List[Dict[str, Any]] = []
    for pat in WORK_PROFILE_DEX_PATTERNS:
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

    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "MANAGED_PROVISIONING",
        "BIND_DEVICE_ADMIN",
        "MANAGE_USERS",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "ProfileProvisioning" in hit_names:
        vulnerabilities.append(
            {
                "id": "unauthorized_profile_provisioning",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Unauthorized Managed Profile Provisioning",
                "description": (
                    "App triggers managed profile/device provisioning which can "
                    "create enterprise management containers, gaining device admin "
                    "privileges and persistent control over the device."
                ),
            }
        )

    if "CrossProfileConfig" in hit_names:
        vulnerabilities.append(
            {
                "id": "cross_profile_data_bypass",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Cross-Profile Data Flow Bypass",
                "description": (
                    "App configures cross-profile intent filters or widget providers "
                    "to enable data flow between work and personal profiles, "
                    "bypassing DLP and container isolation."
                ),
            }
        )

    if "ParentProfileAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "parent_profile_access",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Parent Profile Access from Work Container",
                "description": (
                    "App accesses parent profile instance from managed container, "
                    "potentially reading personal data or modifying device-wide settings."
                ),
            }
        )

    if "CrossUserSettings" in hit_names:
        vulnerabilities.append(
            {
                "id": "cross_user_settings_modification",
                "severity": "high",
                "cwe": "CWE-269",
                "title": "Cross-User Settings Modification",
                "description": (
                    "App modifies secure/global settings across user boundaries, "
                    "potentially downgrading security settings in the personal profile "
                    "from the work container."
                ),
            }
        )

    if "ProfileDetection" in hit_names:
        vulnerabilities.append(
            {
                "id": "profile_detection_targeting",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Profile Detection for Targeted Attack",
                "description": (
                    "App detects managed profile status to customize behavior — "
                    "may behave differently in enterprise vs personal context "
                    "to evade corporate security monitoring."
                ),
            }
        )

    if "UserIdentification" in hit_names:
        vulnerabilities.append(
            {
                "id": "user_handle_enumeration",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "User Handle Enumeration",
                "description": (
                    "App enumerates user handles/IDs to discover and target "
                    "specific user profiles on the device."
                ),
            }
        )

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
        "tool": "audit_work_profile_security",
        "apk_path": apk_path,
        "api_surface": "WorkProfile/ManagedProfile (API 21+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} work profile patterns, "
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
    ArtifactRegistry.register("audit_work_profile_security", result)
    return result
