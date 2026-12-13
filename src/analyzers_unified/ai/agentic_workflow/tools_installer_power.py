#!/usr/bin/env python3
"""
PackageInstaller & PowerManager Security Audit Tools (iter30 Cycle 34)
=====================================================================

2 tools:
  - audit_package_installer_security: Silent app install, sideloading, malicious update
  - audit_power_manager_security: Background persistence, WakeLock abuse, battery evasion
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
# PackageInstaller Security Patterns (Android 5.0+ / API 21)
# ──────────────────────────────────────────────────────────────
PACKAGE_INSTALLER_DEX_PATTERNS = [
    {
        "pattern": rb"PackageInstaller|content\.pm\.PackageInstaller",
        "name": "PackageInstaller",
        "description": "Package installer API for app installation",
    },
    {
        "pattern": rb"createSession|openSession|SessionParams",
        "name": "InstallSession",
        "description": "Install session creation for staged installs",
    },
    {
        "pattern": rb"SessionCallback|onCreated|onFinished|registerSessionCallback",
        "name": "SessionMonitor",
        "description": "Monitor installation sessions from other apps",
    },
    {
        "pattern": rb"REQUEST_INSTALL_PACKAGES|INSTALL_PACKAGES|canRequestPackageInstalls",
        "name": "InstallPermission",
        "description": "Package install permission declarations",
    },
    {
        "pattern": rb"ACTION_INSTALL_PACKAGE|EXTRA_NOT_UNKNOWN_SOURCE|installPackage",
        "name": "LegacyInstall",
        "description": "Legacy package install intent APIs",
    },
    {
        "pattern": rb"DELETE_PACKAGES|REQUEST_DELETE_PACKAGES|uninstallPackage",
        "name": "PackageDelete",
        "description": "Package deletion/uninstall capability",
    },
    {
        "pattern": rb"setOriginatingUri|setReferrerUri|setInstallLocation",
        "name": "InstallConfig",
        "description": "Install session configuration for origin spoofing",
    },
]


class AuditPackageInstallerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_package_installer_security", args_schema=AuditPackageInstallerInput)
@standardize_tool_output
def audit_package_installer_security(apk_path: str) -> Dict[str, Any]:
    """Audit PackageInstaller usage for silent app installation, sideloading,
    and malicious update vulnerabilities (CWE-829/284/269).

    Detects:
    - Silent package installation without user consent
    - Install session monitoring to detect security tool installation
    - Package deletion to remove security/antivirus apps
    - Origin URI spoofing to disguise malware as legitimate updates
    - Legacy install APIs that bypass modern security checks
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
    for pat in PACKAGE_INSTALLER_DEX_PATTERNS:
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
        "REQUEST_INSTALL_PACKAGES",
        "INSTALL_PACKAGES",
        "REQUEST_DELETE_PACKAGES",
        "DELETE_PACKAGES",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "InstallSession" in hit_names and "PackageInstaller" in hit_names:
        vulnerabilities.append(
            {
                "id": "silent_app_install",
                "severity": "critical",
                "cwe": "CWE-829",
                "title": "Silent Package Installation",
                "description": (
                    "App creates install sessions via PackageInstaller API enabling "
                    "staged silent app installation — can deploy malware, spyware, "
                    "or backdoors without user awareness."
                ),
            }
        )

    if "SessionMonitor" in hit_names:
        vulnerabilities.append(
            {
                "id": "install_session_monitoring",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Install Session Monitoring",
                "description": (
                    "App monitors package installation sessions from other apps, "
                    "enabling detection of security tool installation to trigger evasion, "
                    "or intercepting update packages."
                ),
            }
        )

    if "PackageDelete" in hit_names:
        vulnerabilities.append(
            {
                "id": "security_app_removal",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Security App Removal Capability",
                "description": (
                    "App can uninstall other packages — may target security tools, "
                    "antivirus, or MDM agents to eliminate detection capability."
                ),
            }
        )

    if "InstallConfig" in hit_names:
        vulnerabilities.append(
            {
                "id": "origin_spoofing",
                "severity": "high",
                "cwe": "CWE-290",
                "title": "Install Origin URI Spoofing",
                "description": (
                    "App configures install session with custom originating/referrer URIs "
                    "to disguise malware as legitimate Play Store or OEM updates."
                ),
            }
        )

    if "LegacyInstall" in hit_names:
        vulnerabilities.append(
            {
                "id": "legacy_install_bypass",
                "severity": "medium",
                "cwe": "CWE-829",
                "title": "Legacy Install API Usage",
                "description": (
                    "App uses deprecated ACTION_INSTALL_PACKAGE intent API which "
                    "may bypass modern install permission checks on older Android versions."
                ),
            }
        )

    if "InstallPermission" in hit_names and "InstallSession" not in hit_names:
        vulnerabilities.append(
            {
                "id": "install_permission_probe",
                "severity": "medium",
                "cwe": "CWE-269",
                "title": "Install Permission Capability Check",
                "description": (
                    "App checks canRequestPackageInstalls without active install sessions — "
                    "may be probing install capability for future exploitation."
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
        "tool": "audit_package_installer_security",
        "apk_path": apk_path,
        "api_surface": "PackageInstaller (API 21+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} package installer patterns, "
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
    ArtifactRegistry.register("audit_package_installer_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# PowerManager Security Patterns (Android 1.0+ / API 1)
# ──────────────────────────────────────────────────────────────
POWER_MANAGER_DEX_PATTERNS = [
    {
        "pattern": rb"PowerManager|os\.PowerManager",
        "name": "PowerManager",
        "description": "Power manager service for wake lock and battery",
    },
    {
        "pattern": rb"WakeLock|newWakeLock|PARTIAL_WAKE_LOCK|FULL_WAKE_LOCK",
        "name": "WakeLock",
        "description": "Wake lock acquisition for background persistence",
    },
    {
        "pattern": rb"REQUEST_IGNORE_BATTERY_OPTIMIZATIONS|isIgnoringBatteryOptimizations",
        "name": "BatteryBypass",
        "description": "Battery optimization bypass for persistent background execution",
    },
    {
        "pattern": rb"ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS|BATTERY_STATS",
        "name": "BatteryOptAction",
        "description": "Battery optimization bypass intent action",
    },
    {
        "pattern": rb"isInteractive|isScreenOn|isPowerSaveMode|isDeviceIdleMode",
        "name": "DeviceState",
        "description": "Device power state queries for timing attacks",
    },
    {
        "pattern": rb"goToSleep|wakeUp|reboot|REBOOT",
        "name": "PowerControl",
        "description": "Device power control operations",
    },
    {
        "pattern": rb"WAKE_LOCK|DEVICE_POWER|setStayOnWhilePluggedIn",
        "name": "PowerPermission",
        "description": "Power-related permission declarations",
    },
]


class AuditPowerManagerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_power_manager_security", args_schema=AuditPowerManagerInput)
@standardize_tool_output
def audit_power_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit PowerManager usage for background persistence, WakeLock abuse,
    and battery optimization evasion (CWE-400/250/269).

    Detects:
    - WakeLock abuse for persistent background execution (spyware pattern)
    - Battery optimization bypass to survive Doze mode
    - Device state queries for timing covert operations
    - Power control abuse (force sleep/wake/reboot)
    - Persistent foreground service combined with wake locks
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
    for pat in POWER_MANAGER_DEX_PATTERNS:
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
        "WAKE_LOCK",
        "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        "DEVICE_POWER",
        "REBOOT",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "WakeLock" in hit_names and "BatteryBypass" in hit_names:
        vulnerabilities.append(
            {
                "id": "persistent_background_spyware",
                "severity": "critical",
                "cwe": "CWE-400",
                "title": "Persistent Background Execution (Spyware Pattern)",
                "description": (
                    "App combines WakeLock acquisition with battery optimization bypass "
                    "to maintain persistent background execution — classic spyware/stalkerware "
                    "pattern for continuous surveillance."
                ),
            }
        )

    if "BatteryBypass" in hit_names:
        vulnerabilities.append(
            {
                "id": "battery_optimization_bypass",
                "severity": "high",
                "cwe": "CWE-250",
                "title": "Battery Optimization Bypass",
                "description": (
                    "App requests exemption from battery optimization (Doze mode) "
                    "to maintain persistent background connections for C2 communication "
                    "or continuous data exfiltration."
                ),
            }
        )

    if "WakeLock" in hit_names:
        vulnerabilities.append(
            {
                "id": "wakelock_abuse",
                "severity": "high",
                "cwe": "CWE-400",
                "title": "WakeLock Resource Abuse",
                "description": (
                    "App acquires wake locks to prevent device from sleeping — enables "
                    "background CPU execution for mining, C2 polling, or data collection "
                    "while draining battery as a side effect."
                ),
            }
        )

    if "PowerControl" in hit_names:
        vulnerabilities.append(
            {
                "id": "power_control_abuse",
                "severity": "high",
                "cwe": "CWE-269",
                "title": "Device Power Control Abuse",
                "description": (
                    "App uses power control APIs (sleep/wake/reboot) which can be used "
                    "to force device restart for privilege escalation or to disrupt "
                    "security monitoring."
                ),
            }
        )

    if "DeviceState" in hit_names:
        vulnerabilities.append(
            {
                "id": "power_state_timing",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Device Power State Timing Attack",
                "description": (
                    "App queries device interactive/idle/power-save state to time "
                    "malicious operations when user is not actively using device."
                ),
            }
        )

    if "PowerPermission" in hit_names and "WakeLock" not in hit_names:
        vulnerabilities.append(
            {
                "id": "power_permission_probe",
                "severity": "medium",
                "cwe": "CWE-250",
                "title": "Power Permission Without Active WakeLock",
                "description": (
                    "App declares power-related permissions but no active WakeLock usage "
                    "detected — may indicate dynamically loaded wake lock code."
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
        "tool": "audit_power_manager_security",
        "apk_path": apk_path,
        "api_surface": "PowerManager (API 1+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} power manager patterns, "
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
    ArtifactRegistry.register("audit_power_manager_security", result)
    return result
