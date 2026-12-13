#!/usr/bin/env python3
"""
USB & Binder/AIDL Security Audit Tools (iter30 Cycle 40)
========================================================

2 tools:
  - audit_usb_security: USB host/accessory data exfiltration, BadUSB, device hijacking
  - audit_binder_security: IPC privilege escalation, unprotected AIDL services, sandbox escape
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
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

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
# USB Security Patterns (Android 3.1+ / API 12)
# ──────────────────────────────────────────────────────────────
USB_DEX_PATTERNS = [
    {
        "pattern": rb"UsbManager|android\.hardware\.usb\.UsbManager",
        "name": "UsbManagerAPI",
        "description": "USB host/accessory management API",
    },
    {
        "pattern": rb"UsbDevice\b|UsbDeviceConnection|openDevice",
        "name": "UsbDeviceAccess",
        "description": "USB device enumeration and connection",
    },
    {
        "pattern": rb"UsbAccessory|openAccessory|getAccessoryList",
        "name": "UsbAccessory",
        "description": "USB accessory mode for device-to-device communication",
    },
    {
        "pattern": rb"bulkTransfer|controlTransfer|claimInterface",
        "name": "UsbDataTransfer",
        "description": "Raw USB data transfer operations",
    },
    {
        "pattern": rb"UsbEndpoint|getEndpointCount|getMaxPacketSize",
        "name": "UsbEndpoint",
        "description": "USB endpoint enumeration and configuration",
    },
    {
        "pattern": rb"UsbRequest|UsbInterface|getInterfaceCount",
        "name": "UsbInterface",
        "description": "USB interface and async request handling",
    },
    {
        "pattern": rb"ACTION_USB_DEVICE_ATTACHED|ACTION_USB_ACCESSORY_ATTACHED",
        "name": "UsbAutoLaunch",
        "description": "USB auto-launch on device attach",
    },
]


class AuditUsbInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_usb_security", args_schema=AuditUsbInput)
@standardize_tool_output
def audit_usb_security(apk_path: str) -> Dict[str, Any]:
    """Audit USB host/accessory usage for data exfiltration, BadUSB attacks,
    and unauthorized device access (CWE-200/269/400/913).

    Detects:
    - Raw USB data transfer for covert data exfiltration to external devices
    - USB auto-launch hijacking for automatic malware activation
    - USB accessory mode abuse for device-to-device data theft
    - USB endpoint enumeration for attack surface mapping
    - USB interface claiming for exclusive device control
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
    for pat in USB_DEX_PATTERNS:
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
        "android.hardware.usb.host",
        "android.hardware.usb.accessory",
        "USB_DEVICE_ATTACHED",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "UsbDataTransfer" in hit_names:
        vulnerabilities.append(
            {
                "id": "usb_data_exfiltration",
                "severity": "critical",
                "cwe": "CWE-200",
                "title": "USB Raw Data Transfer Exfiltration",
                "description": (
                    "App performs bulk/control USB transfers enabling covert "
                    "data exfiltration to connected USB devices — bypasses "
                    "network monitoring and firewall controls entirely."
                ),
            }
        )

    if "UsbAutoLaunch" in hit_names:
        vulnerabilities.append(
            {
                "id": "usb_auto_launch_hijack",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "USB Auto-Launch Device Hijacking",
                "description": (
                    "App registers for USB device/accessory attach events to "
                    "auto-launch when specific USB devices connect — enables "
                    "BadUSB attacks and automatic malware activation."
                ),
            }
        )

    if "UsbDeviceAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "usb_device_enumeration",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "USB Device Enumeration and Access",
                "description": (
                    "App enumerates and opens USB devices to read device "
                    "descriptors, serial numbers, and data — can identify "
                    "connected hardware and access external storage."
                ),
            }
        )

    if "UsbAccessory" in hit_names:
        vulnerabilities.append(
            {
                "id": "usb_accessory_abuse",
                "severity": "high",
                "cwe": "CWE-913",
                "title": "USB Accessory Mode Abuse",
                "description": (
                    "App uses USB accessory mode for device-to-device "
                    "communication — enables data transfer to rogue "
                    "accessories disguised as legitimate peripherals."
                ),
            }
        )

    if "UsbEndpoint" in hit_names or "UsbInterface" in hit_names:
        vulnerabilities.append(
            {
                "id": "usb_interface_control",
                "severity": "medium",
                "cwe": "CWE-400",
                "title": "USB Interface Control and Enumeration",
                "description": (
                    "App claims USB interfaces and enumerates endpoints — "
                    "exclusive interface control can lock out legitimate "
                    "drivers and enable raw device manipulation."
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
        "tool": "audit_usb_security",
        "apk_path": apk_path,
        "api_surface": "UsbManager/UsbDevice (API 12+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} USB patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
    # Backend integration (quality deepening)
    if _HAS_ENHANCED_BINARY_ANALYZER:
        try:
            _be = EnhancedBinaryAnalyzer()
            _br = _be.analyze_file(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_usb_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Binder / AIDL Security Patterns (API 1+)
# ──────────────────────────────────────────────────────────────
BINDER_DEX_PATTERNS = [
    {
        "pattern": rb"android\.os\.Binder|Landroid/os/Binder;",
        "name": "BinderAPI",
        "description": "Android Binder IPC mechanism",
    },
    {
        "pattern": rb"onTransact\b|transact\b|Parcel\.obtain",
        "name": "BinderTransact",
        "description": "Binder transaction handling (IPC message processing)",
    },
    {
        "pattern": rb"\.Stub\b|\.Stub\.asInterface|\.Proxy\b",
        "name": "AIDLStub",
        "description": "AIDL-generated stub/proxy classes for IPC",
    },
    {
        "pattern": rb"enforceCallingOrSelfPermission|enforceCallingPermission|checkCallingPermission",
        "name": "BinderPermCheck",
        "description": "Binder caller permission enforcement",
    },
    {
        "pattern": rb"getCallingUid|getCallingPid|clearCallingIdentity",
        "name": "BinderCallerID",
        "description": "Binder caller identity inspection",
    },
    {
        "pattern": rb"ServiceManager\.getService|ServiceManager\.addService|bindService",
        "name": "ServiceBinding",
        "description": "System service binding and registration",
    },
    {
        "pattern": rb"Messenger|Handler\.obtainMessage|IBinder\.DeathRecipient",
        "name": "MessengerIPC",
        "description": "Messenger-based IPC and death notification",
    },
]


class AuditBinderInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_binder_security", args_schema=AuditBinderInput)
@standardize_tool_output
def audit_binder_security(apk_path: str) -> Dict[str, Any]:
    """Audit Binder/AIDL usage for IPC privilege escalation, unprotected
    service interfaces, and sandbox escape (CWE-269/284/922/200).

    Detects:
    - Unprotected AIDL service interfaces accepting unauthorized calls
    - Missing permission checks on Binder transactions
    - Caller identity manipulation for privilege escalation
    - System service binding for unauthorized access
    - Binder transaction fuzzing surface for memory corruption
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
    for pat in BINDER_DEX_PATTERNS:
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

    if "AIDLStub" in hit_names and "BinderPermCheck" not in hit_names:
        vulnerabilities.append(
            {
                "id": "unprotected_aidl_service",
                "severity": "critical",
                "cwe": "CWE-284",
                "title": "Unprotected AIDL Service Interface",
                "description": (
                    "App exposes AIDL Stub interfaces without permission "
                    "enforcement — any app on the device can invoke "
                    "privileged operations through the unprotected IPC."
                ),
            }
        )

    if "BinderCallerID" in hit_names:
        vulnerabilities.append(
            {
                "id": "caller_identity_manipulation",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Binder Caller Identity Manipulation",
                "description": (
                    "App inspects or clears Binder calling identity — "
                    "clearCallingIdentity can be misused to escalate "
                    "privileges by assuming system identity for subsequent calls."
                ),
            }
        )

    if "BinderTransact" in hit_names:
        vulnerabilities.append(
            {
                "id": "binder_transaction_surface",
                "severity": "high",
                "cwe": "CWE-922",
                "title": "Raw Binder Transaction Processing",
                "description": (
                    "App handles raw Binder transactions via onTransact — "
                    "custom Parcel deserialization without validation is a "
                    "common source of type confusion and RCE vulnerabilities."
                ),
            }
        )

    if "ServiceBinding" in hit_names:
        vulnerabilities.append(
            {
                "id": "system_service_binding",
                "severity": "high",
                "cwe": "CWE-269",
                "title": "System Service Binding",
                "description": (
                    "App binds to or registers system services via ServiceManager — "
                    "unauthorized service access can lead to privilege escalation "
                    "and system-level operation execution."
                ),
            }
        )

    if "MessengerIPC" in hit_names:
        vulnerabilities.append(
            {
                "id": "messenger_ipc_exposure",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Messenger-Based IPC Exposure",
                "description": (
                    "App uses Messenger for IPC or monitors service death — "
                    "Message-based IPC often lacks authentication and can be "
                    "intercepted or spoofed by malicious apps."
                ),
            }
        )

    if "AIDLStub" in hit_names and "BinderPermCheck" in hit_names:
        vulnerabilities.append(
            {
                "id": "aidl_perm_check_bypass",
                "severity": "medium",
                "cwe": "CWE-863",
                "title": "AIDL Permission Check Bypass Potential",
                "description": (
                    "App has AIDL interfaces with permission checks — verify "
                    "checks cover all transaction codes and cannot be bypassed "
                    "via race conditions or confused deputy attacks."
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
        "tool": "audit_binder_security",
        "apk_path": apk_path,
        "api_surface": "Binder/AIDL (API 1+)",
        "pattern_hits": pattern_hits,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} binder/AIDL patterns, "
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
    ArtifactRegistry.register("audit_binder_security", result)
    return result
