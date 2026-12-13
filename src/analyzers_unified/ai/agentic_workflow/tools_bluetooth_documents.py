#!/usr/bin/env python3
"""
Bluetooth/BLE & DocumentsProvider Security Audit Tools (iter30 Cycle 35)
========================================================================

2 tools:
  - audit_bluetooth_security: BLE beacon tracking, GATT exploitation, device profiling
  - audit_documents_provider_security: SAF privilege escalation, cross-app file access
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

# Backend integration: APK analyzer + security rules (Batch3)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES = True
except ImportError:
    _HAS_SECURITY_RULES = False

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
# Bluetooth/BLE Security Patterns (Android 4.3+ / API 18 for BLE)
# ──────────────────────────────────────────────────────────────
BLUETOOTH_DEX_PATTERNS = [
    {
        "pattern": rb"BluetoothAdapter|bluetooth\.BluetoothAdapter",
        "name": "BluetoothAdapter",
        "description": "Bluetooth adapter for device discovery and pairing",
    },
    {
        "pattern": rb"BluetoothLeScanner|startScan|ScanCallback|ScanFilter",
        "name": "BLEScanner",
        "description": "BLE scanning for nearby device discovery",
    },
    {
        "pattern": rb"BluetoothGatt|connectGatt|discoverServices|BluetoothGattCallback",
        "name": "GATTClient",
        "description": "GATT client for BLE service exploitation",
    },
    {
        "pattern": rb"BluetoothGattServer|addService|openGattServer",
        "name": "GATTServer",
        "description": "GATT server for BLE service impersonation",
    },
    {
        "pattern": rb"BluetoothDevice|createBond|fetchUuidsWithSdp|getAddress",
        "name": "DevicePairing",
        "description": "Bluetooth device pairing and address enumeration",
    },
    {
        "pattern": rb"BluetoothSocket|createRfcommSocket|createInsecureRfcommSocket",
        "name": "RFCOMMSocket",
        "description": "RFCOMM socket for classic Bluetooth data transfer",
    },
    {
        "pattern": rb"startDiscovery|ACTION_FOUND|getBondedDevices",
        "name": "DeviceDiscovery",
        "description": "Classic Bluetooth device discovery and enumeration",
    },
    {
        "pattern": rb"BLUETOOTH_SCAN|BLUETOOTH_CONNECT|BLUETOOTH_ADVERTISE",
        "name": "BluetoothPermission",
        "description": "Android 12+ Bluetooth permissions",
    },
]


class AuditBluetoothInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_bluetooth_security", args_schema=AuditBluetoothInput)
@standardize_tool_output
def audit_bluetooth_security(apk_path: str) -> Dict[str, Any]:
    """Audit Bluetooth/BLE usage for device tracking, GATT exploitation,
    and proximity-based attack vulnerabilities (CWE-200/319/287).

    Detects:
    - BLE beacon scanning for user tracking and location profiling
    - GATT service exploitation for data extraction from peripherals
    - Insecure RFCOMM sockets for unencrypted data transfer
    - GATT server impersonation for fake peripheral attacks
    - Bluetooth device enumeration revealing user's device ecosystem
    - Classic Bluetooth discovery for proximity tracking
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
    for pat in BLUETOOTH_DEX_PATTERNS:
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
        "BLUETOOTH",
        "BLUETOOTH_ADMIN",
        "BLUETOOTH_SCAN",
        "BLUETOOTH_CONNECT",
        "BLUETOOTH_ADVERTISE",
        "ACCESS_FINE_LOCATION",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "BLEScanner" in hit_names:
        vulnerabilities.append(
            {
                "id": "ble_tracking",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "BLE Beacon Tracking",
                "description": (
                    "App scans for BLE devices/beacons enabling user location tracking, "
                    "proximity profiling, and cross-location surveillance via "
                    "persistent BLE device fingerprints."
                ),
            }
        )

    if "GATTClient" in hit_names:
        vulnerabilities.append(
            {
                "id": "gatt_exploitation",
                "severity": "high",
                "cwe": "CWE-287",
                "title": "GATT Service Data Exploitation",
                "description": (
                    "App connects to BLE GATT services to read/write characteristics — "
                    "can extract health data from wearables, unlock smart locks, "
                    "or inject commands to IoT devices."
                ),
            }
        )

    if "GATTServer" in hit_names:
        vulnerabilities.append(
            {
                "id": "gatt_impersonation",
                "severity": "critical",
                "cwe": "CWE-287",
                "title": "BLE GATT Server Impersonation",
                "description": (
                    "App creates fake GATT server to impersonate BLE peripherals — "
                    "can intercept data from legitimate apps connecting to the "
                    "impersonated device (e.g., fake fitness tracker, smart lock)."
                ),
            }
        )

    if "RFCOMMSocket" in hit_names:
        vulnerabilities.append(
            {
                "id": "insecure_rfcomm",
                "severity": "high",
                "cwe": "CWE-319",
                "title": "Insecure RFCOMM Data Transfer",
                "description": (
                    "App uses RFCOMM sockets (potentially insecure variant) for "
                    "classic Bluetooth data transfer without encryption guarantee."
                ),
            }
        )

    if "DeviceDiscovery" in hit_names:
        vulnerabilities.append(
            {
                "id": "device_ecosystem_leak",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Bluetooth Device Ecosystem Leak",
                "description": (
                    "App discovers and enumerates bonded/nearby Bluetooth devices, "
                    "revealing user's device ecosystem (headphones, car, smart home)."
                ),
            }
        )

    if "DevicePairing" in hit_names:
        vulnerabilities.append(
            {
                "id": "forced_pairing",
                "severity": "medium",
                "cwe": "CWE-287",
                "title": "Bluetooth Forced Pairing Attempt",
                "description": (
                    "App initiates Bluetooth pairing (createBond) which can be used "
                    "for social engineering or to establish persistent connection "
                    "to user's devices."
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
        "tool": "audit_bluetooth_security",
        "apk_path": apk_path,
        "api_surface": "Bluetooth/BLE (API 18+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} bluetooth patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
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
    ArtifactRegistry.register("audit_bluetooth_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# DocumentsProvider Security Patterns (Android 4.4+ / API 19)
# ──────────────────────────────────────────────────────────────
DOCUMENTS_PROVIDER_DEX_PATTERNS = [
    {
        "pattern": rb"DocumentsProvider|DocumentsContract",
        "name": "DocumentsProvider",
        "description": "Storage Access Framework documents provider",
    },
    {
        "pattern": rb"openDocument|queryRoots|queryChildDocuments|queryDocument",
        "name": "DocumentQuery",
        "description": "Document query and access operations",
    },
    {
        "pattern": rb"ACTION_OPEN_DOCUMENT|ACTION_CREATE_DOCUMENT|ACTION_OPEN_DOCUMENT_TREE",
        "name": "SAFIntent",
        "description": "SAF intent for document/tree access",
    },
    {
        "pattern": rb"takePersistableUriPermission|getPersistedUriPermissions",
        "name": "PersistentAccess",
        "description": "Persistent URI permission for long-term file access",
    },
    {
        "pattern": rb"MANAGE_EXTERNAL_STORAGE|MANAGE_DOCUMENTS|READ_EXTERNAL_STORAGE",
        "name": "StoragePermission",
        "description": "Broad storage access permissions",
    },
    {
        "pattern": rb"MediaStore|MediaColumns|DATA|RELATIVE_PATH|DISPLAY_NAME",
        "name": "MediaStoreAccess",
        "description": "MediaStore API for media file access",
    },
    {
        "pattern": rb"getExternalStorageDirectory|getExternalFilesDir|Environment\.DIRECTORY_",
        "name": "ExternalStorage",
        "description": "External storage directory access",
    },
]


class AuditDocumentsProviderInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_documents_provider_security", args_schema=AuditDocumentsProviderInput)
@standardize_tool_output
def audit_documents_provider_security(apk_path: str) -> Dict[str, Any]:
    """Audit DocumentsProvider/SAF usage for cross-app file access,
    persistent URI privilege escalation, and scoped storage bypass (CWE-276/73/200).

    Detects:
    - Persistent URI permission retention for long-term file access
    - SAF document tree access bypassing scoped storage restrictions
    - Custom DocumentsProvider exposing private files to other apps
    - MANAGE_EXTERNAL_STORAGE broad access bypassing Android 11+ restrictions
    - External storage directory traversal for cross-app data theft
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
    for pat in DOCUMENTS_PROVIDER_DEX_PATTERNS:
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
        "DocumentsProvider",
        "MANAGE_EXTERNAL_STORAGE",
        "MANAGE_DOCUMENTS",
        "documents",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "PersistentAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "persistent_uri_privilege",
                "severity": "critical",
                "cwe": "CWE-276",
                "title": "Persistent URI Permission Retention",
                "description": (
                    "App takes persistable URI permissions granting long-term access "
                    "to user-selected files/directories that survives app restart — "
                    "enables ongoing data exfiltration from granted locations."
                ),
            }
        )

    if "SAFIntent" in hit_names and "PersistentAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "saf_tree_privilege_escalation",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "SAF Document Tree Privilege Escalation",
                "description": (
                    "App requests document tree access with persistent permissions — "
                    "if user grants root/SD card access, app gains unrestricted "
                    "read/write to all files bypassing scoped storage."
                ),
            }
        )

    if "DocumentsProvider" in hit_names and "DocumentQuery" in hit_names:
        vulnerabilities.append(
            {
                "id": "custom_documents_provider",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Custom DocumentsProvider File Exposure",
                "description": (
                    "App implements custom DocumentsProvider which may expose private "
                    "files to other apps through SAF — improper root/document filtering "
                    "can leak sensitive application data."
                ),
            }
        )

    if "StoragePermission" in hit_names:
        vulnerabilities.append(
            {
                "id": "broad_storage_access",
                "severity": "high",
                "cwe": "CWE-276",
                "title": "Broad Storage Access Permission",
                "description": (
                    "App requests MANAGE_EXTERNAL_STORAGE or equivalent broad storage "
                    "access bypassing Android 11+ scoped storage protections — "
                    "can access all files on the device."
                ),
            }
        )

    if "ExternalStorage" in hit_names:
        vulnerabilities.append(
            {
                "id": "external_storage_traversal",
                "severity": "medium",
                "cwe": "CWE-73",
                "title": "External Storage Directory Traversal",
                "description": (
                    "App accesses external storage directories which on older Android "
                    "versions (< 10) allows cross-app data theft from shared storage."
                ),
            }
        )

    if "MediaStoreAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "media_store_data_leak",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "MediaStore Data Access",
                "description": (
                    "App queries MediaStore for media files which reveals user's "
                    "photo/video library metadata and file locations."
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
        "tool": "audit_documents_provider_security",
        "apk_path": apk_path,
        "api_surface": "DocumentsProvider/SAF (API 19+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} document provider patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES:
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
    ArtifactRegistry.register("audit_documents_provider_security", result)
    return result
