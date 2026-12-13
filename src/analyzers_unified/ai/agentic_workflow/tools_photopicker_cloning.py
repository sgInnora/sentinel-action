#!/usr/bin/env python3
"""
Photo Picker Media Security & App Cloning Identity Spoofing (iter30 C63)
=========================================================================

2 tools:
  - audit_photo_picker_media_security: Detect photo picker abuse, EXIF
    metadata leakage, scoped storage bypass via FileProvider, batch media
    exfiltration, and ACCESS_MEDIA_LOCATION without consent.
  - audit_app_cloning_identity: Find app cloning vulnerabilities including
    weak device binding, spoofable identifiers, missing clone detection,
    multiprocess abuse, and shared UID exploitation.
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
# Photo Picker / Media Security Patterns
# ──────────────────────────────────────────────────────────────

PHOTO_MANIFEST_PATTERNS = {
    "media_location_perm": {
        "pattern": rb"ACCESS_MEDIA_LOCATION",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "ACCESS_MEDIA_LOCATION permission (EXIF geolocation access)",
    },
    "read_media_broad": {
        "pattern": rb"READ_MEDIA_IMAGES[^\x00]{0,200}READ_MEDIA_VIDEO",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Broad media read permissions (images + video access)",
    },
}

PHOTO_DEX_PATTERNS = {
    "legacy_storage_bypass": {
        "pattern": rb"getExternalStorageDirectory\(\)|MANAGE_EXTERNAL_STORAGE",
        "severity": "high",
        "cwe": "CWE-276",
        "description": "Legacy external storage access bypassing scoped storage",
    },
    "exif_extraction": {
        "pattern": rb"ExifInterface[^\x00]{0,300}(?:getLatLong|getAttribute|TAG_GPS)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "EXIF metadata extraction (geolocation/device info leakage)",
    },
    "media_batch_access": {
        "pattern": rb"(?:EXTRA_PICK_IMAGES_MAX|ACTION_PICK_IMAGES)[^\x00]{0,200}(?:getClipData|getContentResolver)",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Batch photo picker with content resolver access (mass exfiltration)",
    },
    "fileprovider_uri_leak": {
        "pattern": rb"FileProvider\.getUriForFile\([^\)]*\)[^\x00]{0,200}(?:FLAG_GRANT_READ|grantUriPermission)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "FileProvider URI shared with broad grant (file path disclosure)",
    },
    "media_intent_exfil": {
        "pattern": rb"(?:ACTION_SEND|ACTION_SEND_MULTIPLE)[^\x00]{0,300}(?:image/|video/|EXTRA_STREAM)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Media shared via Intent (potential exfiltration channel)",
    },
}

PHOTO_SAFE_PATTERNS = {
    "photo_picker_api": rb"ACTION_PICK_IMAGES|MediaStore\.ACTION_PICK_IMAGES",
    "strip_exif": rb"(?:removeAttribute|stripExif|ExifInterface.*setAttribute.*null)",
    "scoped_storage": rb"(?:MediaStore\.createWriteRequest|createDeleteRequest|getContentUri)",
}


class AuditPhotoPickerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditCloningInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_photo_picker_media_security", args_schema=AuditPhotoPickerInput)
@standardize_tool_output
def audit_photo_picker_media_security(apk_path: str) -> Dict[str, Any]:
    """Audit photo picker and media access security. Detects EXIF metadata
    leakage, legacy storage bypass, batch media exfiltration, FileProvider
    URI leaks, and ACCESS_MEDIA_LOCATION without proper consent.

    Maps to CWE-200 (Info Exposure), CWE-276 (Incorrect Permissions),
    CWE-269 (Privilege Violation).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = manifest_data + dex_data

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in PHOTO_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in PHOTO_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in PHOTO_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    uses_photo_picker = any(s["pattern"] == "photo_picker_api" for s in safe_patterns)
    strips_exif = any(s["pattern"] == "strip_exif" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_photo_picker_media_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "uses_photo_picker": uses_photo_picker,
        "strips_exif": strips_exif,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "exif_extraction" for f in dex_findings):
        result["remediation"].append(
            "Strip EXIF metadata before processing/uploading photos; remove GPS coordinates"
        )
    if any(f["pattern"] == "legacy_storage_bypass" for f in dex_findings):
        result["remediation"].append(
            "Migrate to scoped storage (MediaStore API); avoid getExternalStorageDirectory()"
        )
    if not uses_photo_picker and any(f["pattern"] == "read_media_broad" for f in manifest_findings):
        result["remediation"].append(
            "Use Android 13+ Photo Picker API (ACTION_PICK_IMAGES) instead of broad READ_MEDIA permissions"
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
    ArtifactRegistry.register("audit_photo_picker_media_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# App Cloning / Identity Spoofing Patterns
# ──────────────────────────────────────────────────────────────

CLONE_VULN_PATTERNS = {
    "weak_device_id": {
        "pattern": rb"(?:getDeviceId\(\)|getImei\(\)|getSubscriberId\(\)|ANDROID_ID)",
        "severity": "high",
        "cwe": "CWE-340",
        "description": "Weak device identifier used for binding (spoofable in cloned environment)",
    },
    "build_fingerprint_only": {
        "pattern": rb"Build\.FINGERPRINT|Build\.SERIAL|Build\.MODEL[^\x00]{0,200}(?:equals|compareTo|hashCode)",
        "severity": "medium",
        "cwe": "CWE-340",
        "description": "Device binding via Build properties only (trivially spoofable)",
    },
    "shared_user_id": {
        "pattern": rb"sharedUserId\s*=\s*\"[^\"]+\"",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "Shared UID declared (cloned app inherits shared data access)",
    },
    "multiprocess_exported": {
        "pattern": rb"android:multiprocess\s*=\s*\"true\"",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Component runs in multiple processes (clone can access shared state)",
    },
    "no_clone_detection": {
        "pattern": rb"(?:getApplicationInfo|getPackageInfo)[^\x00]{0,500}(?!.*parallel|clone|dual|multi.*instance|virtualApp)",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Package info queried without clone/virtual app detection",
    },
}

CLONE_SAFE_PATTERNS = {
    "clone_detection": rb"(?:parallel|clone|dual|multiInstance|virtualApp|VirtualXposed)[^\x00]{0,200}(?:detect|check|block)",
    "attestation_binding": rb"(?:PlayIntegrity|SafetyNet|keyAttestation)[^\x00]{0,200}(?:bind|device|verify)",
    "hardware_keystore": rb"setIsStrongBoxBacked\(true\)|STRONGBOX_REQUIRED|AndroidKeyStore[^\x00]{0,200}setUserAuthenticationRequired",
}


@tool("audit_app_cloning_identity", args_schema=AuditCloningInput)
@standardize_tool_output
def audit_app_cloning_identity(apk_path: str) -> Dict[str, Any]:
    """Audit app cloning and identity spoofing resilience. Detects weak
    device identifiers, spoofable Build properties, shared UID, multiprocess
    abuse, and missing virtual/clone environment detection.

    Maps to CWE-287 (Improper Authentication), CWE-340 (Predictable Identifiers).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = manifest_data + dex_data

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in CLONE_VULN_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in CLONE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_clone_detection = any(s["pattern"] == "clone_detection" for s in safe_patterns)
    has_attestation = any(s["pattern"] == "attestation_binding" for s in safe_patterns)
    has_hw_keystore = any(s["pattern"] == "hardware_keystore" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2 or (high_count >= 1 and not has_clone_detection):
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_app_cloning_identity",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_clone_detection": has_clone_detection,
        "has_attestation_binding": has_attestation,
        "has_hardware_keystore": has_hw_keystore,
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

    if not has_clone_detection:
        result["remediation"].append(
            "Implement clone/virtual environment detection (check Parallel Space, VMOS, VirtualXposed)"
        )
    if any(v["vulnerability"] == "weak_device_id" for v in vulnerabilities):
        result["remediation"].append(
            "Use hardware-backed attestation (Play Integrity API) instead of spoofable device IDs"
        )
    if any(v["vulnerability"] == "shared_user_id" for v in vulnerabilities):
        result["remediation"].append(
            "Remove sharedUserId; use ContentProvider with proper permissions for cross-app data sharing"
        )
    if not has_hw_keystore and has_attestation:
        result["remediation"].append(
            "Use StrongBox-backed AndroidKeyStore for device-bound cryptographic operations"
        )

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
    ArtifactRegistry.register("audit_app_cloning_identity", result)
    return result
