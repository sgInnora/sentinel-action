#!/usr/bin/env python3
"""
API Key Rotation / Credential Hygiene & Cloud Sync Data Leak (iter30 C111)
==========================================================================

2 tools:
  - audit_credential_rotation_hygiene: Detect missing API key rotation,
    hardcoded long-lived tokens, absent credential expiry, no secret
    revocation mechanism, and stale embedded certificates.
  - detect_cloud_sync_data_leak: Detect sensitive data in auto-sync,
    unencrypted cloud backup, credential in cloud storage, database
    sync without encryption, and media auto-upload with metadata.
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
# Credential Rotation / Key Hygiene Patterns
# ──────────────────────────────────────────────────────────────

KEYROT_DEX_PATTERNS = {
    "no_api_key_rotation": {
        "pattern": rb"(?:api_key|apiKey|API_KEY|access_key|accessKey)[^\x00]{0,300}(?:static|final|const|hardcoded|embedded|String)[^\x00]{0,200}(?!rotate|refresh|renew|expire|ttl|lifecycle|invalidate|revoke)",
        "severity": "high",
        "cwe": "CWE-798",
        "description": "No API key rotation (static API keys without rotation mechanism; compromised key grants indefinite access)",
    },
    "long_lived_token": {
        "pattern": rb"(?:token|jwt|bearer|session|refresh_token|access_token)[^\x00]{0,300}(?:never|infinite|no.*expir|365|999|permanent|persistent|long.*lived)[^\x00]{0,200}(?!test|mock|development|debug)",
        "severity": "high",
        "cwe": "CWE-613",
        "description": "Long-lived token without expiry (tokens with infinite/excessive lifetime; stolen token usable indefinitely for account takeover)",
    },
    "no_credential_expiry": {
        "pattern": rb"(?:password|credential|secret|private_key|signing_key)[^\x00]{0,300}(?:store|save|persist|cache|SharedPreferences|database|keychain)[^\x00]{0,200}(?!expire|ttl|maxAge|timeout|refresh|rotate|invalidate|clear)",
        "severity": "medium",
        "cwe": "CWE-262",
        "description": "No credential expiry policy (stored credentials never expire; compromised device provides permanent access)",
    },
    "no_secret_revocation": {
        "pattern": rb"(?:api_key|token|secret|certificate|credential)[^\x00]{0,300}(?:compromise|breach|leak|stolen|revoke|invalidate|blacklist|denylist)[^\x00]{0,200}(?!implemented|handler|endpoint|check|verify|mechanism|process)",
        "severity": "medium",
        "cwe": "CWE-324",
        "description": "No secret revocation mechanism (no process to invalidate compromised credentials; breached keys remain valid)",
    },
    "stale_embedded_certificate": {
        "pattern": rb"(?:X509|certificate|cert|\.pem|\.crt|\.der|\.p12|\.pfx)[^\x00]{0,300}(?:embedded|bundled|hardcoded|assets|raw|resource)[^\x00]{0,200}(?!pinning|trust|anchor|verify|validate|update|rotate|refresh)",
        "severity": "medium",
        "cwe": "CWE-295",
        "description": "Stale embedded certificate (bundled certificates without update mechanism; expired certs cause outage or force insecure bypass)",
    },
}

KEYROT_SAFE_PATTERNS = {
    "key_rotation_mechanism": rb"(?:rotate|rotation|renew|refresh|lifecycle)[^\x00]{0,200}(?:key|token|secret|credential|certificate|api)[^\x00]{0,200}(?:schedule|interval|policy|automatic|period)",
    "credential_expiry_policy": rb"(?:maxAge|ttl|expiry|expiresIn|expiresAt|timeout|tokenLifetime)[^\x00]{0,200}(?:set|configure|policy|enforce|check|validate)",
    "revocation_check": rb"(?:revoke|revocation|CRL|OCSP|blacklist|denylist|invalidate)[^\x00]{0,200}(?:check|verify|validate|endpoint|list|status)",
}


class AuditCredRotationInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectCloudSyncLeakInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_credential_rotation_hygiene", args_schema=AuditCredRotationInput)
@standardize_tool_output
def audit_credential_rotation_hygiene(apk_path: str) -> Dict[str, Any]:
    """Audit API key rotation and credential hygiene. Detects missing
    key rotation, long-lived tokens, absent credential expiry, no
    secret revocation, and stale embedded certificates.

    Maps to CWE-798 (Hardcoded Credentials), CWE-613 (Insufficient
    Session Expiration), CWE-262 (Not Using Password Aging), CWE-324
    (Use of Key Past Lifetime), CWE-295 (Improper Certificate Validation).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in KEYROT_DEX_PATTERNS.items():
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
    for name, pattern in KEYROT_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_rotation = any(s["pattern"] == "key_rotation_mechanism" for s in safe_patterns)
    has_expiry = any(s["pattern"] == "credential_expiry_policy" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_credential_rotation_hygiene",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_rotation": has_rotation,
        "has_expiry": has_expiry,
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

    if any(v["vulnerability"] == "no_api_key_rotation" for v in vulnerabilities):
        result["remediation"].append(
            "Implement automatic API key rotation (90-day max); use short-lived tokens with refresh mechanism; store keys in Android Keystore"
        )
    if any(v["vulnerability"] == "long_lived_token" for v in vulnerabilities):
        result["remediation"].append(
            "Set token expiry (access: 15min, refresh: 7 days max); implement token refresh flow; invalidate tokens on password change"
        )
    if any(v["vulnerability"] == "no_credential_expiry" for v in vulnerabilities):
        result["remediation"].append(
            "Enforce credential TTL; clear stored credentials on inactivity timeout; implement periodic re-authentication"
        )
    if any(v["vulnerability"] == "no_secret_revocation" for v in vulnerabilities):
        result["remediation"].append(
            "Implement credential revocation endpoint; check revocation status on each use; support emergency key rotation"
        )
    if any(v["vulnerability"] == "stale_embedded_certificate" for v in vulnerabilities):
        result["remediation"].append(
            "Use certificate pinning with backup pins; implement OTA certificate update; set certificate expiry alerts"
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
    ArtifactRegistry.register("audit_credential_rotation_hygiene", result)
    return result


# ──────────────────────────────────────────────────────────────
# Cloud Sync / Auto-Backup Data Leakage Patterns
# ──────────────────────────────────────────────────────────────

CLOUDSYNC_DEX_PATTERNS = {
    "sensitive_data_auto_sync": {
        "pattern": rb"(?:SyncAdapter|ContentResolver|AccountManager|SyncService)[^\x00]{0,300}(?:password|token|credential|secret|private_key|session|auth)[^\x00]{0,200}(?:sync|upload|transfer|push|replicate)[^\x00]{0,200}(?!encrypt|secure|protected|filtered|exclude|skip)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Sensitive data in auto-sync (credentials/tokens synced to cloud without encryption; accessible via Google account compromise)",
    },
    "unencrypted_cloud_backup": {
        "pattern": rb"(?:GoogleDrive|DriveApi|iCloud|Dropbox|OneDrive|CloudStorage)[^\x00]{0,300}(?:backup|upload|store|save|write|create)[^\x00]{0,200}(?:database|SharedPreferences|keystore|credentials|config)[^\x00]{0,200}(?!encrypt|cipher|secure|protect|AES|RSA)",
        "severity": "high",
        "cwe": "CWE-311",
        "description": "Unencrypted cloud backup (app data backed up to cloud storage without encryption; extractable from compromised cloud account)",
    },
    "credential_in_cloud_storage": {
        "pattern": rb"(?:GoogleDrive|CloudStorage|Firebase.*Storage|S3|Blob)[^\x00]{0,300}(?:put|upload|save|write|store)[^\x00]{0,200}(?:password|api_key|token|secret|certificate|private)[^\x00]{0,200}(?!encrypted|hashed|masked|redacted|filtered)",
        "severity": "critical",
        "cwe": "CWE-522",
        "description": "Credentials stored in cloud storage (API keys/passwords uploaded to cloud; accessible to anyone with storage access)",
    },
    "database_sync_no_encryption": {
        "pattern": rb"(?:Realm|Room|SQLite|database|\.db)[^\x00]{0,300}(?:sync|replicate|backup|cloud|remote|mirror)[^\x00]{0,200}(?:GoogleDrive|Firebase|cloud|server|remote)[^\x00]{0,200}(?!encrypt|cipher|SQLCipher|RealmEncryption|secure)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Database synced to cloud without encryption (local DB replicated to cloud in plaintext; exposes all user data on cloud breach)",
    },
    "media_auto_upload_metadata": {
        "pattern": rb"(?:MediaStore|photo|image|video|camera|gallery)[^\x00]{0,300}(?:auto.*upload|sync|backup|cloud|GooglePhotos)[^\x00]{0,200}(?:location|gps|exif|metadata|geotag)[^\x00]{0,200}(?!strip|remove|clear|sanitize|redact)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Media auto-upload with metadata (photos/videos uploaded to cloud with EXIF/GPS metadata; exposes user location history)",
    },
}

CLOUDSYNC_SAFE_PATTERNS = {
    "encrypted_cloud_backup": rb"(?:encrypt|cipher|AES|RSA|ChaCha)[^\x00]{0,200}(?:backup|cloud|sync|upload|store)[^\x00]{0,200}(?:GoogleDrive|CloudStorage|iCloud|Dropbox|Firebase)",
    "sync_data_filter": rb"(?:exclude|filter|skip|omit|redact|sanitize)[^\x00]{0,200}(?:sync|backup|upload|cloud)[^\x00]{0,200}(?:password|token|credential|secret|sensitive)",
    "metadata_strip": rb"(?:ExifInterface|metadata|exif|geotag)[^\x00]{0,200}(?:remove|strip|clear|sanitize|redact|delete)[^\x00]{0,200}(?:location|gps|latitude|longitude)",
}


@tool("detect_cloud_sync_data_leak", args_schema=DetectCloudSyncLeakInput)
@standardize_tool_output
def detect_cloud_sync_data_leak(apk_path: str) -> Dict[str, Any]:
    """Detect cloud sync and auto-backup data leakage. Finds sensitive
    data in auto-sync, unencrypted cloud backup, credentials in cloud
    storage, database sync without encryption, and media auto-upload
    with metadata.

    Maps to CWE-312 (Cleartext Storage of Sensitive Information),
    CWE-311 (Missing Encryption), CWE-522 (Insufficiently Protected
    Credentials), CWE-200 (Exposure of Sensitive Information).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in CLOUDSYNC_DEX_PATTERNS.items():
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
    for name, pattern in CLOUDSYNC_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_encrypted_backup = any(s["pattern"] == "encrypted_cloud_backup" for s in safe_patterns)
    has_sync_filter = any(s["pattern"] == "sync_data_filter" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_cloud_sync_data_leak",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_encrypted_backup": has_encrypted_backup,
        "has_sync_filter": has_sync_filter,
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

    if any(v["vulnerability"] == "sensitive_data_auto_sync" for v in vulnerabilities):
        result["remediation"].append(
            "Exclude sensitive data from sync adapters; encrypt before cloud sync; filter credentials from ContentResolver queries"
        )
    if any(v["vulnerability"] == "unencrypted_cloud_backup" for v in vulnerabilities):
        result["remediation"].append(
            "Encrypt all cloud backups with AES-256; use client-side encryption before upload; implement backup key management"
        )
    if any(v["vulnerability"] == "credential_in_cloud_storage" for v in vulnerabilities):
        result["remediation"].append(
            "Never store credentials in cloud storage; use server-side token vaults; if needed, encrypt with user-derived key before upload"
        )
    if any(v["vulnerability"] == "database_sync_no_encryption" for v in vulnerabilities):
        result["remediation"].append(
            "Use SQLCipher or Realm encryption before cloud sync; encrypt database file before upload; implement field-level encryption for sensitive columns"
        )
    if any(v["vulnerability"] == "media_auto_upload_metadata" for v in vulnerabilities):
        result["remediation"].append(
            "Strip EXIF/GPS metadata before cloud upload; sanitize image metadata with ExifInterface.setAttribute; offer user opt-in for location sharing"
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
    ArtifactRegistry.register("detect_cloud_sync_data_leak", result)
    return result
