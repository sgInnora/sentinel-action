#!/usr/bin/env python3
"""
BlobStoreManager & DownloadManager Security Audit Tools (iter30 Cycle 23)
=========================================================================

2 tools:
  - audit_blob_store_security: Cross-app blob data leakage, ACL misconfiguration
  - audit_download_manager_security: Insecure download config, cleartext, external storage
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

# Backend integration (Batch7-8 quality deepening)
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
# BlobStoreManager patterns
# ──────────────────────────────────────────────────────────────
BLOB_DEX_PATTERNS = [
    {
        "pattern": rb"BlobStoreManager",
        "name": "BlobStoreManager",
        "description": "Blob store system manager API",
    },
    {
        "pattern": rb"BlobHandle",
        "name": "BlobHandle",
        "description": "Blob handle for identifying shared data",
    },
    {
        "pattern": rb"createSession|openSession",
        "name": "SessionManagement",
        "description": "Blob session creation/opening",
    },
    {
        "pattern": rb"allowPublicAccess",
        "name": "PublicAccess",
        "description": "Allows public read access to blob (world-readable)",
    },
    {
        "pattern": rb"allowSameSignatureAccess",
        "name": "SameSignatureAccess",
        "description": "Allows same-signature apps to read blob",
    },
    {
        "pattern": rb"allowPackageAccess",
        "name": "PackageAccess",
        "description": "Allows specific package to read blob",
    },
    {
        "pattern": rb"acquireLease|releaseLease",
        "name": "LeaseManagement",
        "description": "Blob lease management (persistent access)",
    },
]


class AuditBlobStoreInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_blob_store_security", args_schema=AuditBlobStoreInput)
@standardize_tool_output
def audit_blob_store_security(apk_path: str) -> Dict[str, Any]:
    """Audit BlobStoreManager security in an APK (Android 12+).

    Detects blob store usage that can:
    - Share data across apps with weak ACLs (CWE-732)
    - Create world-readable blobs with sensitive data (CWE-200)
    - Persist data across app reinstalls via leases (CWE-922)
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

            # Step 1: Check DEX
            api_usage: List[Dict[str, str]] = []
            for bp in BLOB_DEX_PATTERNS:
                if re.search(bp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": bp["name"],
                            "description": bp["description"],
                        }
                    )

            has_blob_store = any(a["name"] == "BlobStoreManager" for a in api_usage)

            if not has_blob_store:
                return {
                    "has_blob_store": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_public = any(a["name"] == "PublicAccess" for a in api_usage)
            if has_public:
                vulnerabilities.append(
                    {
                        "type": "public_blob_access",
                        "severity": "critical",
                        "cwe": "CWE-732",
                        "description": (
                            "BlobStore blob allows public access — any app on device "
                            "can read the shared data (cross-app data leakage)"
                        ),
                    }
                )

            has_sig = any(a["name"] == "SameSignatureAccess" for a in api_usage)
            if has_sig:
                vulnerabilities.append(
                    {
                        "type": "signature_blob_access",
                        "severity": "medium",
                        "cwe": "CWE-732",
                        "description": (
                            "Blob shared with same-signature apps — data persists "
                            "across reinstalls and may be accessible to debug builds"
                        ),
                    }
                )

            # Check for sensitive data in blob context
            has_sensitive = bool(
                re.search(
                    rb"password|token|secret|credential|apikey|api_key|private_key",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            has_session = any(a["name"] == "SessionManagement" for a in api_usage)
            if has_session and has_sensitive:
                vulnerabilities.append(
                    {
                        "type": "sensitive_data_in_blob",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App stores sensitive data (passwords/tokens/keys) in BlobStore — "
                            "blob data may be accessible to other apps"
                        ),
                    }
                )

            # Lease without expiry concerns
            has_lease = any(a["name"] == "LeaseManagement" for a in api_usage)
            if has_lease:
                vulnerabilities.append(
                    {
                        "type": "persistent_blob_lease",
                        "severity": "medium",
                        "cwe": "CWE-922",
                        "description": (
                            "Blob lease acquired — data persists in system even "
                            "if creating app is uninstalled"
                        ),
                    }
                )

            # Missing encryption
            has_encrypt = bool(
                re.search(rb"encrypt.*blob|blob.*encrypt|Cipher.*blob|AES", dex_data, re.IGNORECASE)
            )
            if has_session and not has_encrypt:
                vulnerabilities.append(
                    {
                        "type": "unencrypted_blob",
                        "severity": "medium",
                        "cwe": "CWE-311",
                        "description": (
                            "Blob data stored without encryption — content "
                            "readable by authorized accessor apps in cleartext"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_public:
                recommendations.append(
                    "Never use allowPublicAccess() — restrict to specific packages or signatures"
                )
            if has_sensitive:
                recommendations.append("Encrypt sensitive data before storing in BlobStore")
            if has_lease:
                recommendations.append("Release blob leases when data is no longer needed")
            recommendations.append(
                "Use allowPackageAccess() with specific target packages instead of broad ACLs"
            )
            recommendations.append("Set appropriate blob expiry times to limit data persistence")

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
                "has_blob_store": True,
                "has_public_access": has_public,
                "has_signature_access": has_sig,
                "has_sensitive_data": has_sensitive and has_session,
                "has_lease": has_lease,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_blob_store_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_blob_store_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# DownloadManager Security
# ──────────────────────────────────────────────────────────────
DOWNLOAD_DEX_PATTERNS = [
    {
        "pattern": rb"DownloadManager",
        "name": "DownloadManager",
        "description": "System download manager API",
    },
    {
        "pattern": rb"DownloadManager\.Request",
        "name": "DownloadRequest",
        "description": "Download request configuration",
    },
    {
        "pattern": rb"setDestinationInExternalPublicDir|setDestinationInExternalFilesDir",
        "name": "ExternalDestination",
        "description": "Download to external/public storage",
    },
    {
        "pattern": rb"setAllowedOverMetered|setAllowedOverRoaming",
        "name": "NetworkConfig",
        "description": "Network type configuration for download",
    },
    {
        "pattern": rb"setNotificationVisibility",
        "name": "NotificationVisibility",
        "description": "Download notification visibility setting",
    },
    {
        "pattern": rb"COLUMN_LOCAL_URI|COLUMN_LOCAL_FILENAME",
        "name": "LocalFileAccess",
        "description": "Accesses downloaded file path/URI",
    },
    {
        "pattern": rb"enqueue",
        "name": "Enqueue",
        "description": "Enqueues download request",
    },
]

DOWNLOAD_URL_PATTERNS = [
    {
        "pattern": rb"http://[^\"'\s]+",
        "type": "cleartext_url",
        "description": "HTTP (cleartext) download URL",
    },
]


class AuditDownloadManagerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_download_manager_security", args_schema=AuditDownloadManagerInput)
@standardize_tool_output
def audit_download_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit DownloadManager security in an APK.

    Detects insecure download configurations:
    - Downloads to external/public storage (CWE-922)
    - HTTP cleartext download URLs (CWE-319)
    - Hidden download notifications (CWE-451)
    - Missing download integrity verification (CWE-494)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: Check DEX
            api_usage: List[Dict[str, str]] = []
            for dp in DOWNLOAD_DEX_PATTERNS:
                if re.search(dp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": dp["name"],
                            "description": dp["description"],
                        }
                    )

            has_download = any(a["name"] == "DownloadManager" for a in api_usage)

            if not has_download:
                return {
                    "has_download_manager": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # External storage destination
            has_external = any(a["name"] == "ExternalDestination" for a in api_usage)
            if has_external:
                vulnerabilities.append(
                    {
                        "type": "external_storage_download",
                        "severity": "high",
                        "cwe": "CWE-922",
                        "description": (
                            "Downloads saved to external/public storage — world-readable, "
                            "modifiable by other apps (MitM on disk)"
                        ),
                    }
                )

            # HTTP cleartext URLs
            has_http = bool(
                re.search(
                    rb'http://[^"\'\\s]+\.(apk|zip|jar|dex|so|exe|bin|dat|db|json|xml|csv)',
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if not has_http:
                # Also check for generic http:// near DownloadManager
                has_http = bool(re.search(rb"http://", dex_data)) and has_download

            if has_http:
                vulnerabilities.append(
                    {
                        "type": "cleartext_download_url",
                        "severity": "high",
                        "cwe": "CWE-319",
                        "description": (
                            "Download uses HTTP (cleartext) — content vulnerable "
                            "to MitM tampering, may deliver malicious payload"
                        ),
                    }
                )

            # Hidden notification
            has_hidden_notif = bool(re.search(rb"VISIBILITY_HIDDEN", dex_data, re.IGNORECASE))
            if has_hidden_notif:
                vulnerabilities.append(
                    {
                        "type": "hidden_download_notification",
                        "severity": "medium",
                        "cwe": "CWE-451",
                        "description": (
                            "Download notification hidden from user — silent downloads "
                            "may fetch malicious content without user awareness"
                        ),
                    }
                )

            # Missing integrity verification
            has_integrity = bool(
                re.search(
                    rb"checksum|hash|sha256|digest|verify.*download|integrity|MessageDigest",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            has_enqueue = any(a["name"] == "Enqueue" for a in api_usage)
            if has_enqueue and not has_integrity:
                vulnerabilities.append(
                    {
                        "type": "no_download_integrity",
                        "severity": "high",
                        "cwe": "CWE-494",
                        "description": (
                            "Downloaded content not integrity-verified — "
                            "MitM or compromised server can deliver tampered files"
                        ),
                    }
                )

            # APK/DEX download (code loading)
            has_code_download = bool(
                re.search(
                    rb"download.*(\.apk|\.dex|\.jar|\.so)|\.apk.*download|\.dex.*download",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_code_download:
                vulnerabilities.append(
                    {
                        "type": "code_download",
                        "severity": "critical",
                        "cwe": "CWE-494",
                        "description": (
                            "App downloads executable code (APK/DEX/JAR/SO) — "
                            "high risk of code injection if not properly verified"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_external:
                recommendations.append(
                    "Download to internal storage (app-private) instead of external/public"
                )
            if has_http:
                recommendations.append("Use HTTPS for all download URLs — enforce TLS")
            if not has_integrity:
                recommendations.append("Verify download integrity with SHA-256 hash comparison")
            if has_hidden_notif:
                recommendations.append("Show download notifications to maintain user transparency")
            recommendations.append("Implement certificate pinning for download server connections")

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
                "has_download_manager": True,
                "has_external_destination": has_external,
                "has_cleartext_url": has_http,
                "has_hidden_notification": has_hidden_notif,
                "has_integrity_check": has_integrity,
                "has_code_download": has_code_download,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_download_manager_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_download_manager_security failed: %s", e)
        return {"error": str(e)}
