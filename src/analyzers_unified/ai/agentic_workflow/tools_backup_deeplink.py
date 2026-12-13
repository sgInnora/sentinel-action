#!/usr/bin/env python3
"""
Backup/Export Security & Deep Link Hijacking Detection (iter30 C53)
====================================================================

2 tools:
  - audit_backup_security: Detect insecure backup configurations including
    allowBackup=true, unencrypted auto-backup, backup agent misconfigurations,
    and sensitive data exposed via backup/export mechanisms.
  - detect_deeplink_hijacking: Find deep link and App Link hijacking
    vulnerabilities including unverified intent-filter schemes, missing
    autoVerify, scheme collision, and path traversal in deep link handlers.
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

# Backend integration: APK analyzer + API endpoint discovery (Batch3)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_DISCOVERY = False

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
# Backup Security Patterns
# ──────────────────────────────────────────────────────────────

BACKUP_MANIFEST_PATTERNS = {
    "allow_backup_true": {
        "pattern": rb'android:allowBackup\s*=\s*"true"',
        "severity": "high",
        "cwe": "CWE-530",
        "description": "allowBackup=true: app data extractable via adb backup",
    },
    "no_backup_attribute": {
        "pattern": rb"<application(?!.*android:allowBackup)",
        "severity": "medium",
        "cwe": "CWE-530",
        "description": "Missing allowBackup attribute (defaults to true on older APIs)",
    },
    "full_backup_content_missing": {
        "pattern": rb'android:allowBackup\s*=\s*"true"(?!.*android:fullBackupContent)',
        "severity": "high",
        "cwe": "CWE-530",
        "description": "allowBackup=true without fullBackupContent restriction",
    },
    "debuggable_backup": {
        "pattern": rb'android:debuggable\s*=\s*"true"[^>]*android:allowBackup\s*=\s*"true"|android:allowBackup\s*=\s*"true"[^>]*android:debuggable\s*=\s*"true"',
        "severity": "critical",
        "cwe": "CWE-530",
        "description": "Debuggable app with backup enabled (full data extraction trivial)",
    },
    "backup_agent": {
        "pattern": rb"android:backupAgent\s*=",
        "severity": "info",
        "cwe": "CWE-530",
        "description": "Custom backup agent (may expose sensitive data if misconfigured)",
    },
}

BACKUP_DEX_PATTERNS = {
    "backup_sensitive_data": {
        "pattern": rb"(?:BackupAgent|BackupHelper|BackupDataOutput)[^\x00]{0,300}(?:password|token|secret|key|credential)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "Sensitive data included in backup agent output",
    },
    "export_to_sdcard": {
        "pattern": rb"(?:getExternalStorageDirectory|getExternalFilesDir|Environment\.DIRECTORY)[^\x00]{0,300}(?:write|export|save|dump)",
        "severity": "high",
        "cwe": "CWE-276",
        "description": "Data exported to external storage (world-readable on older Android)",
    },
    "share_intent_sensitive": {
        "pattern": rb"(?:ACTION_SEND|Intent\.ACTION_SEND)[^\x00]{0,300}(?:password|token|secret|key|database)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive data shared via implicit share intent",
    },
    "content_provider_export": {
        "pattern": rb"FileProvider|content://[^\x00]{0,200}(?:database|backup|export)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "FileProvider/ContentProvider exporting sensitive files",
    },
    "auto_backup_no_exclude": {
        "pattern": rb"(?:fullBackupContent|dataExtractionRules)(?!.*exclude)",
        "severity": "medium",
        "cwe": "CWE-530",
        "description": "Auto-backup rules without sensitive data exclusions",
    },
}


class AuditBackupInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectDeepLinkInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_backup_security", args_schema=AuditBackupInput)
@standardize_tool_output
def audit_backup_security(apk_path: str) -> Dict[str, Any]:
    """Audit backup and data export security. Detects allowBackup=true,
    missing fullBackupContent restrictions, sensitive data in backup agents,
    external storage exports, and implicit share intent data leakage.

    Maps to CWE-530 (Exposure via Backup), CWE-312 (Cleartext Storage),
    CWE-276 (Incorrect Default Permissions), CWE-200 (Info Exposure).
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

    # Manifest patterns
    manifest_findings: List[Dict[str, Any]] = []
    for name, info in BACKUP_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # DEX patterns
    dex_findings: List[Dict[str, Any]] = []
    for name, info in BACKUP_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    allow_backup = any(f["pattern"] == "allow_backup_true" for f in manifest_findings)

    all_findings = manifest_findings + dex_findings
    all_risk = [f for f in all_findings if f["severity"] != "info"]
    critical_count = sum(1 for f in all_risk if f["severity"] == "critical")
    high_count = sum(1 for f in all_risk if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_risk:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_backup_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "allow_backup": allow_backup,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "remediation": [],
        "stats": {
            "manifest_issues": len(manifest_findings),
            "dex_issues": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if allow_backup:
        result["remediation"].append(
            "Set android:allowBackup='false' or define strict fullBackupContent rules excluding sensitive data"
        )
    if any(f["pattern"] == "export_to_sdcard" for f in dex_findings):
        result["remediation"].append(
            "Avoid exporting sensitive data to external storage; use app-internal encrypted storage"
        )
    if any(f["pattern"] == "share_intent_sensitive" for f in dex_findings):
        result["remediation"].append(
            "Sanitize data before sharing via implicit intents; never share credentials/tokens"
        )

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
    ArtifactRegistry.register("audit_backup_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Deep Link Hijacking Patterns
# ──────────────────────────────────────────────────────────────

DEEPLINK_MANIFEST_PATTERNS = {
    "custom_scheme_no_verify": {
        "pattern": rb'<intent-filter[^>]*>[^<]*<data\s+android:scheme\s*=\s*"(?!https?")[^"]*"[^<]*(?!</intent-filter>.*autoVerify)',
        "severity": "high",
        "cwe": "CWE-939",
        "description": "Custom URL scheme without autoVerify (hijackable by any app)",
    },
    "http_scheme_no_verify": {
        "pattern": rb'<intent-filter(?!.*autoVerify\s*=\s*"true")[^>]*>[^<]*<data\s+android:scheme\s*=\s*"https?"',
        "severity": "critical",
        "cwe": "CWE-939",
        "description": "HTTP/HTTPS scheme without autoVerify (App Link hijacking)",
    },
    "browsable_category": {
        "pattern": rb"android\.intent\.category\.BROWSABLE",
        "severity": "info",
        "cwe": "CWE-939",
        "description": "Activity registered as BROWSABLE (accessible from browser)",
    },
    "auto_verify_true": {
        "pattern": rb'android:autoVerify\s*=\s*"true"',
        "severity": "info",
        "cwe": "CWE-939",
        "description": "App Links autoVerify enabled (digital asset verification)",
    },
    "wildcard_path": {
        "pattern": rb'<data[^>]*android:pathPattern\s*=\s*".*\.\*"',
        "severity": "medium",
        "cwe": "CWE-939",
        "description": "Wildcard pathPattern in deep link (broad URL matching)",
    },
}

DEEPLINK_DEX_PATTERNS = {
    "deeplink_no_validation": {
        "pattern": rb"getData\(\)[^\x00]{0,300}(?:startActivity|loadUrl|WebView)",
        "severity": "high",
        "cwe": "CWE-601",
        "description": "Deep link data used directly in navigation without validation",
    },
    "deeplink_path_traversal": {
        "pattern": rb"getData\(\)[^\x00]{0,300}(?:getPath|getPathSegments)[^\x00]{0,200}(?:File|openFileInput|FileInputStream)",
        "severity": "critical",
        "cwe": "CWE-22",
        "description": "Deep link path used in file access (path traversal risk)",
    },
    "deeplink_webview_load": {
        "pattern": rb"getData\(\)[^\x00]{0,200}(?:toString|getQueryParameter)[^\x00]{0,200}loadUrl",
        "severity": "high",
        "cwe": "CWE-79",
        "description": "Deep link URL loaded directly in WebView (XSS/phishing risk)",
    },
    "scheme_collision": {
        "pattern": rb"(?:myapp|app|deeplink|link|open)://",
        "severity": "medium",
        "cwe": "CWE-939",
        "description": "Common/generic custom scheme (high collision probability)",
    },
}


@tool("detect_deeplink_hijacking", args_schema=DetectDeepLinkInput)
@standardize_tool_output
def detect_deeplink_hijacking(apk_path: str) -> Dict[str, Any]:
    """Detect deep link and App Link hijacking vulnerabilities. Finds
    unverified custom/HTTP schemes, missing autoVerify, deep link data
    used without validation (open redirect, path traversal, XSS), and
    common scheme collisions enabling interception by malicious apps.

    Maps to CWE-939 (Improper Authorization in Handler), CWE-601 (Open Redirect),
    CWE-22 (Path Traversal), CWE-79 (XSS).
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

    # Manifest patterns
    manifest_findings: List[Dict[str, Any]] = []
    for name, info in DEEPLINK_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # DEX patterns
    dex_findings: List[Dict[str, Any]] = []
    for name, info in DEEPLINK_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    has_auto_verify = any(f["pattern"] == "auto_verify_true" for f in manifest_findings)
    has_browsable = any(f["pattern"] == "browsable_category" for f in manifest_findings)

    all_findings = manifest_findings + dex_findings
    risk_findings = [f for f in all_findings if f["severity"] != "info"]
    critical_count = sum(1 for f in risk_findings if f["severity"] == "critical")
    high_count = sum(1 for f in risk_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2 or (high_count >= 1 and not has_auto_verify and has_browsable):
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif risk_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_deeplink_hijacking",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_auto_verify": has_auto_verify,
        "has_browsable": has_browsable,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if not has_auto_verify and has_browsable:
        result["remediation"].append(
            "Enable android:autoVerify='true' and host digital asset links file (.well-known/assetlinks.json)"
        )
    if any(f["pattern"] == "deeplink_path_traversal" for f in dex_findings):
        result["remediation"].append(
            "Validate and sanitize deep link path segments; never use getPath() directly for file access"
        )
    if any(f["pattern"] == "deeplink_webview_load" for f in dex_findings):
        result["remediation"].append(
            "Validate deep link URLs against allowlist before loading in WebView; block javascript: and data: schemes"
        )
    if any(f["pattern"] == "scheme_collision" for f in dex_findings):
        result["remediation"].append(
            "Use unique reverse-domain custom schemes (e.g., com.example.app://) to avoid collision"
        )

    # Backend integration (quality deepening)
    if _HAS_API_DISCOVERY:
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
    ArtifactRegistry.register("detect_deeplink_hijacking", result)
    return result
