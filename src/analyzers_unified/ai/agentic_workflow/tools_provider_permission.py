#!/usr/bin/env python3
"""
Content Provider Audit & Permission Risk Tools (iter30 Cycle 9)
================================================================

2 tools:
  - audit_content_provider_security: SQL injection, path traversal, URI permission abuse
  - analyze_permission_risk_combinations: Dangerous permission group detection

Builds on existing tools:
  - analyze_manifest → component/permission data
  - analyze_ipc_attack_surface → basic IPC analysis
  - detect_privacy_violations → permission usage patterns
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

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

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# =========================================================================
# Tool A: audit_content_provider_security
# =========================================================================

# SQL injection indicators in DEX
_SQL_INJECTION_PATTERNS = [
    (re.compile(rb"rawQuery\b"), "rawQuery", "high", "CWE-89"),
    (re.compile(rb"execSQL\b"), "execSQL", "high", "CWE-89"),
    (re.compile(rb"query\(.*?,\s*selection"), "query_with_selection", "medium", "CWE-89"),
    (
        re.compile(rb"StringBuilder.*?append.*?WHERE", re.DOTALL),
        "string_concat_sql",
        "critical",
        "CWE-89",
    ),
]

# Path traversal indicators
_PATH_TRAVERSAL_PATTERNS = [
    (re.compile(rb"openFile\b"), "openFile", "high", "CWE-22"),
    (re.compile(rb"openAssetFile\b"), "openAssetFile", "medium", "CWE-22"),
    (re.compile(rb"ParcelFileDescriptor"), "ParcelFileDescriptor", "medium", "CWE-22"),
]

# URI permission patterns
_URI_PERMISSION_PATTERNS = [
    (re.compile(rb"grantUriPermissions\x00+(true)\x00", re.IGNORECASE), "grant_uri_global", "high"),
    (re.compile(rb"grantUriPermission\b"), "code_grant_uri", "medium"),
]

# Content provider manifest patterns
_PROVIDER_EXPORT_PATTERN = re.compile(
    rb"provider\x00.*?exported\x00.*?(true|false)", re.DOTALL | re.IGNORECASE
)
_PROVIDER_PERMISSION_PATTERN = re.compile(
    rb"provider\x00.*?permission\x00.*?([\x20-\x7e]{5,80})\x00", re.DOTALL
)
_PROVIDER_AUTH_PATTERN = re.compile(rb"authorities\x00([\x20-\x7e.]{3,100})\x00")


class ContentProviderAuditInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_content_provider_security", args_schema=ContentProviderAuditInput)
@standardize_tool_output
def audit_content_provider_security(apk_path: str) -> Dict[str, Any]:
    """Audit ContentProvider security: SQL injection, path traversal, URI permission abuse, export configuration."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "AndroidManifest.xml" in zf.namelist():
                manifest_data = zf.read("AndroidManifest.xml")
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []

        # 1. Check for exported providers
        exported_providers: List[Dict[str, Any]] = []
        has_provider = b"provider" in manifest_data and b"authorities" in manifest_data
        exports = _PROVIDER_EXPORT_PATTERN.findall(manifest_data)
        authorities = _PROVIDER_AUTH_PATTERN.findall(manifest_data)

        for auth in authorities:
            auth_str = auth.decode("utf-8", errors="ignore").strip()
            is_exported = any(e.lower() == b"true" for e in exports)
            exported_providers.append(
                {
                    "authority": auth_str,
                    "exported": is_exported,
                }
            )
            if is_exported:
                vulnerabilities.append(
                    {
                        "type": "exported_provider",
                        "authority": auth_str,
                        "severity": "high",
                        "cwe": "CWE-926",
                        "description": f"ContentProvider '{auth_str}' is exported without permission restriction",
                    }
                )

        # 2. Check provider permissions
        permissions = _PROVIDER_PERMISSION_PATTERN.findall(manifest_data)
        has_permission = len(permissions) > 0

        if exported_providers and not has_permission:
            vulnerabilities.append(
                {
                    "type": "missing_provider_permission",
                    "severity": "high",
                    "cwe": "CWE-862",
                    "description": "Exported ContentProvider without read/write permission",
                }
            )

        # 3. SQL injection patterns
        sql_findings: List[Dict[str, Any]] = []
        for pattern, name, severity, cwe in _SQL_INJECTION_PATTERNS:
            if pattern.search(dex_data):
                sql_findings.append(
                    {
                        "pattern": name,
                        "severity": severity,
                        "cwe": cwe,
                    }
                )
                vulnerabilities.append(
                    {
                        "type": "sql_injection_risk",
                        "pattern": name,
                        "severity": severity,
                        "cwe": cwe,
                        "description": f"SQL injection risk via {name} in ContentProvider",
                    }
                )

        # 4. Path traversal patterns
        path_findings: List[Dict[str, Any]] = []
        for pattern, name, severity, cwe in _PATH_TRAVERSAL_PATTERNS:
            if pattern.search(dex_data):
                path_findings.append(
                    {
                        "pattern": name,
                        "severity": severity,
                        "cwe": cwe,
                    }
                )
                vulnerabilities.append(
                    {
                        "type": "path_traversal_risk",
                        "pattern": name,
                        "severity": severity,
                        "cwe": cwe,
                        "description": f"Path traversal risk via {name} in ContentProvider",
                    }
                )

        # 5. URI permission abuse
        uri_findings: List[Dict[str, Any]] = []
        for pattern, name, severity in _URI_PERMISSION_PATTERNS:
            if pattern.search(
                manifest_data if "manifest" in name or "global" in name else dex_data
            ):
                uri_findings.append({"pattern": name, "severity": severity})
                vulnerabilities.append(
                    {
                        "type": "uri_permission_abuse",
                        "pattern": name,
                        "severity": severity,
                        "cwe": "CWE-276",
                        "description": f"URI permission abuse: {name}",
                    }
                )

        # Also check manifest for grantUriPermissions
        if b"grantUriPermissions" in manifest_data and b"true" in manifest_data:
            if not any(u["pattern"] == "grant_uri_global" for u in uri_findings):
                uri_findings.append({"pattern": "manifest_grant_uri", "severity": "high"})
                vulnerabilities.append(
                    {
                        "type": "uri_permission_abuse",
                        "pattern": "manifest_grant_uri",
                        "severity": "high",
                        "cwe": "CWE-276",
                        "description": "grantUriPermissions=true allows broad URI access",
                    }
                )

        # Cross-reference with ArtifactRegistry
        manifest_artifact = ArtifactRegistry.find("analyze_manifest")
        artifact_providers = []
        if manifest_artifact:
            artifact_providers = manifest_artifact.get("providers", [])

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif len(vulnerabilities) > 0:
            risk_level = "medium"
        else:
            risk_level = "none"

        # Recommendations
        recommendations: List[str] = []
        if any(v["type"] == "exported_provider" for v in vulnerabilities):
            recommendations.append(
                "Set android:exported=false or add readPermission/writePermission to ContentProviders"
            )
        if sql_findings:
            recommendations.append(
                "Use parameterized queries (selectionArgs) instead of string concatenation for SQL"
            )
        if path_findings:
            recommendations.append(
                "Validate and canonicalize file paths in openFile(); reject paths containing '..'"
            )
        if uri_findings:
            recommendations.append(
                "Set grantUriPermissions=false or use <grant-uri-permission> with specific paths"
            )

        return {
            "providers": exported_providers,
            "provider_count": len(exported_providers),
            "has_provider": has_provider,
            "sql_injection_risks": sql_findings,
            "path_traversal_risks": path_findings,
            "uri_permission_issues": uri_findings,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_content_provider_security failed: %s", e)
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
        return {"error": str(e)}


# =========================================================================
# Tool B: analyze_permission_risk_combinations
# =========================================================================

# Dangerous permission combinations that suggest specific attack patterns
_RISK_COMBINATIONS = [
    {
        "name": "surveillance",
        "description": "Surveillance/spyware capability",
        "permissions": {"CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION"},
        "min_match": 2,
        "severity": "critical",
        "mitre": "T1429",
    },
    {
        "name": "data_exfiltration",
        "description": "Data exfiltration capability",
        "permissions": {"READ_CONTACTS", "READ_SMS", "INTERNET"},
        "min_match": 2,
        "severity": "high",
        "mitre": "T1532",
    },
    {
        "name": "financial_fraud",
        "description": "Financial fraud/SMS interception",
        "permissions": {"RECEIVE_SMS", "READ_SMS", "SEND_SMS", "INTERNET"},
        "min_match": 3,
        "severity": "critical",
        "mitre": "T1582",
    },
    {
        "name": "overlay_attack",
        "description": "Overlay/phishing attack capability",
        "permissions": {"SYSTEM_ALERT_WINDOW", "INTERNET"},
        "min_match": 2,
        "severity": "high",
        "mitre": "T1411",
    },
    {
        "name": "device_admin_abuse",
        "description": "Device admin abuse / ransomware",
        "permissions": {"BIND_DEVICE_ADMIN", "INTERNET"},
        "min_match": 2,
        "severity": "critical",
        "mitre": "T1447",
    },
    {
        "name": "location_tracking",
        "description": "Persistent location tracking",
        "permissions": {"ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "INTERNET"},
        "min_match": 2,
        "severity": "high",
        "mitre": "T1430",
    },
    {
        "name": "call_interception",
        "description": "Call monitoring/interception",
        "permissions": {"READ_PHONE_STATE", "READ_CALL_LOG", "RECORD_AUDIO"},
        "min_match": 2,
        "severity": "high",
        "mitre": "T1429",
    },
    {
        "name": "storage_exfiltration",
        "description": "File/storage exfiltration",
        "permissions": {"READ_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "INTERNET"},
        "min_match": 2,
        "severity": "medium",
        "mitre": "T1533",
    },
]

# Well-known benign permission combinations (to reduce false positives)
_BENIGN_CATEGORIES = {
    "map_navigation": {"ACCESS_FINE_LOCATION", "INTERNET"},
    "messaging": {"READ_CONTACTS", "INTERNET", "CAMERA"},
    "social_media": {"CAMERA", "RECORD_AUDIO", "INTERNET", "READ_EXTERNAL_STORAGE"},
}


class PermissionRiskInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")
    app_category: Optional[str] = Field(
        default=None,
        description="App category (e.g., 'social', 'navigation') for false positive reduction",
    )


def _extract_permissions(manifest_data: bytes) -> List[str]:
    """Extract permission names from binary manifest."""
    permissions: List[str] = []
    # Match android.permission.XXX patterns
    perm_pattern = re.compile(rb"android\.permission\.([\x20-\x7e]{3,60})\x00")
    for m in perm_pattern.finditer(manifest_data):
        perm = m.group(1).decode("utf-8", errors="ignore").strip()
        if perm and perm.isupper():
            permissions.append(perm)
    return list(dict.fromkeys(permissions))  # deduplicate preserving order


@tool("analyze_permission_risk_combinations", args_schema=PermissionRiskInput)
@standardize_tool_output
def analyze_permission_risk_combinations(
    apk_path: str, app_category: Optional[str] = None
) -> Dict[str, Any]:
    """Analyze dangerous permission combinations that indicate surveillance, fraud, or malware behavior patterns."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "AndroidManifest.xml" in zf.namelist():
                manifest_data = zf.read("AndroidManifest.xml")

        # Extract permissions
        permissions = _extract_permissions(manifest_data)
        perm_set = set(permissions)

        # Cross-reference with ArtifactRegistry
        manifest_artifact = ArtifactRegistry.find("analyze_manifest")
        if manifest_artifact:
            artifact_perms = manifest_artifact.get("permissions", [])
            if isinstance(artifact_perms, list):
                for p in artifact_perms:
                    pname = p if isinstance(p, str) else p.get("name", "")
                    # Strip android.permission. prefix
                    if pname.startswith("android.permission."):
                        pname = pname[len("android.permission.") :]
                    if pname:
                        perm_set.add(pname)

        # Check risk combinations
        matched_risks: List[Dict[str, Any]] = []
        for combo in _RISK_COMBINATIONS:
            matched_perms = perm_set & combo["permissions"]
            if len(matched_perms) >= combo["min_match"]:
                matched_risks.append(
                    {
                        "name": combo["name"],
                        "description": combo["description"],
                        "severity": combo["severity"],
                        "mitre": combo["mitre"],
                        "matched_permissions": sorted(matched_perms),
                        "match_ratio": len(matched_perms) / len(combo["permissions"]),
                    }
                )

        # Filter benign combinations based on app category
        if app_category:
            cat_lower = app_category.lower()
            benign_perms = set()
            for cat, perms in _BENIGN_CATEGORIES.items():
                if cat_lower in cat or cat in cat_lower:
                    benign_perms |= perms
            # Reduce severity for risks that overlap with benign category
            for risk in matched_risks:
                matched = set(risk["matched_permissions"])
                if matched.issubset(benign_perms):
                    risk["severity"] = "low"
                    risk["note"] = f"Likely benign for '{app_category}' category"

        # Compute overall risk
        critical_count = sum(1 for r in matched_risks if r["severity"] == "critical")
        high_count = sum(1 for r in matched_risks if r["severity"] == "high")

        if critical_count >= 2:
            overall_risk = "critical"
        elif critical_count >= 1:
            overall_risk = "high"
        elif high_count >= 2:
            overall_risk = "high"
        elif len(matched_risks) > 0:
            overall_risk = "medium"
        else:
            overall_risk = "low"

        # Dangerous permission count
        dangerous_perms = [
            p
            for p in perm_set
            if p
            in {
                "CAMERA",
                "RECORD_AUDIO",
                "ACCESS_FINE_LOCATION",
                "READ_CONTACTS",
                "READ_SMS",
                "SEND_SMS",
                "RECEIVE_SMS",
                "READ_CALL_LOG",
                "READ_PHONE_STATE",
                "READ_EXTERNAL_STORAGE",
                "MANAGE_EXTERNAL_STORAGE",
                "SYSTEM_ALERT_WINDOW",
                "BIND_DEVICE_ADMIN",
                "ACCESS_BACKGROUND_LOCATION",
                "WRITE_EXTERNAL_STORAGE",
                "CALL_PHONE",
            }
        ]

        recommendations: List[str] = []
        if critical_count > 0:
            recommendations.append(
                "Critical permission combination detected - review app legitimacy"
            )
        if any(r["name"] == "surveillance" for r in matched_risks):
            recommendations.append(
                "Surveillance-capable permissions: justify CAMERA + AUDIO + LOCATION usage"
            )
        if any(r["name"] == "financial_fraud" for r in matched_risks):
            recommendations.append(
                "SMS-related permissions combined with INTERNET: verify no SMS interception"
            )
        if len(dangerous_perms) > 5:
            recommendations.append(
                f"App requests {len(dangerous_perms)} dangerous permissions - apply principle of least privilege"
            )

        return {
            "permissions": sorted(perm_set),
            "permission_count": len(perm_set),
            "dangerous_permissions": sorted(dangerous_perms),
            "dangerous_count": len(dangerous_perms),
            "risk_combinations": matched_risks,
            "risk_combination_count": len(matched_risks),
            "overall_risk": overall_risk,
            "app_category": app_category,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("analyze_permission_risk_combinations failed: %s", e)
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
        return {"error": str(e)}
