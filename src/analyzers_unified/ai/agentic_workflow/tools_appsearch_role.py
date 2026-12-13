#!/usr/bin/env python3
"""
AppSearch & RoleManager Security Audit Tools (iter30 Cycle 27)
==============================================================

2 tools:
  - audit_app_search_security: On-device search index data leakage, sensitive data indexing
  - audit_role_manager_security: Default app hijacking, SMS/browser/dialer role abuse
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
# AppSearch patterns (Android 12+ / API 31)
# ──────────────────────────────────────────────────────────────
APPSEARCH_DEX_PATTERNS = [
    {
        "pattern": rb"AppSearchSession|AppSearchManager",
        "name": "AppSearch",
        "description": "On-device app search API",
    },
    {
        "pattern": rb"putDocuments|setDocument",
        "name": "PutDocuments",
        "description": "Indexes documents into search",
    },
    {
        "pattern": rb"AppSearchSchema|setSchema",
        "name": "SearchSchema",
        "description": "Search schema definition",
    },
    {
        "pattern": rb"GenericDocument|setProperty",
        "name": "GenericDocument",
        "description": "Generic searchable document",
    },
    {
        "pattern": rb"search\(|getByDocumentId",
        "name": "SearchQuery",
        "description": "Search/retrieve indexed documents",
    },
    {
        "pattern": rb"setSchemaTypeVisibilityForPackage|setSchemaTypeDisplayedBySystem",
        "name": "Visibility",
        "description": "Schema visibility to other packages/system",
    },
    {
        "pattern": rb"GlobalSearchSession|createGlobalSearchSession",
        "name": "GlobalSearch",
        "description": "Global search across apps (system-level)",
    },
]


class AuditAppSearchInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_app_search_security", args_schema=AuditAppSearchInput)
@standardize_tool_output
def audit_app_search_security(apk_path: str) -> Dict[str, Any]:
    """Audit AppSearch API security in an APK (Android 12+).

    Detects on-device search index issues:
    - Sensitive data indexed without encryption (CWE-922)
    - Schema visible to other packages (CWE-200)
    - Global search session access (CWE-284)
    - Credential/PII data in search index (CWE-312)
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
            for ap in APPSEARCH_DEX_PATTERNS:
                if re.search(ap["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": ap["name"],
                            "description": ap["description"],
                        }
                    )

            has_appsearch = any(a["name"] == "AppSearch" for a in api_usage)

            if not has_appsearch:
                return {
                    "has_app_search": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Sensitive data in search index
            has_put = any(a["name"] == "PutDocuments" for a in api_usage)
            has_sensitive = bool(
                re.search(
                    rb"password|token|secret|otp|credit.card|ssn|bank|pin_code|api_key",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_put and has_sensitive:
                vulnerabilities.append(
                    {
                        "type": "sensitive_data_indexed",
                        "severity": "high",
                        "cwe": "CWE-312",
                        "description": (
                            "App indexes sensitive data (passwords/tokens/PII) into "
                            "on-device search — persists in search index unencrypted"
                        ),
                    }
                )

            # Unencrypted search index
            has_encrypt = bool(
                re.search(
                    rb"encrypt|Cipher|AES|EncryptedSharedPreferences", dex_data, re.IGNORECASE
                )
            )
            if has_put and not has_encrypt:
                vulnerabilities.append(
                    {
                        "type": "unencrypted_search_index",
                        "severity": "medium",
                        "cwe": "CWE-922",
                        "description": (
                            "Search index data stored without encryption — content "
                            "accessible if device is compromised or rooted"
                        ),
                    }
                )

            # Schema visible to other packages
            has_visibility = any(a["name"] == "Visibility" for a in api_usage)
            if has_visibility:
                vulnerabilities.append(
                    {
                        "type": "cross_package_visibility",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "Search schema visible to other packages — indexed data "
                            "may be accessible to other apps on device"
                        ),
                    }
                )

            # Global search session
            has_global = any(a["name"] == "GlobalSearch" for a in api_usage)
            if has_global:
                vulnerabilities.append(
                    {
                        "type": "global_search_access",
                        "severity": "critical",
                        "cwe": "CWE-284",
                        "description": (
                            "App creates global search session — can query indexed "
                            "data from ALL apps on device (requires system privilege)"
                        ),
                    }
                )

            # Network exfiltration of indexed data
            has_search = any(a["name"] == "SearchQuery" for a in api_usage)
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )
            if has_search and has_network:
                vulnerabilities.append(
                    {
                        "type": "search_data_exfiltration",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App searches indexed data and has network — search "
                            "results may be exfiltrated to remote server"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_sensitive:
                recommendations.append(
                    "Never index sensitive data (passwords, tokens, PII) in AppSearch"
                )
            if not has_encrypt:
                recommendations.append("Encrypt sensitive fields before indexing into search")
            if has_visibility:
                recommendations.append(
                    "Review cross-package schema visibility — restrict to minimum needed"
                )
            recommendations.append("Implement data retention policy for search index entries")
            recommendations.append("Audit indexed document content for accidental PII inclusion")
            recommendations.append("Use setSchemaTypeVisibilityForPackage() to restrict access")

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
                "has_app_search": True,
                "has_put_documents": has_put,
                "has_sensitive_data": has_sensitive and has_put,
                "has_encryption": has_encrypt,
                "has_visibility": has_visibility,
                "has_global_search": has_global,
                "has_network": has_network,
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
            ArtifactRegistry.register("audit_app_search_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_app_search_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# RoleManager Security (Android 10+)
# ──────────────────────────────────────────────────────────────
ROLE_DEX_PATTERNS = [
    {
        "pattern": rb"RoleManager",
        "name": "RoleManager",
        "description": "System role manager API",
    },
    {
        "pattern": rb"requestRole|createRequestRoleIntent",
        "name": "RequestRole",
        "description": "Request to become default app for a role",
    },
    {
        "pattern": rb"isRoleHeld|isRoleAvailable",
        "name": "RoleCheck",
        "description": "Check if role is held or available",
    },
    {
        "pattern": rb"ROLE_SMS",
        "name": "RoleSms",
        "description": "Default SMS handler role",
    },
    {
        "pattern": rb"ROLE_BROWSER",
        "name": "RoleBrowser",
        "description": "Default browser role",
    },
    {
        "pattern": rb"ROLE_DIALER|ROLE_CALL_SCREENING",
        "name": "RoleDialer",
        "description": "Default dialer/call screening role",
    },
    {
        "pattern": rb"ROLE_HOME",
        "name": "RoleHome",
        "description": "Default launcher/home role",
    },
    {
        "pattern": rb"ROLE_ASSISTANT",
        "name": "RoleAssistant",
        "description": "Default digital assistant role",
    },
]


class AuditRoleManagerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_role_manager_security", args_schema=AuditRoleManagerInput)
@standardize_tool_output
def audit_role_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit RoleManager usage in an APK (Android 10+).

    Detects default app role abuse:
    - SMS role hijacking for message interception (CWE-266)
    - Browser role for traffic interception (CWE-319)
    - Dialer role for call interception (CWE-200)
    - Multiple role requests indicating over-privileged app (CWE-250)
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
            for rp in ROLE_DEX_PATTERNS:
                if re.search(rp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": rp["name"],
                            "description": rp["description"],
                        }
                    )

            has_role = any(a["name"] == "RoleManager" for a in api_usage)

            if not has_role:
                return {
                    "has_role_manager": False,
                    "api_usage": [],
                    "requested_roles": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Roles requested
            role_names = {
                "RoleSms": "SMS",
                "RoleBrowser": "Browser",
                "RoleDialer": "Dialer",
                "RoleHome": "Home/Launcher",
                "RoleAssistant": "Assistant",
            }
            requested_roles: List[str] = []
            for a in api_usage:
                if a["name"] in role_names:
                    requested_roles.append(role_names[a["name"]])

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_request = any(a["name"] == "RequestRole" for a in api_usage)

            # SMS role (message interception)
            has_sms = "SMS" in requested_roles
            if has_sms and has_request:
                vulnerabilities.append(
                    {
                        "type": "sms_role_hijack",
                        "severity": "critical",
                        "cwe": "CWE-266",
                        "description": (
                            "App requests default SMS role — becomes the default message "
                            "handler, can intercept all SMS including OTP/verification codes"
                        ),
                    }
                )

            # Browser role (traffic interception)
            has_browser = "Browser" in requested_roles
            if has_browser and has_request:
                vulnerabilities.append(
                    {
                        "type": "browser_role_hijack",
                        "severity": "high",
                        "cwe": "CWE-319",
                        "description": (
                            "App requests default browser role — handles all web URLs, "
                            "can intercept/redirect web traffic"
                        ),
                    }
                )

            # Dialer role (call interception)
            has_dialer = "Dialer" in requested_roles
            if has_dialer and has_request:
                vulnerabilities.append(
                    {
                        "type": "dialer_role_hijack",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App requests default dialer/call screening role — can "
                            "intercept/block calls and access call metadata"
                        ),
                    }
                )

            # Home/Launcher role (device control)
            has_home = "Home/Launcher" in requested_roles
            if has_home and has_request:
                vulnerabilities.append(
                    {
                        "type": "launcher_role_hijack",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "App requests default launcher role — controls home screen, "
                            "can hide apps or display fake UI"
                        ),
                    }
                )

            # Multiple roles (over-privileged)
            if len(requested_roles) >= 2:
                vulnerabilities.append(
                    {
                        "type": "excessive_role_requests",
                        "severity": "high",
                        "cwe": "CWE-250",
                        "description": (
                            f"App requests {len(requested_roles)} system roles "
                            f"({', '.join(requested_roles)}) — over-privileged, "
                            "likely attempting broad device control"
                        ),
                    }
                )

            # Network with SMS role
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )
            if has_sms and has_network:
                vulnerabilities.append(
                    {
                        "type": "sms_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "SMS role + network — intercepted messages (OTP/codes) "
                            "may be exfiltrated to remote server"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_sms:
                recommendations.append(
                    "Verify SMS role request is justified — apps rarely need default SMS"
                )
            if has_browser:
                recommendations.append("Audit browser role usage — ensure safe URL handling")
            if has_dialer:
                recommendations.append("Review dialer role permissions — protect call data")
            recommendations.append("Request only roles essential for core app functionality")
            recommendations.append(
                "Implement proper data handling for role-specific sensitive data"
            )
            recommendations.append("Respect user's choice if role request is denied")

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
                "has_role_manager": True,
                "has_request_role": has_request,
                "requested_roles": requested_roles,
                "has_network": has_network,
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
            ArtifactRegistry.register("audit_role_manager_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_role_manager_security failed: %s", e)
        return {"error": str(e)}
