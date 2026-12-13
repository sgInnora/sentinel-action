#!/usr/bin/env python3
"""
VpnService & PrintManager Security Audit Tools (iter30 Cycle 24)
================================================================

2 tools:
  - audit_vpn_service_security: VPN traffic interception, DNS hijack, credential theft
  - audit_print_service_security: Sensitive document leakage, print spool abuse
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

# Backend integration (Batch4-6 quality deepening)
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
# VpnService patterns
# ──────────────────────────────────────────────────────────────
VPN_DEX_PATTERNS = [
    {
        "pattern": rb"VpnService",
        "name": "VpnService",
        "description": "Android VPN service base class",
    },
    {
        "pattern": rb"VpnService\$Builder|VpnService\.Builder",
        "name": "VpnBuilder",
        "description": "VPN tunnel interface builder",
    },
    {
        "pattern": rb"establish\b",
        "name": "Establish",
        "description": "Establishes VPN tunnel interface",
    },
    {
        "pattern": rb"addAddress|addRoute|addDnsServer",
        "name": "TunnelConfig",
        "description": "VPN tunnel routing/DNS configuration",
    },
    {
        "pattern": rb"setMtu|setBlocking|setSession",
        "name": "TunnelParams",
        "description": "VPN tunnel parameters",
    },
    {
        "pattern": rb"protect\b",
        "name": "SocketProtect",
        "description": "Protects socket from VPN routing (bypass)",
    },
    {
        "pattern": rb"addAllowedApplication|addDisallowedApplication",
        "name": "AppFilter",
        "description": "Per-app VPN filtering",
    },
    {
        "pattern": rb"BIND_VPN_SERVICE",
        "name": "VpnPermission",
        "description": "VPN service binding permission",
    },
]

VPN_MANIFEST_PATTERNS = [
    {
        "pattern": rb"BIND_VPN_SERVICE",
        "name": "ManifestVpnPermission",
        "description": "VPN service permission in manifest",
    },
    {
        "pattern": rb"android\.net\.VpnService",
        "name": "ManifestVpnIntent",
        "description": "VPN service intent filter",
    },
]


class AuditVpnServiceInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_vpn_service_security", args_schema=AuditVpnServiceInput)
@standardize_tool_output
def audit_vpn_service_security(apk_path: str) -> Dict[str, Any]:
    """Audit VpnService security in an APK.

    Detects VPN service implementations that can:
    - Intercept all device traffic including other apps (CWE-319)
    - Perform DNS hijacking via custom DNS servers (CWE-350)
    - Steal credentials from unencrypted app traffic (CWE-522)
    - Bypass network security configurations (CWE-693)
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

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for vp in VPN_DEX_PATTERNS:
                if re.search(vp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": vp["name"],
                            "description": vp["description"],
                        }
                    )

            # Step 2: Manifest checks
            manifest_flags: List[str] = []
            for mp in VPN_MANIFEST_PATTERNS:
                if re.search(mp["pattern"], manifest_data, re.IGNORECASE):
                    manifest_flags.append(mp["name"])

            has_vpn_service = any(a["name"] == "VpnService" for a in api_usage)

            if not has_vpn_service:
                return {
                    "has_vpn_service": False,
                    "api_usage": [],
                    "manifest_flags": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Full traffic interception
            has_establish = any(a["name"] == "Establish" for a in api_usage)
            has_tunnel_config = any(a["name"] == "TunnelConfig" for a in api_usage)
            if has_establish:
                vulnerabilities.append(
                    {
                        "type": "traffic_interception",
                        "severity": "critical",
                        "cwe": "CWE-319",
                        "description": (
                            "VPN service establishes tunnel — can intercept ALL device "
                            "traffic including other apps' communications"
                        ),
                    }
                )

            # DNS hijacking
            has_dns = bool(re.search(rb"addDnsServer", dex_data, re.IGNORECASE))
            if has_dns:
                vulnerabilities.append(
                    {
                        "type": "dns_hijacking",
                        "severity": "high",
                        "cwe": "CWE-350",
                        "description": (
                            "VPN configures custom DNS servers — can redirect DNS "
                            "queries to malicious resolvers (phishing, tracking)"
                        ),
                    }
                )

            # Credential theft potential
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|Volley|socket|OutputStream",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_establish and has_network:
                vulnerabilities.append(
                    {
                        "type": "credential_theft",
                        "severity": "critical",
                        "cwe": "CWE-522",
                        "description": (
                            "VPN service with network library — intercepted traffic "
                            "may be forwarded to remote server for credential harvesting"
                        ),
                    }
                )

            # Missing VPN permission
            has_vpn_perm = "ManifestVpnPermission" in manifest_flags
            if not has_vpn_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_vpn_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": (
                            "VPN service missing BIND_VPN_SERVICE permission in "
                            "manifest — service may be bindable by other apps"
                        ),
                    }
                )

            # Socket bypass via protect()
            has_protect = any(a["name"] == "SocketProtect" for a in api_usage)
            if has_protect:
                vulnerabilities.append(
                    {
                        "type": "socket_bypass",
                        "severity": "medium",
                        "cwe": "CWE-693",
                        "description": (
                            "VPN uses protect() to bypass routing for own sockets — "
                            "may create covert channel outside VPN tunnel"
                        ),
                    }
                )

            # No per-app filtering
            has_app_filter = any(a["name"] == "AppFilter" for a in api_usage)
            if has_establish and not has_app_filter:
                vulnerabilities.append(
                    {
                        "type": "no_app_filtering",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "VPN captures ALL app traffic without per-app filtering — "
                            "overly broad traffic interception scope"
                        ),
                    }
                )

            # Data logging check
            has_logging = bool(
                re.search(
                    rb"FileOutputStream|BufferedWriter|log.*packet|pcap|capture",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_logging and has_establish:
                vulnerabilities.append(
                    {
                        "type": "traffic_logging",
                        "severity": "high",
                        "cwe": "CWE-532",
                        "description": (
                            "VPN service logs/captures traffic to file — intercepted "
                            "data may persist on device or be exfiltrated"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_establish:
                recommendations.append(
                    "Verify VPN service only processes traffic for its intended purpose"
                )
            if has_dns:
                recommendations.append("Audit custom DNS server addresses for legitimacy")
            if not has_app_filter:
                recommendations.append(
                    "Use addAllowedApplication() to limit VPN scope to relevant apps"
                )
            if has_network:
                recommendations.append(
                    "Ensure intercepted traffic is not forwarded to unauthorized servers"
                )
            recommendations.append("Verify BIND_VPN_SERVICE permission is properly declared")
            recommendations.append("Check for user consent before establishing VPN tunnel")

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
                "has_vpn_service": True,
                "has_establish": has_establish,
                "has_dns_config": has_dns,
                "has_network": has_network,
                "has_vpn_permission": has_vpn_perm,
                "has_app_filter": has_app_filter,
                "has_traffic_logging": has_logging and has_establish,
                "api_usage": [a["name"] for a in api_usage],
                "manifest_flags": manifest_flags,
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
            ArtifactRegistry.register("audit_vpn_service_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_vpn_service_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# PrintManager / PrintService Security
# ──────────────────────────────────────────────────────────────
PRINT_DEX_PATTERNS = [
    {
        "pattern": rb"PrintManager",
        "name": "PrintManager",
        "description": "System print manager API",
    },
    {
        "pattern": rb"PrintService",
        "name": "PrintService",
        "description": "Custom print service implementation",
    },
    {
        "pattern": rb"PrintDocumentAdapter",
        "name": "PrintDocumentAdapter",
        "description": "Document adapter for print rendering",
    },
    {
        "pattern": rb"PrintJob|getPrintJobs",
        "name": "PrintJob",
        "description": "Print job management",
    },
    {
        "pattern": rb"PrintAttributes",
        "name": "PrintAttributes",
        "description": "Print attribute configuration (resolution, media)",
    },
    {
        "pattern": rb"BIND_PRINT_SERVICE",
        "name": "PrintPermission",
        "description": "Print service binding permission",
    },
    {
        "pattern": rb"onPrintJobQueued|onRequestCancelPrintJob",
        "name": "PrintJobCallback",
        "description": "Print job lifecycle callbacks",
    },
]


class AuditPrintServiceInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_print_service_security", args_schema=AuditPrintServiceInput)
@standardize_tool_output
def audit_print_service_security(apk_path: str) -> Dict[str, Any]:
    """Audit PrintManager/PrintService security in an APK.

    Detects print-related vulnerabilities:
    - Sensitive document exposure via print spool (CWE-200)
    - Custom print service intercepting documents (CWE-319)
    - Print job cache with sensitive data (CWE-922)
    - Missing print service permission (CWE-862)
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

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for pp in PRINT_DEX_PATTERNS:
                if re.search(pp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": pp["name"],
                            "description": pp["description"],
                        }
                    )

            has_print = any(a["name"] in ("PrintManager", "PrintService") for a in api_usage)

            if not has_print:
                return {
                    "has_print_service": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Custom print service (can intercept documents)
            has_custom_service = any(a["name"] == "PrintService" for a in api_usage)
            if has_custom_service:
                vulnerabilities.append(
                    {
                        "type": "custom_print_service",
                        "severity": "high",
                        "cwe": "CWE-319",
                        "description": (
                            "App implements custom PrintService — can intercept and "
                            "exfiltrate documents from any app that prints"
                        ),
                    }
                )

            # Sensitive data in printed documents
            has_sensitive = bool(
                re.search(
                    rb"password|token|secret|credential|ssn|credit.card|bank|account",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            has_adapter = any(a["name"] == "PrintDocumentAdapter" for a in api_usage)
            if has_adapter and has_sensitive:
                vulnerabilities.append(
                    {
                        "type": "sensitive_print_data",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App prints documents containing sensitive data (credentials/PII) — "
                            "print spool may cache content accessible to other apps"
                        ),
                    }
                )

            # Print job cache persistence
            has_print_job = any(a["name"] == "PrintJob" for a in api_usage)
            if has_print_job:
                vulnerabilities.append(
                    {
                        "type": "print_job_cache",
                        "severity": "medium",
                        "cwe": "CWE-922",
                        "description": (
                            "App manages print jobs — cached print data may persist "
                            "on device after printing completes"
                        ),
                    }
                )

            # Missing BIND_PRINT_SERVICE permission
            has_print_perm = bool(re.search(rb"BIND_PRINT_SERVICE", manifest_data, re.IGNORECASE))
            if has_custom_service and not has_print_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_print_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": (
                            "Custom print service missing BIND_PRINT_SERVICE permission — "
                            "service may be bindable by unauthorized apps"
                        ),
                    }
                )

            # Network exfiltration of print data
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection|socket",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_custom_service and has_network:
                vulnerabilities.append(
                    {
                        "type": "print_data_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "Custom print service with network capability — intercepted "
                            "print documents may be exfiltrated to remote server"
                        ),
                    }
                )

            # File storage of print data
            has_file_write = bool(
                re.search(
                    rb"FileOutputStream|BufferedWriter|openFileOutput", dex_data, re.IGNORECASE
                )
            )
            if (has_adapter or has_custom_service) and has_file_write:
                vulnerabilities.append(
                    {
                        "type": "print_data_storage",
                        "severity": "medium",
                        "cwe": "CWE-532",
                        "description": (
                            "Print data written to local files — cached documents "
                            "may contain sensitive information"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_custom_service:
                recommendations.append(
                    "Declare BIND_PRINT_SERVICE permission to restrict service binding"
                )
                recommendations.append("Audit custom print service for document data handling")
            if has_sensitive:
                recommendations.append("Redact sensitive data before sending to print subsystem")
            if has_print_job:
                recommendations.append("Clear print job cache after printing completes")
            recommendations.append(
                "Verify print service does not store or transmit document content"
            )
            recommendations.append("Implement user consent before printing sensitive documents")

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
                "has_print_service": True,
                "has_custom_service": has_custom_service,
                "has_sensitive_data": has_sensitive and has_adapter,
                "has_print_job": has_print_job,
                "has_print_permission": has_print_perm,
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
            ArtifactRegistry.register("audit_print_service_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_print_service_security failed: %s", e)
        return {"error": str(e)}
