#!/usr/bin/env python3
"""
Service Binding & Zip Slip Security Tools (iter30 Cycle 12)
=============================================================

2 tools:
  - audit_exported_service_security: Exported Service DoS/unauthorized binding risks
  - detect_zip_path_traversal: Zip Slip vulnerability detection in APK code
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
# Tool A: audit_exported_service_security
# =========================================================================

# Service-related patterns in manifest
_SERVICE_EXPORT_PATTERN = re.compile(
    rb"service\x00.*?exported\x00.*?(true|false)", re.DOTALL | re.IGNORECASE
)
_SERVICE_PERMISSION_PATTERN = re.compile(
    rb"service\x00.*?permission\x00.*?([\x20-\x7e]{5,80})\x00", re.DOTALL
)

# Service vulnerability patterns in DEX
_SERVICE_VULN_PATTERNS = [
    (re.compile(rb"onStartCommand\b"), "onStartCommand", "Service handles start commands"),
    (re.compile(rb"onBind\b"), "onBind", "Service supports binding"),
    (re.compile(rb"Messenger\b"), "messenger_ipc", "Messenger-based IPC (may leak handler)"),
    (re.compile(rb"AIDL\b|Stub\.asInterface"), "aidl_ipc", "AIDL-based IPC"),
]

# DoS risk patterns
_SERVICE_DOS_PATTERNS = [
    (
        re.compile(rb"IntentService\b"),
        "intent_service",
        "low",
        "IntentService processes sequentially (limited DoS risk)",
    ),
    (
        re.compile(rb"startForeground\b"),
        "foreground_service",
        "info",
        "Foreground service (user-visible, harder to abuse)",
    ),
    (
        re.compile(rb"START_STICKY\b"),
        "start_sticky",
        "medium",
        "START_STICKY restarts service after kill (persistence risk)",
    ),
    (
        re.compile(rb"START_REDELIVER_INTENT\b"),
        "redeliver_intent",
        "low",
        "START_REDELIVER_INTENT re-delivers last intent",
    ),
]


class ServiceAuditInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_exported_service_security", args_schema=ServiceAuditInput)
@standardize_tool_output
def audit_exported_service_security(apk_path: str) -> Dict[str, Any]:
    """Audit exported Android Service security: unauthorized binding, DoS risk, permission enforcement."""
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

        # Check exported services
        has_service = b"service" in manifest_data
        exports = _SERVICE_EXPORT_PATTERN.findall(manifest_data)
        has_exported = any(e.lower() == b"true" for e in exports)
        permissions = _SERVICE_PERMISSION_PATTERN.findall(manifest_data)
        has_permission = len(permissions) > 0

        if has_exported and not has_permission:
            vulnerabilities.append(
                {
                    "type": "exported_service_no_permission",
                    "severity": "high",
                    "cwe": "CWE-862",
                    "description": "Exported Service without permission restriction - any app can bind/start",
                }
            )

        if has_exported:
            vulnerabilities.append(
                {
                    "type": "exported_service",
                    "severity": "medium",
                    "cwe": "CWE-926",
                    "description": "Service is exported and accessible to external apps",
                }
            )

        # Check service behavior patterns
        service_behaviors: List[Dict[str, Any]] = []
        for pattern, name, description in _SERVICE_VULN_PATTERNS:
            if pattern.search(dex_data):
                service_behaviors.append(
                    {
                        "behavior": name,
                        "description": description,
                    }
                )

        # Check binding without validation
        has_bind = b"onBind" in dex_data
        has_caller_check = (
            b"getCallingUid" in dex_data
            or b"checkCallingPermission" in dex_data
            or b"enforceCallingPermission" in dex_data
        )
        if has_bind and has_exported and not has_caller_check:
            vulnerabilities.append(
                {
                    "type": "binding_without_caller_check",
                    "severity": "high",
                    "cwe": "CWE-862",
                    "description": "Service.onBind() without caller identity verification",
                }
            )

        # Check DoS patterns
        dos_risks: List[Dict[str, Any]] = []
        for pattern, name, severity, description in _SERVICE_DOS_PATTERNS:
            if pattern.search(dex_data):
                dos_risks.append(
                    {
                        "pattern": name,
                        "severity": severity,
                        "description": description,
                    }
                )

        if has_exported and any(d["pattern"] == "start_sticky" for d in dos_risks):
            vulnerabilities.append(
                {
                    "type": "sticky_service_dos",
                    "severity": "medium",
                    "cwe": "CWE-400",
                    "description": "Exported START_STICKY service can be repeatedly started (DoS vector)",
                }
            )

        # Cross-reference
        manifest_artifact = ArtifactRegistry.find("analyze_manifest")
        exported_service_count = 0
        if manifest_artifact:
            for svc in manifest_artifact.get("services", []):
                if svc.get("exported"):
                    exported_service_count += 1

        # Risk assessment
        critical = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical > 0:
            risk_level = "critical"
        elif high >= 2:
            risk_level = "high"
        elif len(vulnerabilities) > 0:
            risk_level = "medium"
        else:
            risk_level = "none"

        recommendations: List[str] = []
        if any(v["type"] == "exported_service_no_permission" for v in vulnerabilities):
            recommendations.append("Add android:permission to exported Services to restrict access")
        if any(v["type"] == "binding_without_caller_check" for v in vulnerabilities):
            recommendations.append(
                "Verify caller identity in onBind() using getCallingUid()/checkCallingPermission()"
            )
        if any(v["type"] == "sticky_service_dos" for v in vulnerabilities):
            recommendations.append(
                "Avoid START_STICKY for exported services; use START_NOT_STICKY or rate-limit startService calls"
            )

        return {
            "has_service": has_service,
            "has_exported_service": has_exported,
            "exported_service_count": exported_service_count,
            "service_behaviors": service_behaviors,
            "dos_risks": dos_risks,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_exported_service_security failed: %s", e)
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
# Tool B: detect_zip_path_traversal
# =========================================================================

# Zip processing patterns in DEX
_ZIP_PROCESSING_PATTERNS = [
    (re.compile(rb"ZipInputStream\b"), "ZipInputStream"),
    (re.compile(rb"ZipEntry\b"), "ZipEntry"),
    (re.compile(rb"ZipFile\b"), "ZipFile"),
    (re.compile(rb"\.getName\(\)"), "getName"),
    (re.compile(rb"\.getEntry\b"), "getEntry"),
]

# Path validation patterns (mitigations)
_ZIP_MITIGATIONS = [
    (re.compile(rb"getCanonicalPath\b"), "canonical_path_check"),
    (re.compile(rb"normalize\b"), "path_normalization"),
    (re.compile(rb'contains\(["\']\.\.'), "dotdot_string_check"),
    (re.compile(rb"startsWith\b"), "prefix_check"),
    (re.compile(rb"File\.separator"), "separator_check"),
]

# Dangerous extraction patterns
_ZIP_DANGER_PATTERNS = [
    (
        re.compile(rb"FileOutputStream.*?ZipEntry|ZipEntry.*?FileOutputStream", re.DOTALL),
        "direct_extraction",
        "high",
        "CWE-22",
        "Zip entry directly written to FileOutputStream without path validation",
    ),
    (
        re.compile(rb"BufferedOutputStream.*?ZipInputStream", re.DOTALL),
        "buffered_extraction",
        "medium",
        "CWE-22",
        "Buffered extraction from ZipInputStream (check for path validation)",
    ),
]


class ZipSlipInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("detect_zip_path_traversal", args_schema=ZipSlipInput)
@standardize_tool_output
def detect_zip_path_traversal(apk_path: str) -> Dict[str, Any]:
    """Detect Zip Slip (path traversal) vulnerabilities in APK's zip processing code."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        # Check if app processes zip files
        zip_usage: Dict[str, bool] = {}
        for pattern, name in _ZIP_PROCESSING_PATTERNS:
            zip_usage[name] = bool(pattern.search(dex_data))

        processes_zip = any(zip_usage.values())

        if not processes_zip:
            return {
                "processes_zip": False,
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "risk_level": "none",
                "mitigations": {},
                "recommendations": [],
            }

        # Check for mitigations
        mitigations: Dict[str, bool] = {}
        for pattern, name in _ZIP_MITIGATIONS:
            mitigations[name] = bool(pattern.search(dex_data))

        has_mitigation = any(mitigations.values())

        # Check for dangerous patterns
        vulnerabilities: List[Dict[str, Any]] = []
        for pattern, name, severity, cwe, description in _ZIP_DANGER_PATTERNS:
            if pattern.search(dex_data):
                # Reduce severity if mitigations exist
                effective_severity = severity
                if has_mitigation:
                    effective_severity = "low" if severity == "medium" else "medium"
                vulnerabilities.append(
                    {
                        "type": name,
                        "severity": effective_severity,
                        "cwe": cwe,
                        "description": description,
                        "mitigated": has_mitigation,
                    }
                )

        # Check getName() without validation
        has_get_name = zip_usage.get("getName", False)
        if has_get_name and not has_mitigation:
            vulnerabilities.append(
                {
                    "type": "unvalidated_entry_name",
                    "severity": "high",
                    "cwe": "CWE-22",
                    "description": "ZipEntry.getName() used without path validation (Zip Slip risk)",
                    "mitigated": False,
                }
            )

        # Risk assessment
        if not vulnerabilities:
            risk_level = "low" if processes_zip else "none"
        else:
            high_count = sum(1 for v in vulnerabilities if v["severity"] in ("high", "critical"))
            if high_count > 0:
                risk_level = "high"
            elif vulnerabilities:
                risk_level = "medium"
            else:
                risk_level = "low"

        recommendations: List[str] = []
        if any(v["type"] == "unvalidated_entry_name" for v in vulnerabilities):
            recommendations.append(
                "Validate ZipEntry.getName() with getCanonicalPath().startsWith(targetDir)"
            )
        if any(v["type"] == "direct_extraction" for v in vulnerabilities):
            recommendations.append("Check for '../' in zip entry names before extraction")
        if not has_mitigation and processes_zip:
            recommendations.append(
                "Implement canonical path validation for all zip extraction operations"
            )

        return {
            "processes_zip": processes_zip,
            "zip_usage": zip_usage,
            "mitigations": mitigations,
            "has_mitigation": has_mitigation,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("detect_zip_path_traversal failed: %s", e)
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
