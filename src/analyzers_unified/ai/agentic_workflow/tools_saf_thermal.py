#!/usr/bin/env python3
"""
Storage Access Framework Escalation & Thermal/Battery Side-Channel (iter30 C75)
================================================================================

2 tools:
  - audit_saf_permission_escalation: Detect Storage Access Framework
    persistent URI abuse, directory enumeration, DocumentsProvider path
    traversal, and silent file exfiltration via persisted grants.
  - detect_thermal_battery_sidechannel: Find thermal service polling,
    battery discharge inference, power profiling of crypto operations,
    and thermal+timing keystroke side-channels.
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
# Storage Access Framework (SAF) Patterns
# ──────────────────────────────────────────────────────────────

SAF_MANIFEST_PATTERNS = {
    "documents_provider_exported": {
        "pattern": rb"DocumentsProvider[^\x00]{0,200}android:exported\s*=\s*\"true\"",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Exported DocumentsProvider (external file access surface)",
    },
    "manage_documents_permission": {
        "pattern": rb"android\.permission\.MANAGE_DOCUMENTS|MANAGE_EXTERNAL_STORAGE",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Broad document management permission (unrestricted file access)",
    },
}

SAF_DEX_PATTERNS = {
    "persistent_uri_grant": {
        "pattern": rb"(?:takePersistableUriPermission|FLAG_GRANT_PERSISTABLE_URI_PERMISSION)[^\x00]{0,300}(?:getContentResolver|Intent)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Persistent URI permission grant (indefinite file access after one-time user consent)",
    },
    "directory_enumeration": {
        "pattern": rb"(?:ACTION_OPEN_DOCUMENT_TREE|DocumentsContract)[^\x00]{0,300}(?:buildChildDocumentsUri|listFiles|getDocumentId)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "SAF directory tree enumeration (recursive access to all user files)",
    },
    "saf_file_exfil": {
        "pattern": rb"(?:openFileDescriptor|openInputStream|openDocument)[^\x00]{0,300}(?:read|copy|transferTo|send|upload)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "SAF file content exfiltration via opened file descriptors",
    },
    "uri_permission_redirect": {
        "pattern": rb"(?:FLAG_GRANT_READ_URI_PERMISSION|FLAG_GRANT_WRITE_URI_PERMISSION)[^\x00]{0,300}(?:setClipData|putExtra|startActivity)",
        "severity": "medium",
        "cwe": "CWE-862",
        "description": "URI permission forwarding via intent (delegate file access to unauthorized apps)",
    },
    "documents_provider_traversal": {
        "pattern": rb"DocumentsProvider[^\x00]{0,300}(?:queryDocument|openDocument|queryChildDocuments)[^\x00]{0,200}(?:\.\.|getCanonicalPath|resolve)",
        "severity": "critical",
        "cwe": "CWE-22",
        "description": "DocumentsProvider path traversal (escape document root via ../ sequences)",
    },
}

SAF_SAFE_PATTERNS = {
    "uri_permission_revoke": rb"(?:revokeUriPermission|releasePersistableUriPermission)[^\x00]{0,200}(?:getContentResolver|Uri)",
    "saf_scope_check": rb"(?:getPersistedUriPermissions|isReadPermission|isWritePermission)[^\x00]{0,200}(?:check|size|isEmpty)",
    "path_validation": rb"(?:getCanonicalPath|normalize|startsWith)[^\x00]{0,200}(?:documentRoot|baseDir|allowedPath)",
}


class AuditSafInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectThermalInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_saf_permission_escalation", args_schema=AuditSafInput)
@standardize_tool_output
def audit_saf_permission_escalation(apk_path: str) -> Dict[str, Any]:
    """Audit Storage Access Framework permission escalation. Detects persistent
    URI grants for indefinite file access, directory tree enumeration, file
    content exfiltration, URI permission forwarding, and DocumentsProvider
    path traversal.

    Maps to CWE-284 (Access Control), CWE-200 (Info Exposure),
    CWE-22 (Path Traversal), CWE-862 (Missing Authorization),
    CWE-269 (Privilege Management).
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
    for name, info in SAF_MANIFEST_PATTERNS.items():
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
    for name, info in SAF_DEX_PATTERNS.items():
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
    for name, pattern in SAF_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_uri_revoke = any(s["pattern"] == "uri_permission_revoke" for s in safe_patterns)
    has_path_validation = any(s["pattern"] == "path_validation" for s in safe_patterns)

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
        "tool": "audit_saf_permission_escalation",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_uri_revoke": has_uri_revoke,
        "has_path_validation": has_path_validation,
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

    if any(f["pattern"] == "persistent_uri_grant" for f in dex_findings):
        result["remediation"].append(
            "Release persistent URI permissions when no longer needed; audit getPersistedUriPermissions() regularly"
        )
    if any(f["pattern"] == "documents_provider_traversal" for f in dex_findings):
        result["remediation"].append(
            "Validate document IDs against root directory; reject paths containing ../ sequences"
        )
    if any(f["pattern"] == "directory_enumeration" for f in dex_findings):
        result["remediation"].append(
            "Limit SAF access to specific file types; avoid ACTION_OPEN_DOCUMENT_TREE for broad access"
        )
    if any(f["pattern"] == "uri_permission_redirect" for f in dex_findings):
        result["remediation"].append(
            "Never forward URI permissions to third-party apps via intent extras"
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
    ArtifactRegistry.register("audit_saf_permission_escalation", result)
    return result


# ──────────────────────────────────────────────────────────────
# Thermal / Battery Side-Channel Patterns
# ──────────────────────────────────────────────────────────────

THERMAL_VULN_PATTERNS = {
    "thermal_service_polling": {
        "pattern": rb"(?:ThermalService|PowerManager\.getThermalStatus|registerThermalStatusListener)[^\x00]{0,300}(?:THERMAL_STATUS|onThermalStatusChanged|getCurrentThermalStatus)",
        "severity": "high",
        "cwe": "CWE-203",
        "description": "Thermal status continuous polling (infer device activity via thermal state changes)",
    },
    "battery_discharge_inference": {
        "pattern": rb"(?:BatteryManager|ACTION_BATTERY_CHANGED)[^\x00]{0,300}(?:EXTRA_LEVEL|EXTRA_VOLTAGE|EXTRA_TEMPERATURE|computeChargeTimeRemaining)",
        "severity": "medium",
        "cwe": "CWE-203",
        "description": "Battery discharge rate monitoring (power analysis for cryptographic operation inference)",
    },
    "cpu_freq_profiling": {
        "pattern": rb"(?:/sys/devices/system/cpu|cpufreq|scaling_cur_freq)[^\x00]{0,200}(?:read|fread|BufferedReader|cat)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "CPU frequency profiling via sysfs (compute load side-channel for keystroke timing)",
    },
    "power_profile_crypto": {
        "pattern": rb"(?:BatteryManager|BATTERY_PROPERTY_CURRENT_NOW|EXTRA_VOLTAGE)[^\x00]{0,300}(?:Cipher|KeyGenerator|SecureRandom|Signature)",
        "severity": "high",
        "cwe": "CWE-203",
        "description": "Power consumption profiling during cryptographic operations (key extraction vector)",
    },
    "thermal_timing_correlation": {
        "pattern": rb"(?:getThermalStatus|THERMAL_STATUS)[^\x00]{0,300}(?:System\.nanoTime|SystemClock|elapsedRealtime|currentTimeMillis)",
        "severity": "medium",
        "cwe": "CWE-208",
        "description": "Thermal status correlated with timing measurements (timing side-channel amplification)",
    },
    "proc_stat_fingerprint": {
        "pattern": rb"(?:/proc/stat|/proc/meminfo|/proc/loadavg)[^\x00]{0,200}(?:read|fread|BufferedReader|openFileInput)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "/proc filesystem monitoring (system load fingerprinting for activity inference)",
    },
}

THERMAL_SAFE_PATTERNS = {
    "thermal_throttle_response": rb"(?:THERMAL_STATUS_SEVERE|THERMAL_STATUS_CRITICAL)[^\x00]{0,200}(?:reduce|throttle|pause|cancel)",
    "battery_optimization": rb"(?:isIgnoringBatteryOptimizations|ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)[^\x00]{0,200}(?:check|if)",
    "sampling_rate_limit": rb"(?:SensorManager|registerListener)[^\x00]{0,200}(?:SENSOR_DELAY_NORMAL|minDelay|rateLimit)",
}


@tool("detect_thermal_battery_sidechannel", args_schema=DetectThermalInput)
@standardize_tool_output
def detect_thermal_battery_sidechannel(apk_path: str) -> Dict[str, Any]:
    """Detect thermal and battery side-channel attack patterns. Finds thermal
    status polling for activity inference, battery discharge rate monitoring,
    CPU frequency profiling, power consumption during crypto operations,
    thermal-timing correlation, and /proc filesystem fingerprinting.

    Maps to CWE-203 (Observable Discrepancy), CWE-200 (Info Exposure),
    CWE-208 (Observable Timing Discrepancy).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    lib_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name.endswith(".so"):
                    lib_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = dex_data + lib_data

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in THERMAL_VULN_PATTERNS.items():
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
    for name, pattern in THERMAL_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_throttle_response = any(s["pattern"] == "thermal_throttle_response" for s in safe_patterns)
    has_rate_limit = any(s["pattern"] == "sampling_rate_limit" for s in safe_patterns)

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
        "tool": "detect_thermal_battery_sidechannel",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_throttle_response": has_throttle_response,
        "has_rate_limit": has_rate_limit,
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

    if any(v["vulnerability"] == "thermal_service_polling" for v in vulnerabilities):
        result["remediation"].append(
            "Only register thermal listeners for legitimate throttling; avoid continuous polling"
        )
    if any(v["vulnerability"] == "power_profile_crypto" for v in vulnerabilities):
        result["remediation"].append(
            "Use constant-time cryptographic implementations; avoid power-dependent branches in crypto code"
        )
    if any(v["vulnerability"] == "cpu_freq_profiling" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid reading /sys/devices/system/cpu; use WorkManager for load-aware scheduling instead"
        )
    if any(v["vulnerability"] == "proc_stat_fingerprint" for v in vulnerabilities):
        result["remediation"].append(
            "Do not read /proc/stat or /proc/meminfo; Android 10+ restricts access for privacy"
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
    ArtifactRegistry.register("detect_thermal_battery_sidechannel", result)
    return result
