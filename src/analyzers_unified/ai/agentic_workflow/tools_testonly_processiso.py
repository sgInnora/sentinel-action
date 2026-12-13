#!/usr/bin/env python3
"""
android:testOnly Flag Abuse & Process Isolation/SharedUserId Exploitation (iter30 C80)
======================================================================================

2 tools:
  - detect_testonly_flag_abuse: Find android:testOnly=true in
    production APKs, FLAG_TEST_ONLY bypass patterns, test-mode
    privilege escalation, and debug-only component exposure.
  - audit_process_isolation_shareduid: Detect sharedUserId
    cross-app data sharing, multi-process IPC vulnerabilities,
    missing isolatedProcess on sensitive services, and process
    boundary crossing attacks.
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
# android:testOnly Flag Abuse Patterns
# ──────────────────────────────────────────────────────────────

TESTONLY_MANIFEST_PATTERNS = {
    "testonly_flag": {
        "pattern": rb"android:testOnly\s*=\s*[\"']?true",
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "android:testOnly=true in manifest (app can be installed via adb with elevated privileges)",
    },
    "debuggable_flag": {
        "pattern": rb"android:debuggable\s*=\s*[\"']?true",
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "android:debuggable=true in manifest (JDWP debugging enabled, runtime code injection possible)",
    },
}

TESTONLY_DEX_PATTERNS = {
    "flag_test_only_check": {
        "pattern": rb"FLAG_TEST_ONLY[^\x00]{0,300}(?:ApplicationInfo|PackageInfo|getApplicationInfo|getPackageInfo)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "FLAG_TEST_ONLY check in code (app queries test-only status for conditional behavior)",
    },
    "test_instrumentation_class": {
        "pattern": rb"(?:Instrumentation|ActivityThread)[^\x00]{0,300}(?:newApplication|callApplicationOnCreate|mInstrumentation)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Instrumentation/ActivityThread manipulation (test-mode application lifecycle hook)",
    },
    "adb_install_bypass": {
        "pattern": rb"(?:pm install|PackageInstaller|installPackage)[^\x00]{0,300}(?:-t|INSTALL_ALLOW_TEST|testOnly|FLAG_TEST)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Test package installation bypass (pm install -t for testOnly APK sideloading)",
    },
    "debug_component_export": {
        "pattern": rb"(?:android:exported.*true|intent-filter)[^\x00]{0,300}(?:debug|test|mock|fake|staging)[^\x00]{0,200}(?:Activity|Service|Provider|Receiver)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "Debug/test component exported (test-only activities or services accessible in production)",
    },
    "backup_agent_test": {
        "pattern": rb"(?:BackupAgent|BackupAgentHelper)[^\x00]{0,300}(?:testOnly|debug|allowBackup.*true|fullBackupContent)",
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "BackupAgent in test-mode app (combined with testOnly enables full data extraction)",
    },
}

TESTONLY_SAFE_PATTERNS = {
    "release_build_check": rb"(?:BuildConfig\.DEBUG|isDebuggable)[^\x00]{0,200}(?:false|==\s*false|!\s*isDebuggable)",
    "test_strip_proguard": rb"(?:proguard|R8|shrink)[^\x00]{0,200}(?:test|debug|mock|staging)[^\x00]{0,100}(?:remove|strip|exclude)",
    "signing_v2_v3": rb"(?:APK Signature Scheme v[23]|SigningInfo|hasMultipleSigners|getSigningCertificateHistory)",
}


class DetectTestOnlyInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditProcessIsoInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_testonly_flag_abuse", args_schema=DetectTestOnlyInput)
@standardize_tool_output
def detect_testonly_flag_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect android:testOnly flag abuse and test-mode privilege escalation.
    Finds testOnly=true in production manifests, FLAG_TEST_ONLY bypass,
    Instrumentation lifecycle hooks, debug/test component exports, and
    backup agent exploitation in test-mode apps.

    Maps to CWE-489 (Active Debug Code), CWE-269 (Privilege Management),
    CWE-284 (Access Control), CWE-312 (Cleartext Storage).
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
    for name, info in TESTONLY_MANIFEST_PATTERNS.items():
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
    for name, info in TESTONLY_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in TESTONLY_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_release_check = any(s["pattern"] == "release_build_check" for s in safe_patterns)
    has_signing_v2v3 = any(s["pattern"] == "signing_v2_v3" for s in safe_patterns)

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
        "tool": "detect_testonly_flag_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_release_check": has_release_check,
        "has_signing_v2v3": has_signing_v2v3,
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

    if any(f["pattern"] == "testonly_flag" for f in manifest_findings):
        result["remediation"].append(
            "Remove android:testOnly=true from release builds; use build variants to separate test and production manifests"
        )
    if any(f["pattern"] == "debuggable_flag" for f in manifest_findings):
        result["remediation"].append(
            "Never ship android:debuggable=true in release APK; ensure release buildType sets debuggable false"
        )
    if any(f["pattern"] == "debug_component_export" for f in dex_findings):
        result["remediation"].append(
            "Remove or unexport debug/test activities and services from release builds; use manifest placeholders"
        )
    if any(f["pattern"] == "adb_install_bypass" for f in dex_findings):
        result["remediation"].append(
            "Never rely on testOnly flag for security; validate package signatures independently"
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
    ArtifactRegistry.register("detect_testonly_flag_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# Process Isolation / SharedUserId Patterns
# ──────────────────────────────────────────────────────────────

PROCESS_MANIFEST_PATTERNS = {
    "shared_user_id": {
        "pattern": rb"android:sharedUserId\s*=\s*[\"'][^\"']+[\"']",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "sharedUserId declared (cross-app data sharing within same signing certificate group)",
    },
    "multi_process_component": {
        "pattern": rb"android:process\s*=\s*[\"']:(?!main)[^\"']+[\"']",
        "severity": "medium",
        "cwe": "CWE-927",
        "description": "Multi-process component with custom process name (IPC boundary between app processes)",
    },
}

PROCESS_DEX_PATTERNS = {
    "cross_process_content": {
        "pattern": rb"(?:ContentResolver|ContentProvider)[^\x00]{0,300}(?:call|query|insert|update|delete)[^\x00]{0,200}(?:authority|content://)",
        "severity": "medium",
        "cwe": "CWE-927",
        "description": "Cross-process ContentProvider access (data exchange across process boundaries)",
    },
    "binder_transact_raw": {
        "pattern": rb"(?:IBinder|Binder|Parcel)[^\x00]{0,300}(?:transact|onTransact|writeInterfaceToken|readException)[^\x00]{0,200}(?:TRANSACTION|FIRST_CALL)",
        "severity": "high",
        "cwe": "CWE-20",
        "description": "Raw Binder transaction (low-level IPC without AIDL safety, prone to deserialization attacks)",
    },
    "messenger_handler_ipc": {
        "pattern": rb"(?:Messenger|Handler)[^\x00]{0,300}(?:send|handleMessage|replyTo|obtain)[^\x00]{0,200}(?:Bundle|getData|setData|what)",
        "severity": "medium",
        "cwe": "CWE-927",
        "description": "Messenger/Handler IPC (cross-process message passing with potential data leak)",
    },
    "process_shared_prefs": {
        "pattern": rb"(?:MODE_MULTI_PROCESS|MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE)[^\x00]{0,300}(?:getSharedPreferences|SharedPreferences)",
        "severity": "critical",
        "cwe": "CWE-732",
        "description": "World-readable/multi-process SharedPreferences (deprecated insecure access modes)",
    },
    "missing_isolated_process": {
        "pattern": rb"(?:Service|IntentService)[^\x00]{0,300}(?:onBind|onStartCommand)[^\x00]{0,200}(?:exec|Runtime|ProcessBuilder|native|JNI)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Service executing native code without isolatedProcess (missing sandbox boundary for risky operations)",
    },
}

PROCESS_SAFE_PATTERNS = {
    "isolated_process": rb"android:isolatedProcess\s*=\s*[\"']?true",
    "use_app_zygote": rb"android:useAppZygote\s*=\s*[\"']?true",
    "signature_permission": rb"android:protectionLevel\s*=\s*[\"']?signature",
}


@tool("audit_process_isolation_shareduid", args_schema=AuditProcessIsoInput)
@standardize_tool_output
def audit_process_isolation_shareduid(apk_path: str) -> Dict[str, Any]:
    """Audit process isolation and sharedUserId exploitation patterns. Detects
    cross-app data sharing via sharedUserId, multi-process IPC vulnerabilities,
    raw Binder transactions, deprecated MODE_WORLD_READABLE preferences, and
    services executing native code without isolatedProcess sandbox.

    Maps to CWE-284 (Access Control), CWE-927 (Implicit Intent),
    CWE-20 (Input Validation), CWE-732 (Incorrect Permission), CWE-269 (Privilege).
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
    for name, info in PROCESS_MANIFEST_PATTERNS.items():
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
    for name, info in PROCESS_DEX_PATTERNS.items():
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
    for name, pattern in PROCESS_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_isolated_process = any(s["pattern"] == "isolated_process" for s in safe_patterns)
    has_signature_perm = any(s["pattern"] == "signature_permission" for s in safe_patterns)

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
        "tool": "audit_process_isolation_shareduid",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_isolated_process": has_isolated_process,
        "has_signature_perm": has_signature_perm,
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

    if any(f["pattern"] == "shared_user_id" for f in manifest_findings):
        result["remediation"].append(
            "Avoid sharedUserId (deprecated in API 29+); use ContentProvider with signature-level permission for cross-app data sharing"
        )
    if any(f["pattern"] == "process_shared_prefs" for f in dex_findings):
        result["remediation"].append(
            "Never use MODE_WORLD_READABLE/WRITEABLE; use MODE_PRIVATE with ContentProvider for cross-process access"
        )
    if any(f["pattern"] == "binder_transact_raw" for f in dex_findings):
        result["remediation"].append(
            "Use AIDL-generated stubs instead of raw Binder.transact(); validate all Parcel data before deserialization"
        )
    if any(f["pattern"] == "missing_isolated_process" for f in dex_findings):
        result["remediation"].append(
            "Set android:isolatedProcess=true for services that execute native or untrusted code"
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
    ArtifactRegistry.register("audit_process_isolation_shareduid", result)
    return result
