#!/usr/bin/env python3
"""
Camera/Microphone Privacy & Build Config Security (iter30 C62)
===============================================================

2 tools:
  - audit_camera_microphone_privacy: Detect covert camera/microphone access,
    background recording without notification, permission bypass patterns,
    and audio capture in non-UI contexts.
  - audit_build_config_security: Find secrets in BuildConfig, unsafe Gradle
    task execution, debug flags in release, and custom Lint rule bypasses.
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
# Camera / Microphone Privacy Patterns
# ──────────────────────────────────────────────────────────────

CAMERA_MIC_MANIFEST_PATTERNS = {
    "camera_permission": {
        "pattern": rb"android\.permission\.CAMERA",
        "severity": "medium",
        "cwe": "CWE-250",
        "description": "CAMERA permission requested (verify legitimate usage context)",
    },
    "record_audio_permission": {
        "pattern": rb"android\.permission\.RECORD_AUDIO",
        "severity": "medium",
        "cwe": "CWE-250",
        "description": "RECORD_AUDIO permission requested (verify legitimate usage context)",
    },
    "foreground_camera_service": {
        "pattern": rb"foregroundServiceType\s*=\s*\"camera\"",
        "severity": "high",
        "cwe": "CWE-276",
        "description": "Foreground service with camera type (background camera access)",
    },
    "foreground_microphone_service": {
        "pattern": rb"foregroundServiceType\s*=\s*\"microphone\"",
        "severity": "high",
        "cwe": "CWE-276",
        "description": "Foreground service with microphone type (background audio recording)",
    },
}

CAMERA_MIC_DEX_PATTERNS = {
    "camera_in_service": {
        "pattern": rb"(?:Service|BroadcastReceiver)[^\x00]{0,500}(?:Camera\.open|CameraManager\.openCamera|camera2)",
        "severity": "critical",
        "cwe": "CWE-276",
        "description": "Camera opened in Service/Receiver (covert capture without UI)",
    },
    "audio_record_background": {
        "pattern": rb"(?:AudioRecord|MediaRecorder)[^\x00]{0,300}(?:startRecording|start\(\))[^\x00]{0,300}(?:Service|Background|Thread)",
        "severity": "critical",
        "cwe": "CWE-276",
        "description": "Audio recording started in background context (covert listening)",
    },
    "silent_capture": {
        "pattern": rb"(?:takePicture|captureStillImage|ImageCapture)[^\x00]{0,300}(?!.*notification|indicator|preview)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Image capture without visible preview/notification (silent capture)",
    },
    "camera_no_permission_check": {
        "pattern": rb"(?:Camera\.open|openCamera)[^\x00]{0,500}(?!.*checkSelfPermission|checkPermission|requestPermission)",
        "severity": "high",
        "cwe": "CWE-862",
        "description": "Camera opened without runtime permission check",
    },
    "audio_accessibility_abuse": {
        "pattern": rb"AccessibilityService[^\x00]{0,500}(?:AudioRecord|MediaRecorder|RECORD_AUDIO)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "Audio recording in AccessibilityService (covert surveillance)",
    },
}

CAMERA_MIC_SAFE_PATTERNS = {
    "permission_check": rb"checkSelfPermission\([^\)]*(?:CAMERA|RECORD_AUDIO)",
    "camera_indicator": rb"(?:CameraIndicator|recording_indicator|camera_in_use|mic_in_use)",
    "user_consent_dialog": rb"(?:requestPermissions|shouldShowRequestPermissionRationale)[^\x00]{0,200}(?:CAMERA|RECORD_AUDIO)",
}


class AuditCameraMicInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditBuildConfigInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_camera_microphone_privacy", args_schema=AuditCameraMicInput)
@standardize_tool_output
def audit_camera_microphone_privacy(apk_path: str) -> Dict[str, Any]:
    """Audit camera and microphone privacy abuse. Detects covert camera access
    in services, background audio recording, silent image capture without
    preview, missing permission checks, and AccessibilityService audio abuse.

    Maps to CWE-250 (Unnecessary Privileges), CWE-276 (Incorrect Permissions),
    CWE-200 (Information Exposure), CWE-862 (Missing Authorization).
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
    for name, info in CAMERA_MIC_MANIFEST_PATTERNS.items():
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
    for name, info in CAMERA_MIC_DEX_PATTERNS.items():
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
    for name, pattern in CAMERA_MIC_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_permission_check = any(s["pattern"] == "permission_check" for s in safe_patterns)
    has_indicator = any(s["pattern"] == "camera_indicator" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_camera_microphone_privacy",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_permission_check": has_permission_check,
        "has_recording_indicator": has_indicator,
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

    if any(f["pattern"] == "camera_in_service" for f in dex_findings):
        result["remediation"].append(
            "Only access camera from Activity with visible preview; show persistent notification for background use"
        )
    if any(f["pattern"] == "audio_record_background" for f in dex_findings):
        result["remediation"].append(
            "Show persistent notification during audio recording; use foregroundServiceType=microphone"
        )
    if not has_permission_check and any(
        f["pattern"] in ("camera_permission", "record_audio_permission") for f in manifest_findings
    ):
        result["remediation"].append(
            "Always check runtime permissions before accessing camera/microphone (API 23+)"
        )
    if any(f["pattern"] == "audio_accessibility_abuse" for f in dex_findings):
        result["remediation"].append(
            "Never use AccessibilityService for audio recording; this violates Google Play policies"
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
    ArtifactRegistry.register("audit_camera_microphone_privacy", result)
    return result


# ──────────────────────────────────────────────────────────────
# Build Config Security Patterns
# ──────────────────────────────────────────────────────────────

BUILD_CONFIG_VULN_PATTERNS = {
    "buildconfig_secret": {
        "pattern": rb"BuildConfig\.[A-Z_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE)",
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "Secret/credential exposed via BuildConfig field (compiled into APK)",
    },
    "debug_build_release": {
        "pattern": rb"BuildConfig\.DEBUG[^\x00]{0,100}(?:true|isDebug)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "Debug mode check in release code (may expose debug functionality)",
    },
    "buildconfig_url_endpoint": {
        "pattern": rb"BuildConfig\.[A-Z_]*(?:URL|ENDPOINT|HOST|BASE_URL)[^\x00]{0,200}(?:http://|staging|dev\.|test\.)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Development/staging URL in BuildConfig (exposed in release APK)",
    },
    "custom_lint_suppress": {
        "pattern": rb"@SuppressLint\([^\)]*(?:All|NewApi|TrustAllX509TrustManager|CustomSecurityCheck)\)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "Broad SuppressLint annotation disabling security checks",
    },
    "gradle_exec_task": {
        "pattern": rb"(?:exec\s*\{|commandLine|ProcessBuilder)[^\x00]{0,300}(?:gradle|build)",
        "severity": "medium",
        "cwe": "CWE-94",
        "description": "Dynamic command execution in build context (code injection risk)",
    },
}

BUILD_CONFIG_SAFE_PATTERNS = {
    "proguard_buildconfig": rb"BuildConfig\s+(?:is|has)[^\x00]{0,100}(?:obfuscate|minif)",
    "release_signing": rb"signingConfig\s+signingConfigs\.release|V2SigningEnabled",
    "lint_check_enabled": rb"lintOptions[^\x00]{0,200}(?:abortOnError\s*true|checkAllWarnings\s*true)",
}


@tool("audit_build_config_security", args_schema=AuditBuildConfigInput)
@standardize_tool_output
def audit_build_config_security(apk_path: str) -> Dict[str, Any]:
    """Audit build configuration security. Detects secrets in BuildConfig
    fields, debug mode in release, staging URLs, broad SuppressLint
    annotations, and dynamic command execution in build context.

    Maps to CWE-798 (Hardcoded Credentials), CWE-489 (Active Debug Code),
    CWE-200 (Info Exposure), CWE-693 (Protection Mechanism Failure).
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
    for name, info in BUILD_CONFIG_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in BUILD_CONFIG_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_release_signing = any(s["pattern"] == "release_signing" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_build_config_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_release_signing": has_release_signing,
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

    if any(v["vulnerability"] == "buildconfig_secret" for v in vulnerabilities):
        result["remediation"].append(
            "Move secrets out of BuildConfig; use local.properties (gitignored) or server-side configuration"
        )
    if any(v["vulnerability"] == "buildconfig_url_endpoint" for v in vulnerabilities):
        result["remediation"].append(
            "Use build flavors to separate dev/staging/production URLs; never include dev URLs in release"
        )
    if any(v["vulnerability"] == "custom_lint_suppress" for v in vulnerabilities):
        result["remediation"].append(
            'Avoid @SuppressLint("All"); suppress specific lint IDs only with documented justification'
        )
    if any(v["vulnerability"] == "debug_build_release" for v in vulnerabilities):
        result["remediation"].append(
            "Strip debug code paths using ProGuard/R8; never ship debug-conditional code in production"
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
    ArtifactRegistry.register("audit_build_config_security", result)
    return result
