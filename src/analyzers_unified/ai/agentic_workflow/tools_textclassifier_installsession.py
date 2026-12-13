#!/usr/bin/env python3
"""
TextClassifier Abuse & PackageInstaller Session Hijacking (iter30 C73)
=======================================================================

2 tools:
  - detect_text_classifier_abuse: Find TextClassification callback
    hijacking, classified text persistence, ML model enumeration,
    and cross-app text selection interception.
  - audit_install_session_hijacking: Detect advanced PackageInstaller
    session attacks including concurrent session hijacking, staged
    APK replacement, overlay during install confirmation, and session
    persistence reuse.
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
# TextClassifier / Smart Text Selection Patterns
# ──────────────────────────────────────────────────────────────

TEXT_CLASSIFIER_VULN_PATTERNS = {
    "text_classify_intercept": {
        "pattern": rb"TextClassificationManager[^\x00]{0,300}(?:createTextClassificationSession|classifyText|suggestSelection)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "TextClassification session interception (classified text extraction without permission)",
    },
    "text_selection_callback": {
        "pattern": rb"(?:TextClassifier|SmartSelection)[^\x00]{0,300}(?:onTextClassified|OnTextClassificationListener|classifyText)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Smart text selection callback registration (silent classified text harvesting)",
    },
    "classified_text_persist": {
        "pattern": rb"(?:TextClassification|TextLinks)[^\x00]{0,300}(?:getConfidenceScore|getEntity|getActions)[^\x00]{0,200}(?:put|insert|write|SharedPreferences|ContentValues)",
        "severity": "high",
        "cwe": "CWE-922",
        "description": "Classified text persistence to storage (extracted PII/credential caching)",
    },
    "text_model_extraction": {
        "pattern": rb"(?:TextClassifier|TextClassificationConstants)[^\x00]{0,300}(?:getModelFileManager|MODEL_FILE|loadModel|getModelDir)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "TextClassifier ML model extraction (offline sensitive data prediction capability)",
    },
    "conversation_actions_abuse": {
        "pattern": rb"(?:ConversationActions|ConversationAction)[^\x00]{0,300}(?:suggestConversationActions|getAction|getTextReply)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": "ConversationActions API abuse (message content analysis without user awareness)",
    },
}

TEXT_CLASSIFIER_SAFE_PATTERNS = {
    "text_classifier_permission": rb"(?:checkSelfPermission|requestPermissions)[^\x00]{0,200}(?:MANAGE_TEXT_CLASSIFIERS|TEXT_CLASSIFICATION)",
    "text_redaction": rb"(?:TextClassification|classifyText)[^\x00]{0,200}(?:redact|mask|anonymize|strip)",
    "text_classifier_system_only": rb"(?:TextClassifierService|SystemTextClassifier)[^\x00]{0,200}(?:@SystemApi|isSystemApp)",
}


class DetectTextClassifierInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditInstallSessionInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_text_classifier_abuse", args_schema=DetectTextClassifierInput)
@standardize_tool_output
def detect_text_classifier_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect TextClassifier and smart text selection abuse. Finds
    TextClassification session interception, classified text persistence,
    ML model extraction, ConversationActions abuse, and cross-app text
    selection harvesting.

    Maps to CWE-200 (Info Exposure), CWE-922 (Insecure Storage),
    CWE-359 (Privacy Violation).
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
    for name, info in TEXT_CLASSIFIER_VULN_PATTERNS.items():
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
    for name, pattern in TEXT_CLASSIFIER_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_permission_check = any(s["pattern"] == "text_classifier_permission" for s in safe_patterns)
    has_text_redaction = any(s["pattern"] == "text_redaction" for s in safe_patterns)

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
        "tool": "detect_text_classifier_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_permission_check": has_permission_check,
        "has_text_redaction": has_text_redaction,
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

    if any(v["vulnerability"] == "text_classify_intercept" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid using TextClassificationManager on sensitive text; redact PII before classification"
        )
    if any(v["vulnerability"] == "classified_text_persist" for v in vulnerabilities):
        result["remediation"].append(
            "Never persist classified text results; process in-memory only and clear after use"
        )
    if any(v["vulnerability"] == "conversation_actions_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Show user indicator when analyzing conversation content; obtain explicit consent"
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
    ArtifactRegistry.register("detect_text_classifier_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# PackageInstaller Session Hijacking (Advanced) Patterns
# ──────────────────────────────────────────────────────────────

INSTALL_SESSION_MANIFEST_PATTERNS = {
    "install_packages_permission": {
        "pattern": rb"android\.permission\.(?:INSTALL_PACKAGES|REQUEST_INSTALL_PACKAGES)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Package install permission requested (app installation capability)",
    },
    "install_referrer_receiver": {
        "pattern": rb"com\.android\.vending\.INSTALL_REFERRER|InstallReferrerReceiver",
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Install referrer receiver (install attribution tracking)",
    },
}

INSTALL_SESSION_DEX_PATTERNS = {
    "concurrent_session_hijack": {
        "pattern": rb"(?:PackageInstaller|registerSessionCallback)[^\x00]{0,300}(?:getAllSessions|getSessionInfo|openSession)[^\x00]{0,200}(?:SessionCallback|onCreated|onFinished)",
        "severity": "critical",
        "cwe": "CWE-362",
        "description": "Concurrent session monitoring and hijacking (intercept other apps' install sessions)",
    },
    "staged_apk_replace": {
        "pattern": rb"(?:openWrite|openSession)[^\x00]{0,300}(?:PackageInstaller\.Session)[^\x00]{0,200}(?:write|fsync|commit)",
        "severity": "critical",
        "cwe": "CWE-345",
        "description": "Staged APK write and commit (replace legitimate APK during staged install)",
    },
    "install_overlay_abuse": {
        "pattern": rb"(?:SYSTEM_ALERT_WINDOW|TYPE_APPLICATION_OVERLAY)[^\x00]{0,300}(?:PackageInstaller|installPackage|createSession)",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "System overlay during install confirmation (trick user into approving malicious install)",
    },
    "session_reuse_persist": {
        "pattern": rb"(?:getActiveStagedSession|getStagedSessions|abandonSession)[^\x00]{0,200}(?:openSession|commit|PackageInstaller)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Install session reuse/persistence (reactivate completed sessions for re-installation)",
    },
    "silent_install_bypass": {
        "pattern": rb"(?:PackageInstaller|installPackage)[^\x00]{0,300}(?:setInstallReason|INSTALL_REASON_DEVICE_SETUP|INSTALL_REASON_POLICY)[^\x00]{0,200}(?:commit|setOriginatingUri)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "Silent install via privileged reason flags (bypass user confirmation dialog)",
    },
}

INSTALL_SESSION_SAFE_PATTERNS = {
    "install_source_verify": rb"(?:getInstallSourceInfo|getInstallingPackageName|initiatingPackageName)[^\x00]{0,200}(?:verify|check|equals)",
    "apk_signature_verify": rb"(?:PackageManager|getPackageInfo)[^\x00]{0,200}(?:GET_SIGNATURES|GET_SIGNING_CERTIFICATES|checkSignatures)",
    "install_confirm_ui": rb"(?:ACTION_INSTALL_PACKAGE|canRequestPackageInstalls|REQUEST_INSTALL_PACKAGES)[^\x00]{0,200}(?:startActivity|Intent)",
}


@tool("audit_install_session_hijacking", args_schema=AuditInstallSessionInput)
@standardize_tool_output
def audit_install_session_hijacking(apk_path: str) -> Dict[str, Any]:
    """Audit advanced PackageInstaller session hijacking patterns. Detects
    concurrent session monitoring, staged APK replacement, system overlay
    during install confirmation, session persistence reuse, and silent
    install via privileged reason flags.

    Maps to CWE-362 (Race Condition), CWE-345 (Insufficient Verification),
    CWE-1021 (Improper Restriction of Rendered UI), CWE-269 (Privilege),
    CWE-284 (Access Control).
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
    for name, info in INSTALL_SESSION_MANIFEST_PATTERNS.items():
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
    for name, info in INSTALL_SESSION_DEX_PATTERNS.items():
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
    for name, pattern in INSTALL_SESSION_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_source_verify = any(s["pattern"] == "install_source_verify" for s in safe_patterns)
    has_signature_verify = any(s["pattern"] == "apk_signature_verify" for s in safe_patterns)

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
        "tool": "audit_install_session_hijacking",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_source_verify": has_source_verify,
        "has_signature_verify": has_signature_verify,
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

    if any(f["pattern"] == "concurrent_session_hijack" for f in dex_findings):
        result["remediation"].append(
            "Verify session ownership before accessing; never enumerate other apps' install sessions"
        )
    if any(f["pattern"] == "staged_apk_replace" for f in dex_findings):
        result["remediation"].append(
            "Verify APK integrity after staging; use checksum validation before commit"
        )
    if any(f["pattern"] == "install_overlay_abuse" for f in dex_findings):
        result["remediation"].append(
            "Never show overlays during install confirmation; Android 12+ blocks tapjacking on install"
        )
    if any(f["pattern"] == "silent_install_bypass" for f in dex_findings):
        result["remediation"].append(
            "Never use privileged install reason flags; always show user confirmation dialog"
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
    ArtifactRegistry.register("audit_install_session_hijacking", result)
    return result
