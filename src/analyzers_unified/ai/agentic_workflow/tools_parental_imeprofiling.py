#!/usr/bin/env python3
"""
Parental Restriction Bypass & IME Behavior Profiling (iter30 C69)
==================================================================

2 tools:
  - audit_parental_restriction_bypass: Detect RestrictionsManager evasion,
    parental control policy circumvention, profile switching exploits, and
    Family Link/Play family library bypasses.
  - audit_ime_behavior_profiling: Find keyboard typing pattern harvesting,
    keystroke biometric collection, dictionary extraction, autocorrect
    injection, and cross-app behavioral profiling via IME.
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
# Parental Restriction Bypass Patterns
# ──────────────────────────────────────────────────────────────

PARENTAL_MANIFEST_PATTERNS = {
    "query_all_packages": {
        "pattern": rb"QUERY_ALL_PACKAGES",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "QUERY_ALL_PACKAGES permission (enumerate installed apps to detect parental controls)",
    },
    "interact_across_profiles": {
        "pattern": rb"INTERACT_ACROSS_PROFILES|INTERACT_ACROSS_USERS",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Cross-profile interaction permission (bypass profile-specific restrictions)",
    },
}

PARENTAL_DEX_PATTERNS = {
    "restrictions_enumeration": {
        "pattern": rb"RestrictionsManager[^\x00]{0,300}(?:getApplicationRestrictions|getManifestRestrictions)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "RestrictionsManager policy enumeration (discover and bypass parental rules)",
    },
    "usage_stats_monitor": {
        "pattern": rb"UsageStatsManager[^\x00]{0,300}(?:queryUsageStats|queryAndAggregateUsageStats|queryEvents)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "UsageStats monitoring (track restricted app usage to circumvent time limits)",
    },
    "device_policy_query": {
        "pattern": rb"DevicePolicyManager[^\x00]{0,300}(?:getPermittedAccessibilityServices|getPermittedInputMethods|isApplicationHidden)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "DevicePolicy restriction query (identify which apps/services are restricted)",
    },
    "settings_secure_write": {
        "pattern": rb"Settings\.Secure[^\x00]{0,200}(?:putInt|putString|putFloat)[^\x00]{0,200}(?:parental|restricted|child|family)",
        "severity": "critical",
        "cwe": "CWE-284",
        "description": "Writing parental control settings directly (restriction bypass via Settings.Secure)",
    },
    "hidden_api_access": {
        "pattern": rb"(?:setHiddenApiExemptions|dalvik\.vm\.dex2oat)[^\x00]{0,200}(?:reflection|invoke)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Hidden API access to bypass restriction enforcement",
    },
}

PARENTAL_SAFE_PATTERNS = {
    "respects_restrictions": rb"RestrictionsManager[^\x00]{0,200}(?:hasRestrictionsProvider|getRestrictions\(\))[^\x00]{0,200}(?:if|enforce|block)",
    "family_link_check": rb"(?:FamilyLink|supervision|parentalControl)[^\x00]{0,200}(?:isSupervised|check|enforce)",
    "age_gate": rb"(?:ageGate|ageVerification|birthDate)[^\x00]{0,200}(?:verify|check|block)",
}


class AuditParentalInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditImeProfilingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_parental_restriction_bypass", args_schema=AuditParentalInput)
@standardize_tool_output
def audit_parental_restriction_bypass(apk_path: str) -> Dict[str, Any]:
    """Audit parental control and app restriction bypass. Detects
    RestrictionsManager policy enumeration, cross-profile restriction evasion,
    parental settings overwrite, UsageStats monitoring to bypass time limits,
    and hidden API exploitation.

    Maps to CWE-269 (Improper Privilege), CWE-200 (Info Exposure),
    CWE-284 (Access Control), CWE-862 (Missing Authorization).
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
    for name, info in PARENTAL_MANIFEST_PATTERNS.items():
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
    for name, info in PARENTAL_DEX_PATTERNS.items():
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
    for name, pattern in PARENTAL_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_restrictions_respect = any(s["pattern"] == "respects_restrictions" for s in safe_patterns)
    has_age_gate = any(s["pattern"] == "age_gate" for s in safe_patterns)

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
        "tool": "audit_parental_restriction_bypass",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_restrictions_respect": has_restrictions_respect,
        "has_age_gate": has_age_gate,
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

    if any(f["pattern"] == "restrictions_enumeration" for f in dex_findings):
        result["remediation"].append(
            "Respect RestrictionsManager policies; do not enumerate restrictions to find bypass paths"
        )
    if any(f["pattern"] == "settings_secure_write" for f in dex_findings):
        result["remediation"].append(
            "Never write to parental control Settings.Secure keys; use proper restriction APIs"
        )
    if not has_age_gate:
        result["remediation"].append(
            "Implement age verification gate for content restricted to specific age groups"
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
    ArtifactRegistry.register("audit_parental_restriction_bypass", result)
    return result


# ──────────────────────────────────────────────────────────────
# IME Behavior Profiling Patterns
# ──────────────────────────────────────────────────────────────

IME_PROFILING_VULN_PATTERNS = {
    "keystroke_timing": {
        "pattern": rb"(?:InputConnection|InputMethodService)[^\x00]{0,500}(?:System\.nanoTime|System\.currentTimeMillis|uptimeMillis)[^\x00]{0,200}(?:key|type|input)",
        "severity": "high",
        "cwe": "CWE-203",
        "description": "Keystroke timing measurement (biometric fingerprinting via typing rhythm)",
    },
    "dictionary_extraction": {
        "pattern": rb"(?:UserDictionary|user_dict|personal_dict|suggestion)[^\x00]{0,300}(?:query|getWord|getFrequency|ContentResolver)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "User dictionary extraction (personal vocabulary/habit profiling)",
    },
    "input_history_harvest": {
        "pattern": rb"InputConnection[^\x00]{0,300}(?:getTextBeforeCursor|getTextAfterCursor|getExtractedText)[^\x00]{0,200}(?:send|upload|store|log)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Input text buffer harvesting and exfiltration (plaintext credential theft)",
    },
    "autocorrect_inject": {
        "pattern": rb"(?:commitCorrection|setComposingText|commitText)[^\x00]{0,300}(?:http|url|link|redirect)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "Autocorrect text injection with URLs (phishing link insertion via keyboard)",
    },
    "cross_app_profiling": {
        "pattern": rb"(?:EditorInfo|InputBinding)[^\x00]{0,300}(?:packageName|callingUid|getPackageName)[^\x00]{0,200}(?:map|profile|track|store)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "Cross-app typing profiling via EditorInfo.packageName tracking",
    },
}

IME_PROFILING_SAFE_PATTERNS = {
    "password_field_respect": rb"(?:InputType|TYPE_TEXT_VARIATION_PASSWORD|TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)[^\x00]{0,200}(?:disable|skip|clearSuggestions)",
    "local_processing_only": rb"(?:onCreateInputMethodInterface|InputMethodService)[^\x00]{0,200}(?:processLocally|noNetwork|offline)",
    "data_retention_limit": rb"(?:dictionary|suggestion|history)[^\x00]{0,200}(?:clearAll|deleteOlderThan|retention|purge)",
}


@tool("audit_ime_behavior_profiling", args_schema=AuditImeProfilingInput)
@standardize_tool_output
def audit_ime_behavior_profiling(apk_path: str) -> Dict[str, Any]:
    """Audit IME/keyboard behavior profiling and keystroke biometrics. Detects
    typing rhythm timing collection, user dictionary extraction, input text
    buffer harvesting, autocorrect URL injection, and cross-app behavioral
    profiling via EditorInfo tracking.

    Maps to CWE-200 (Info Exposure), CWE-203 (Observable Discrepancy),
    CWE-94 (Code Injection), CWE-359 (Privacy Violation).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in IME_PROFILING_VULN_PATTERNS.items():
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
    for name, pattern in IME_PROFILING_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_password_respect = any(s["pattern"] == "password_field_respect" for s in safe_patterns)
    has_retention_limit = any(s["pattern"] == "data_retention_limit" for s in safe_patterns)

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
        "tool": "audit_ime_behavior_profiling",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_password_respect": has_password_respect,
        "has_retention_limit": has_retention_limit,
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

    if any(v["vulnerability"] == "keystroke_timing" for v in vulnerabilities):
        result["remediation"].append(
            "Do not collect keystroke timing data; disable biometric profiling in IME"
        )
    if any(v["vulnerability"] == "input_history_harvest" for v in vulnerabilities):
        result["remediation"].append(
            "Never exfiltrate input text buffer content; process suggestions locally only"
        )
    if any(v["vulnerability"] == "autocorrect_inject" for v in vulnerabilities):
        result["remediation"].append(
            "Sanitize autocorrect suggestions; never inject URLs or executable content"
        )
    if not has_password_respect:
        result["remediation"].append(
            "Disable suggestions and logging for password/sensitive input fields"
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
    ArtifactRegistry.register("audit_ime_behavior_profiling", result)
    return result
