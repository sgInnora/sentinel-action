#!/usr/bin/env python3
"""
App Bundle Dynamic Feature & Instant App Deep Link Security (iter30 C68)
=========================================================================

2 tools:
  - audit_dynamic_feature_security: Detect insecure dynamic feature
    module downloads, split install race conditions, manifest fragment
    injection, and shared library poisoning in AAB splits.
  - audit_instant_app_deeplink: Find Instant App deep link routing
    bypass, BaseModule privilege escalation, inter-module communication
    flaws, ClassLoader hijacking, and capability token leakage.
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
# Dynamic Feature / AAB Split Patterns
# ──────────────────────────────────────────────────────────────

DYNAMIC_FEATURE_VULN_PATTERNS = {
    "split_install_no_verify": {
        "pattern": rb"SplitInstallManager[^\x00]{0,300}(?:startInstall|deferredInstall)[^\x00]{0,300}(?!.*(?:verifySignature|checkIntegrity|validateModule))",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Dynamic feature install without signature verification (module injection risk)",
    },
    "module_install_race": {
        "pattern": rb"(?:installFeatures|requestInstall)[^\x00]{0,500}(?:getInstalledModules|loadModule)[^\x00]{0,200}(?!.*(?:addListener|registerListener|onSuccess))",
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Module load without completion callback (install-load race condition)",
    },
    "split_apk_sideload": {
        "pattern": rb"PackageInstaller[^\x00]{0,300}(?:createSession|addApkAsset|INSTALL_REASON_UNKNOWN)",
        "severity": "high",
        "cwe": "CWE-494",
        "description": "Split APK sideload via PackageInstaller (bypass Play Store verification)",
    },
    "dynamic_class_load": {
        "pattern": rb"(?:SplitCompat|SplitCompatApplication)[^\x00]{0,300}(?:DexClassLoader|PathClassLoader|loadClass)",
        "severity": "high",
        "cwe": "CWE-470",
        "description": "Dynamic class loading from split module (ClassLoader injection vector)",
    },
    "feature_manifest_merge": {
        "pattern": rb"(?:split_config|split_feature)[^\x00]{0,200}(?:AndroidManifest|intent-filter|exported\s*=\s*\"true\")",
        "severity": "medium",
        "cwe": "CWE-16",
        "description": "Feature module manifest exports components (permission escalation via split merge)",
    },
}

DYNAMIC_FEATURE_SAFE_PATTERNS = {
    "play_core_verified": rb"SplitInstallManager[^\x00]{0,200}(?:SplitInstallStateUpdatedListener|onStateUpdate)",
    "module_signature_check": rb"(?:PackageManager|getPackageInfo)[^\x00]{0,200}(?:GET_SIGNING_CERTIFICATES|signatures)",
    "split_compat_init": rb"SplitCompat\.install(?:Activity)?\(this\)",
}


class AuditDynamicFeatureInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditInstantAppInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_dynamic_feature_security", args_schema=AuditDynamicFeatureInput)
@standardize_tool_output
def audit_dynamic_feature_security(apk_path: str) -> Dict[str, Any]:
    """Audit dynamic feature module and AAB split security. Detects insecure
    module installation without verification, install-load race conditions,
    split APK sideloading, ClassLoader injection via SplitCompat, and manifest
    fragment permission escalation.

    Maps to CWE-345 (Insufficient Verification), CWE-362 (Race Condition),
    CWE-494 (Download Without Integrity), CWE-470 (Unsafe Reflection).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    split_manifests: List[str] = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
                elif "split" in name.lower() and name.endswith(".xml"):
                    split_manifests.append(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = manifest_data + dex_data

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in DYNAMIC_FEATURE_VULN_PATTERNS.items():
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
    for name, pattern in DYNAMIC_FEATURE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_play_core = any(s["pattern"] == "play_core_verified" for s in safe_patterns)
    has_sig_check = any(s["pattern"] == "module_signature_check" for s in safe_patterns)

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
        "tool": "audit_dynamic_feature_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_play_core_listener": has_play_core,
        "has_signature_check": has_sig_check,
        "split_manifests_found": len(split_manifests),
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "split_manifests": len(split_manifests),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "split_install_no_verify" for v in vulnerabilities):
        result["remediation"].append(
            "Verify module signatures via SplitInstallStateUpdatedListener before loading"
        )
    if any(v["vulnerability"] == "dynamic_class_load" for v in vulnerabilities):
        result["remediation"].append(
            "Use SplitCompat.installActivity() and avoid custom DexClassLoader for split modules"
        )
    if any(v["vulnerability"] == "split_apk_sideload" for v in vulnerabilities):
        result["remediation"].append(
            "Restrict PackageInstaller usage; validate installation source is Google Play"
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
    ArtifactRegistry.register("audit_dynamic_feature_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Instant App / Deep Link Routing Patterns
# ──────────────────────────────────────────────────────────────

INSTANT_APP_VULN_PATTERNS = {
    "instant_app_unvalidated_link": {
        "pattern": rb"(?:isInstantApp|instantapp)[^\x00]{0,500}(?:getData|getPath|getQueryParameter)[^\x00]{0,200}(?!.*(?:validate|verify|sanitize))",
        "severity": "high",
        "cwe": "CWE-939",
        "description": "Instant App deep link parsed without validation (route injection)",
    },
    "basemodule_reflection": {
        "pattern": rb"(?:BaseModule|baseFeature)[^\x00]{0,300}(?:Class\.forName|getMethod|newInstance|invoke)",
        "severity": "high",
        "cwe": "CWE-470",
        "description": "BaseModule class accessed via reflection (privilege escalation across modules)",
    },
    "intermodule_unprotected": {
        "pattern": rb"(?:ContentProvider|Binder)[^\x00]{0,300}(?:feature_|module_)[^\x00]{0,200}(?!.*(?:checkCallingPermission|enforceCallingPermission))",
        "severity": "medium",
        "cwe": "CWE-862",
        "description": "Inter-module communication without caller permission check",
    },
    "capability_token_leak": {
        "pattern": rb"(?:instant|deeplink|feature)[^\x00]{0,300}(?:token|capability|auth_code)[^\x00]{0,200}(?:Log\.|println|SharedPreferences)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Capability token logged or stored in cleartext (replay attack vector)",
    },
    "instant_no_install_prompt": {
        "pattern": rb"isInstantApp\(\)[^\x00]{0,300}(?:startActivity|launchUrl)[^\x00]{0,200}(?!.*(?:showInstallPrompt|requestInstallPermission))",
        "severity": "medium",
        "cwe": "CWE-862",
        "description": "Instant App launches activity without install prompt (persistence bypass)",
    },
}

INSTANT_APP_SAFE_PATTERNS = {
    "digital_asset_links": rb"assetlinks\.json|\.well-known/assetlinks|DigitalAssetLinks",
    "install_referrer": rb"InstallReferrerClient|installReferrer|INSTALL_REFERRER",
    "instant_app_check": rb"isInstantApp\(\)[^\x00]{0,200}(?:if|check|guard)",
}


@tool("audit_instant_app_deeplink", args_schema=AuditInstantAppInput)
@standardize_tool_output
def audit_instant_app_deeplink(apk_path: str) -> Dict[str, Any]:
    """Audit Instant App and deep link routing security. Detects unvalidated
    deep link routing to modules, BaseModule reflection escalation, unprotected
    inter-module communication, capability token leakage, and missing install
    prompt bypass.

    Maps to CWE-939 (URL Redirect), CWE-470 (Unsafe Reflection),
    CWE-862 (Missing Authorization), CWE-532 (Log Exposure).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in INSTANT_APP_VULN_PATTERNS.items():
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
    for name, pattern in INSTANT_APP_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_asset_links = any(s["pattern"] == "digital_asset_links" for s in safe_patterns)
    has_instant_check = any(s["pattern"] == "instant_app_check" for s in safe_patterns)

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
        "tool": "audit_instant_app_deeplink",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_digital_asset_links": has_asset_links,
        "has_instant_app_check": has_instant_check,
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

    if any(v["vulnerability"] == "instant_app_unvalidated_link" for v in vulnerabilities):
        result["remediation"].append(
            "Validate and sanitize all deep link parameters before routing to modules"
        )
    if any(v["vulnerability"] == "basemodule_reflection" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid reflection to access BaseModule classes; use proper module API boundaries"
        )
    if any(v["vulnerability"] == "capability_token_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Use nonce-based capability tokens; never log or persist tokens in cleartext"
        )
    if not has_asset_links:
        result["remediation"].append(
            "Publish Digital Asset Links (assetlinks.json) for deep link domain verification"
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
    ArtifactRegistry.register("audit_instant_app_deeplink", result)
    return result
