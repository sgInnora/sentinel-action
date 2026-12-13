#!/usr/bin/env python3
"""
Supply Chain SDK Audit & Logging Security (iter30 C102)
=======================================================

2 tools:
  - audit_supply_chain_sdk: Detect outdated/vulnerable dependencies,
    untrusted Maven/Gradle repositories, dependency confusion risks,
    unverified third-party SDKs, and typosquatting package names.
  - audit_logging_security: Detect sensitive data in logs (passwords,
    tokens, PII), logcat exposure in production, verbose logging levels,
    unmasked credit card/phone numbers, and debug log endpoints.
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
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_ENDPOINT_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_ENDPOINT_DISCOVERY = False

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
# Supply Chain SDK Patterns
# ──────────────────────────────────────────────────────────────

SUPPLY_CHAIN_DEX_PATTERNS = {
    "outdated_vulnerable_lib": {
        "pattern": rb"(?:okhttp/3\.[0-9]\.|retrofit/1\.|gson/2\.[0-7]\.|jackson-databind/2\.[0-8]\.|commons-collections/3\.|log4j/1\.|fastjson/1\.2\.[0-6]|apache-http-legacy|httpclient-4\.[0-3])[^\x00]{0,200}(?!upgrade|migrate|updated|latest|patched)",
        "severity": "high",
        "cwe": "CWE-1104",
        "description": "Outdated vulnerable library (known-vulnerable dependency version with public CVEs; update to latest patched version)",
    },
    "untrusted_repository": {
        "pattern": rb"(?:jcenter|bintray|jitpack|mavenLocal|flatDir|http://)[^\x00]{0,300}(?:repository|maven|dependencies|resolve|download)[^\x00]{0,200}(?!https://|mavenCentral|google\(\)|gradlePluginPortal)",
        "severity": "high",
        "cwe": "CWE-829",
        "description": "Untrusted repository (dependencies fetched from deprecated/insecure repos like JCenter/Bintray/HTTP; use mavenCentral with HTTPS)",
    },
    "dependency_confusion": {
        "pattern": rb"(?:implementation|compile|api|classpath)[^\x00]{0,200}(?:com\.internal\.|org\.private\.|local\.|dev\.|internal\.)[^\x00]{0,200}(?:mavenCentral|jcenter|maven\.google|repository)[^\x00]{0,200}(?!mavenLocal|flatDir|includeBuild)",
        "severity": "critical",
        "cwe": "CWE-427",
        "description": "Dependency confusion risk (internal package names resolved from public repos; attackers can publish malicious packages with same names)",
    },
    "unverified_sdk": {
        "pattern": rb"(?:\.aar|\.jar|libs/|flatDir)[^\x00]{0,300}(?:ad|analytics|tracking|push|share|social|payment)[^\x00]{0,200}(?!verify|checksum|sha256|signature|integrity|maven)",
        "severity": "high",
        "cwe": "CWE-494",
        "description": "Unverified third-party SDK (ad/analytics/payment SDK loaded from local libs without integrity verification)",
    },
    "typosquat_package": {
        "pattern": rb"(?:com\.squareup\.okhttp|com\.google\.android\.gms|com\.facebook\.android|com\.squareup\.retrofit)[^\x00]{0,100}(?:com\.squareup\.okhttp|com\.google\.android\.gms|com\.facebook\.android|com\.squareup\.retrofit)[^\x00]{0,200}(?:implementation|compile|api)",
        "severity": "medium",
        "cwe": "CWE-1104",
        "description": "Possible typosquatting duplicate (multiple similar package prefixes detected; verify all dependencies are legitimate)",
    },
}

SUPPLY_CHAIN_SAFE_PATTERNS = {
    "dependency_verification": rb"(?:dependencyVerification|verifyDependencies|checkDependencies|requireSignature|signatureVerification)[^\x00]{0,200}(?:enable|true|verify|check|enforce)",
    "dependency_locking": rb"(?:dependencyLocking|lockfile|gradle\.lockfile|dependency-locking|lockAllConfigurations)[^\x00]{0,200}(?:enable|activate|lock|resolve|persist)",
    "sbom_generation": rb"(?:cyclonedx|spdx|sbom|softwareBillOfMaterials|generateSbom|bom)[^\x00]{0,200}(?:generate|create|export|output|produce)",
}


class AuditSupplyChainInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditLoggingSecInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_supply_chain_sdk", args_schema=AuditSupplyChainInput)
@standardize_tool_output
def audit_supply_chain_sdk(apk_path: str) -> Dict[str, Any]:
    """Audit supply chain and SDK dependency security. Detects outdated
    vulnerable libraries, untrusted repositories, dependency confusion
    risks, unverified third-party SDKs, and typosquatting packages.

    Maps to CWE-1104 (Use of Unmaintained Third-Party Components),
    CWE-829 (Inclusion from Untrusted Source), CWE-427 (Uncontrolled
    Search Path), CWE-494 (Download Without Integrity Check).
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
    for name, info in SUPPLY_CHAIN_DEX_PATTERNS.items():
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
    for name, pattern in SUPPLY_CHAIN_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_dep_verification = any(s["pattern"] == "dependency_verification" for s in safe_patterns)
    has_dep_locking = any(s["pattern"] == "dependency_locking" for s in safe_patterns)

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
        "tool": "audit_supply_chain_sdk",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_dep_verification": has_dep_verification,
        "has_dep_locking": has_dep_locking,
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

    if any(v["vulnerability"] == "outdated_vulnerable_lib" for v in vulnerabilities):
        result["remediation"].append(
            "Update all dependencies to latest stable versions; use dependabot/renovate for automated updates; check NVD for known CVEs"
        )
    if any(v["vulnerability"] == "untrusted_repository" for v in vulnerabilities):
        result["remediation"].append(
            "Remove JCenter/Bintray/HTTP repos; use only mavenCentral() and google() with HTTPS; enable Gradle dependency verification"
        )
    if any(v["vulnerability"] == "dependency_confusion" for v in vulnerabilities):
        result["remediation"].append(
            "Use repository filtering to restrict internal package resolution to private repos; enable Gradle dependency locking"
        )
    if any(v["vulnerability"] == "unverified_sdk" for v in vulnerabilities):
        result["remediation"].append(
            "Verify SDK integrity with SHA-256 checksums; prefer Maven artifacts over local .aar/.jar files; audit SDK permissions"
        )
    if any(v["vulnerability"] == "typosquat_package" for v in vulnerabilities):
        result["remediation"].append(
            "Audit all dependencies against official package names; remove duplicate or similarly-named packages; use dependency verification"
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
    ArtifactRegistry.register("audit_supply_chain_sdk", result)
    return result


# ──────────────────────────────────────────────────────────────
# Logging Security Patterns
# ──────────────────────────────────────────────────────────────

LOGGING_DEX_PATTERNS = {
    "sensitive_data_in_logs": {
        "pattern": rb"(?:Log\.[dievw]|println|print|System\.out|System\.err|logger\.\w+)[^\x00]{0,300}(?:password|token|secret|apiKey|api_key|accessToken|refreshToken|sessionId|credential|bearer)[^\x00]{0,200}(?!mask|redact|sanitize|\*\*\*|REDACTED|hidden|obfuscate)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Sensitive data in log output (passwords/tokens/API keys logged in plaintext; extractable via logcat or crash reports)",
    },
    "logcat_production_exposure": {
        "pattern": rb"(?:Log\.d|Log\.v|Log\.i)[^\x00]{0,300}(?:BuildConfig\.DEBUG|isDebug|debugMode)[^\x00]{0,200}(?!if\s*\(!|if\s*\(false|if\s*\(BuildConfig\.DEBUG)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Logcat exposure in production (debug/verbose logs active in release builds; any app can read logcat on older Android versions)",
    },
    "verbose_logging_level": {
        "pattern": rb"(?:setLevel|setLogLevel|logLevel|LOG_LEVEL)[^\x00]{0,200}(?:VERBOSE|DEBUG|ALL|FINEST|TRACE|Level\.ALL)[^\x00]{0,200}(?!test|debug|staging|development|BuildConfig\.DEBUG)",
        "severity": "medium",
        "cwe": "CWE-532",
        "description": "Verbose logging level in production (VERBOSE/DEBUG/TRACE log level exposes internal state to any logcat reader)",
    },
    "unmasked_pii_logging": {
        "pattern": rb"(?:Log\.[dievw]|println|logger)[^\x00]{0,300}(?:email|phone|ssn|creditCard|cardNumber|accountNumber|address|dateOfBirth|socialSecurity)[^\x00]{0,200}(?!mask|redact|truncate|hash|obfuscate|anonymize|\*\*\*)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "Unmasked PII in logs (email/phone/SSN/credit card logged without masking; violates GDPR/CCPA data protection requirements)",
    },
    "debug_log_endpoint": {
        "pattern": rb"(?:/debug/|/log/|/trace/|/dump/|/diagnostic/)[^\x00]{0,300}(?:endpoint|route|api|servlet|controller|handler)[^\x00]{0,200}(?!auth|token|permission|role|admin|secure)",
        "severity": "high",
        "cwe": "CWE-215",
        "description": "Debug log endpoint exposed (debug/diagnostic endpoints accessible without authentication; leaks internal state and configuration)",
    },
}

LOGGING_SAFE_PATTERNS = {
    "log_redaction": rb"(?:redact|mask|sanitize|obfuscate|LogRedactor|SensitiveDataFilter|maskSensitive)[^\x00]{0,200}(?:password|token|key|secret|credential|pii|sensitive|data)",
    "proguard_log_strip": rb"(?:assumenosideeffects|proguard|r8)[^\x00]{0,300}(?:android\.util\.Log|Log\.\w+|println)[^\x00]{0,200}(?:remove|strip|void|return)",
    "timber_production": rb"(?:Timber\.plant|DebugTree|ReleaseTree|CrashReportingTree)[^\x00]{0,200}(?:release|production|!DEBUG|!isDebug|CrashReporting|Sentry|Crashlytics)",
}


@tool("audit_logging_security", args_schema=AuditLoggingSecInput)
@standardize_tool_output
def audit_logging_security(apk_path: str) -> Dict[str, Any]:
    """Audit logging security practices. Detects sensitive data in log
    output, logcat exposure in production, verbose logging levels,
    unmasked PII in logs, and debug log endpoints.

    Maps to CWE-532 (Insertion of Sensitive Information into Log File),
    CWE-359 (Privacy Violation), CWE-215 (Insertion of Sensitive
    Information into Debugging Code).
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
    for name, info in LOGGING_DEX_PATTERNS.items():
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
    for name, pattern in LOGGING_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_log_redaction = any(s["pattern"] == "log_redaction" for s in safe_patterns)
    has_proguard_strip = any(s["pattern"] == "proguard_log_strip" for s in safe_patterns)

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
        "tool": "audit_logging_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_log_redaction": has_log_redaction,
        "has_proguard_strip": has_proguard_strip,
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

    if any(v["vulnerability"] == "sensitive_data_in_logs" for v in vulnerabilities):
        result["remediation"].append(
            "Never log passwords, tokens, or API keys; use LogRedactor/SensitiveDataFilter to auto-mask sensitive fields before logging"
        )
    if any(v["vulnerability"] == "logcat_production_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Strip Log.d/Log.v calls in release builds using ProGuard/R8 assumenosideeffects; use Timber with ReleaseTree"
        )
    if any(v["vulnerability"] == "verbose_logging_level" for v in vulnerabilities):
        result["remediation"].append(
            "Set log level to WARN or ERROR in production; use BuildConfig.DEBUG to gate verbose logging"
        )
    if any(v["vulnerability"] == "unmasked_pii_logging" for v in vulnerabilities):
        result["remediation"].append(
            "Mask PII before logging: truncate emails, hash phone numbers, never log SSN/credit card; implement LogSanitizer utility"
        )
    if any(v["vulnerability"] == "debug_log_endpoint" for v in vulnerabilities):
        result["remediation"].append(
            "Remove or protect debug/diagnostic endpoints with authentication; disable in production builds; use feature flags"
        )

    # Backend integration (quality deepening)
    if _HAS_API_ENDPOINT_DISCOVERY:
        try:
            _be = ApiEndpointDiscovery()
            _br = _be.discover(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_logging_security", result)
    return result
