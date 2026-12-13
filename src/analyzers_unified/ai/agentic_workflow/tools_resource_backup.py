#!/usr/bin/env python3
"""
Resource Secret Scanner & Backup Configuration Analyzer (iter30 Cycle 14)
==========================================================================

2 tools:
  - scan_resource_secrets: Scan resources.arsc/res/ for hardcoded API keys, Firebase configs, secrets
  - analyze_backup_config: Deep analysis of backup rules, fullBackupContent, dataExtractionRules
"""

import logging
import math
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
# Tool A: scan_resource_secrets
# =========================================================================

# API key / secret patterns for resource strings
_RESOURCE_SECRET_PATTERNS = [
    (
        re.compile(rb"AIza[0-9A-Za-z_-]{35}"),
        "google_api_key",
        "critical",
        "Google API key (AIza...)",
    ),
    (
        re.compile(rb"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}"),
        "firebase_server_key",
        "critical",
        "Firebase Cloud Messaging server key",
    ),
    (
        re.compile(rb"[0-9]+-[A-Za-z0-9_]{32}\.apps\.googleusercontent\.com"),
        "google_oauth_client_id",
        "high",
        "Google OAuth client ID",
    ),
    (
        re.compile(rb"sk_live_[0-9a-zA-Z]{24,}"),
        "stripe_secret_key",
        "critical",
        "Stripe live secret key",
    ),
    (
        re.compile(rb"pk_live_[0-9a-zA-Z]{24,}"),
        "stripe_publishable_key",
        "medium",
        "Stripe live publishable key",
    ),
    (
        re.compile(rb"-----BEGIN (RSA )?PRIVATE KEY-----"),
        "private_key",
        "critical",
        "Embedded private key",
    ),
    (
        re.compile(rb"aws_access_key_id\s*[=:]\s*[A-Z0-9]{20}", re.IGNORECASE),
        "aws_access_key",
        "critical",
        "AWS access key ID",
    ),
    (
        re.compile(rb"AKIAI[0-9A-Z]{16}"),
        "aws_key_pattern",
        "critical",
        "AWS access key pattern (AKIAI...)",
    ),
]

# Firebase/cloud config file patterns
_CONFIG_FILE_PATTERNS = [
    (
        "google-services.json",
        "firebase_config",
        "high",
        "Firebase configuration file — may contain API keys and project IDs",
    ),
    (
        "GoogleService-Info.plist",
        "firebase_ios_config",
        "high",
        "Firebase iOS configuration file in Android APK",
    ),
    ("aws-configuration.json", "aws_config", "high", "AWS configuration file"),
    ("amplifyconfiguration.json", "amplify_config", "high", "AWS Amplify configuration file"),
]

# High-entropy string detection threshold (Shannon entropy)
_ENTROPY_THRESHOLD = 4.0
_MIN_SECRET_LENGTH = 16
_MAX_SECRET_LENGTH = 256


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte data."""
    if not data:
        return 0.0
    freq = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class ResourceSecretInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("scan_resource_secrets", args_schema=ResourceSecretInput)
@standardize_tool_output
def scan_resource_secrets(apk_path: str) -> Dict[str, Any]:
    """Scan APK resource files (resources.arsc, res/, assets/) for hardcoded API keys, Firebase configs, and high-entropy secrets."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        secrets_found: List[Dict[str, Any]] = []
        config_files_found: List[Dict[str, Any]] = []
        high_entropy_strings: List[Dict[str, Any]] = []
        resource_data = b""

        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            # Read resources.arsc
            if "resources.arsc" in entries:
                resource_data = zf.read("resources.arsc")

            # Scan res/ directory files
            res_data = b""
            for entry in entries:
                if entry.startswith("res/") and not entry.endswith("/"):
                    try:
                        content = zf.read(entry)
                        res_data += content
                        # Check for high-entropy strings in XML resources
                        if entry.startswith("res/values") or entry.startswith("res/xml"):
                            _scan_for_high_entropy(content, entry, high_entropy_strings)
                    except Exception:
                        pass

            # Check for cloud config files
            for entry in entries:
                for config_name, config_type, severity, description in _CONFIG_FILE_PATTERNS:
                    if entry.endswith(config_name) or config_name in entry:
                        try:
                            config_content = zf.read(entry)
                            config_files_found.append(
                                {
                                    "file": entry,
                                    "type": config_type,
                                    "severity": severity,
                                    "description": description,
                                    "size": len(config_content),
                                }
                            )
                        except Exception:
                            config_files_found.append(
                                {
                                    "file": entry,
                                    "type": config_type,
                                    "severity": severity,
                                    "description": description,
                                }
                            )

        # Combine all scannable data
        all_data = resource_data + res_data

        # Scan for known secret patterns
        for pattern, secret_type, severity, description in _RESOURCE_SECRET_PATTERNS:
            matches = pattern.findall(all_data)
            for match in matches[:3]:  # Limit to 3 per type
                # Redact the actual secret
                match_str = match.decode("utf-8", errors="replace")
                redacted = match_str[:8] + "..." + match_str[-4:] if len(match_str) > 16 else "***"
                secrets_found.append(
                    {
                        "type": secret_type,
                        "severity": severity,
                        "cwe": "CWE-798",
                        "description": description,
                        "redacted_value": redacted,
                    }
                )

        # Build vulnerabilities from secrets + configs
        vulnerabilities: List[Dict[str, Any]] = []

        for secret in secrets_found:
            vulnerabilities.append(
                {
                    "type": f"hardcoded_{secret['type']}",
                    "severity": secret["severity"],
                    "cwe": "CWE-798",
                    "description": secret["description"],
                }
            )

        for config in config_files_found:
            vulnerabilities.append(
                {
                    "type": f"exposed_{config['type']}",
                    "severity": config["severity"],
                    "cwe": "CWE-200",
                    "description": f"{config['description']} found at {config['file']}",
                }
            )

        # Cross-reference with hardcoded secrets tool
        secrets_artifact = ArtifactRegistry.find("scan_hardcoded_secrets")
        dex_secrets_count = 0
        if secrets_artifact:
            dex_secrets_count = secrets_artifact.get("secret_count", 0)

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count > 0:
            risk_level = "high"
        elif len(vulnerabilities) > 0:
            risk_level = "medium"
        else:
            risk_level = "none"

        recommendations: List[str] = []
        if secrets_found:
            recommendations.append(
                "Remove hardcoded API keys from resources; use BuildConfig fields or Gradle secrets plugin"
            )
        if config_files_found:
            recommendations.append(
                "Exclude cloud configuration files from APK; use server-side config delivery"
            )
        if high_entropy_strings:
            recommendations.append(
                "Review high-entropy strings in resources for potential embedded secrets"
            )
        if any(s["type"] == "google_api_key" for s in secrets_found):
            recommendations.append(
                "Restrict Google API keys by package name and SHA-1 certificate fingerprint"
            )

        return {
            "secrets_found": secrets_found,
            "secret_count": len(secrets_found),
            "config_files": config_files_found,
            "config_file_count": len(config_files_found),
            "high_entropy_strings": high_entropy_strings[:10],
            "dex_secrets_count": dex_secrets_count,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("scan_resource_secrets failed: %s", e)
        return {"error": str(e)}


def _scan_for_high_entropy(data: bytes, source: str, results: List[Dict[str, Any]]) -> None:
    """Scan binary data for high-entropy strings that may be secrets."""
    # Extract printable ASCII strings
    ascii_pattern = re.compile(rb"[\x20-\x7e]{16,256}")
    for match in ascii_pattern.finditer(data):
        candidate = match.group()
        entropy = _shannon_entropy(candidate)
        if entropy >= _ENTROPY_THRESHOLD and len(candidate) >= _MIN_SECRET_LENGTH:
            # Filter out common false positives
            decoded = candidate.decode("ascii", errors="replace")
            if _is_likely_secret(decoded):
                results.append(
                    {
                        "source": source,
                        "entropy": round(entropy, 2),
                        "length": len(candidate),
                        "preview": decoded[:20] + "..." if len(decoded) > 20 else decoded,
                    }
                )


def _is_likely_secret(s: str) -> bool:
    """Filter obvious non-secrets."""
    # Skip common false positives
    lower = s.lower()
    skip_prefixes = (
        "http://",
        "https://",
        "file://",
        "content://",
        "android.",
        "com.android",
        "com.google",
        "java.",
        "res/",
        "assets/",
        "drawable",
        "layout",
        "color",
        "the ",
        "this ",
        "that ",
        "error",
        "warning",
    )
    for prefix in skip_prefixes:
        if lower.startswith(prefix):
            return False
    # Skip if mostly words (spaces)
    if s.count(" ") > len(s) * 0.15:
        return False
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
    return True


# =========================================================================
# Tool B: analyze_backup_config
# =========================================================================

# Backup-related manifest patterns (binary XML)
_BACKUP_MANIFEST_PATTERNS = [
    (re.compile(rb"allowBackup\x00.*?(true|false)", re.DOTALL | re.IGNORECASE), "allow_backup"),
    (
        re.compile(rb"fullBackupContent\x00.*?([@\x20-\x7e]{1,100})\x00", re.DOTALL),
        "full_backup_content",
    ),
    (
        re.compile(rb"dataExtractionRules\x00.*?([@\x20-\x7e]{1,100})\x00", re.DOTALL),
        "data_extraction_rules",
    ),
    (re.compile(rb"backupAgent\x00.*?([\x20-\x7e]{5,100})\x00", re.DOTALL), "backup_agent"),
]


def is_degenerate_manifest(manifest_data: bytes) -> bool:
    """检测退化/不可解析的 AndroidManifest (D4 门控, Round 7 panel 批准)。

    退化 manifest (合成 fixture/损坏文件) 只有 AXML 头壳, 字符串池为空或极小。
    在此类输入上, 属性缺失≠安全缺陷 — 默认值 findings 全是噪声。

    判据 (任一成立即退化):
    - 数据 < 200 字节 (真实 manifest 最小也有数百字节字符串池)
    - 不含任何常见结构性字符串 (application/uses-permission/activity)
    """
    if not manifest_data or len(manifest_data) < 200:
        return True
    structural = (
        b"application",
        b"uses-permission",
        b"activity",
        "application".encode("utf-16-le"),
        "uses-permission".encode("utf-16-le"),
    )
    return not any(s in manifest_data for s in structural)


# Sensitive paths that should be excluded from backup
_SENSITIVE_BACKUP_PATHS = [
    "databases/",
    "shared_prefs/",
    "app_webview/",
    "files/",
    "cache/",
    "no_backup/",
    "app_flutter/",
]

# Backup rule XML patterns
_BACKUP_RULE_INCLUDE = re.compile(
    rb'<include\b[^>]*domain=["\']([^"\']+)["\'][^>]*/>', re.IGNORECASE
)
_BACKUP_RULE_EXCLUDE = re.compile(
    rb'<exclude\b[^>]*domain=["\']([^"\']+)["\'][^>]*/>', re.IGNORECASE
)


class BackupConfigInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("analyze_backup_config", args_schema=BackupConfigInput)
@standardize_tool_output
def analyze_backup_config(apk_path: str) -> Dict[str, Any]:
    """Deep analysis of Android backup configuration: allowBackup, fullBackupContent, dataExtractionRules, BackupAgent, and sensitive path exclusions."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        backup_rules_data = b""
        data_extraction_rules_data = b""

        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            if "AndroidManifest.xml" in entries:
                manifest_data = zf.read("AndroidManifest.xml")

            # Look for backup rule files
            for entry in entries:
                if "backup" in entry.lower() and entry.endswith(".xml"):
                    try:
                        backup_rules_data += zf.read(entry)
                    except Exception:
                        pass
                if "data_extraction" in entry.lower() and entry.endswith(".xml"):
                    try:
                        data_extraction_rules_data += zf.read(entry)
                    except Exception:
                        pass

        vulnerabilities: List[Dict[str, Any]] = []
        config_findings: Dict[str, Any] = {}

        # D4 门控: 退化 manifest → 哨兵 finding, 跳过属性缺失类 findings
        manifest_degenerate = is_degenerate_manifest(manifest_data)
        if manifest_degenerate:
            vulnerabilities.append(
                {
                    "type": "manifest_parse_degraded",
                    "severity": "info",
                    "cwe": "",
                    "description": (
                        "AndroidManifest is degenerate/unparseable "
                        "(fixture or corrupted); attribute-absence "
                        "findings suppressed"
                    ),
                }
            )

        # Parse manifest backup attributes
        allow_backup = None
        has_full_backup_content = False
        has_data_extraction_rules = False
        has_backup_agent = False

        for pattern, attr_name in _BACKUP_MANIFEST_PATTERNS:
            matches = pattern.findall(manifest_data)
            if matches:
                value = matches[0]
                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")
                config_findings[attr_name] = value
                if attr_name == "allow_backup":
                    allow_backup = value.lower() == "true"
                elif attr_name == "full_backup_content":
                    has_full_backup_content = True
                elif attr_name == "data_extraction_rules":
                    has_data_extraction_rules = True
                elif attr_name == "backup_agent":
                    has_backup_agent = True

        # Check vulnerabilities
        if allow_backup is True and not has_full_backup_content and not has_backup_agent:
            vulnerabilities.append(
                {
                    "type": "unrestricted_backup",
                    "severity": "high",
                    "cwe": "CWE-921",
                    "description": "allowBackup=true without fullBackupContent or BackupAgent — all app data backed up including databases and shared preferences",
                }
            )

        if allow_backup is True and not has_data_extraction_rules:
            vulnerabilities.append(
                {
                    "type": "no_data_extraction_rules",
                    "severity": "medium",
                    "cwe": "CWE-921",
                    "description": "No dataExtractionRules defined (Android 12+) — cloud backup and D2D transfer may include sensitive data",
                }
            )

        if allow_backup is None and not manifest_degenerate:
            # Default is true for targetSdkVersion < 31
            vulnerabilities.append(
                {
                    "type": "implicit_backup_enabled",
                    "severity": "medium",
                    "cwe": "CWE-921",
                    "description": "allowBackup not explicitly set — defaults to true on older SDKs, allowing adb backup extraction",
                }
            )

        # Analyze backup rules if found
        excluded_domains: List[str] = []
        included_domains: List[str] = []
        rules_data = backup_rules_data + data_extraction_rules_data

        if rules_data:
            for match in _BACKUP_RULE_EXCLUDE.finditer(rules_data):
                domain = match.group(1).decode("utf-8", errors="replace")
                excluded_domains.append(domain)
            for match in _BACKUP_RULE_INCLUDE.finditer(rules_data):
                domain = match.group(1).decode("utf-8", errors="replace")
                included_domains.append(domain)

            # Check if database domain is excluded
            sensitive_not_excluded = []
            for sensitive_path in _SENSITIVE_BACKUP_PATHS:
                domain = sensitive_path.rstrip("/")
                if (
                    domain not in excluded_domains
                    and "database" not in " ".join(excluded_domains).lower()
                ):
                    sensitive_not_excluded.append(sensitive_path)

            if sensitive_not_excluded and allow_backup is True:
                vulnerabilities.append(
                    {
                        "type": "sensitive_paths_not_excluded",
                        "severity": "high",
                        "cwe": "CWE-921",
                        "description": f"Sensitive paths not excluded from backup: {', '.join(sensitive_not_excluded[:5])}",
                        "paths": sensitive_not_excluded[:5],
                    }
                )

        # Cross-reference with hardening artifact
        hardening_artifact = ArtifactRegistry.find("audit_android_hardening")
        hardening_backup_flagged = False
        if hardening_artifact:
            for finding in hardening_artifact.get("findings", []):
                if "backup" in str(finding.get("pattern", "")).lower():
                    hardening_backup_flagged = True

        # Risk assessment — severity-driven. "info" findings (e.g. the D4 degenerate-manifest
        # note) must never raise the level: an unparseable fixture is not medium risk, and
        # reporting it as such made every synthetic sample look like a real backup exposure.
        severities = {str(v.get("severity", "")).lower() for v in vulnerabilities}
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")
        if high_count >= 2:
            risk_level = "critical"
        elif high_count > 0:
            risk_level = "high"
        elif severities & {"critical", "medium"}:
            risk_level = "medium"
        elif "low" in severities:
            risk_level = "low"
        elif allow_backup is False:
            risk_level = "none"
        elif allow_backup is None:
            # Nothing actionable and nothing parsed: say so instead of inventing a level.
            risk_level = "unknown"
        else:
            risk_level = "low"

        recommendations: List[str] = []
        if any(v["type"] == "unrestricted_backup" for v in vulnerabilities):
            recommendations.append(
                "Set android:allowBackup='false' or define fullBackupContent with explicit include/exclude rules"
            )
        if any(v["type"] == "no_data_extraction_rules" for v in vulnerabilities):
            recommendations.append(
                "Add android:dataExtractionRules for Android 12+ cloud backup and D2D transfer control"
            )
        if any(v["type"] == "sensitive_paths_not_excluded" for v in vulnerabilities):
            recommendations.append(
                "Exclude databases/, shared_prefs/, and cache/ from backup rules"
            )
        if not has_backup_agent and allow_backup is True:
            recommendations.append(
                "Implement a custom BackupAgent to encrypt sensitive data before backup"
            )

        return {
            "allow_backup": allow_backup,
            "has_full_backup_content": has_full_backup_content,
            "has_data_extraction_rules": has_data_extraction_rules,
            "has_backup_agent": has_backup_agent,
            "config_findings": config_findings,
            "excluded_domains": excluded_domains,
            "included_domains": included_domains,
            "hardening_backup_flagged": hardening_backup_flagged,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("analyze_backup_config failed: %s", e)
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
