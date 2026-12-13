#!/usr/bin/env python3
"""
FileProvider Security & ProGuard/R8 Audit Tools (iter30 Cycle 16)
==================================================================

2 tools:
  - audit_fileprovider_security: FileProvider path configuration, path traversal, over-exposure
  - audit_proguard_config: ProGuard/R8 mapping leakage, minification check, debug info removal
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
# Tool A: audit_fileprovider_security
# =========================================================================

# FileProvider in manifest
_FILEPROVIDER_MANIFEST_PATTERN = re.compile(rb"FileProvider\b", re.IGNORECASE)
_FILEPROVIDER_EXPORTED_PATTERN = re.compile(
    rb"provider\x00.*?exported\x00.*?(true|false)", re.DOTALL | re.IGNORECASE
)
_FILEPROVIDER_GRANT_PATTERN = re.compile(
    rb"grantUriPermissions\x00.*?(true|false)", re.DOTALL | re.IGNORECASE
)

# Path configuration patterns in file_paths.xml
_PATH_CONFIG_PATTERNS = [
    (
        re.compile(rb"<root-path\b"),
        "root_path",
        "critical",
        "CWE-22",
        "root-path configured — exposes entire filesystem via FileProvider",
    ),
    (
        re.compile(rb"<external-path\b"),
        "external_path",
        "high",
        "CWE-200",
        "external-path configured — exposes external storage",
    ),
    (
        re.compile(rb"<external-files-path\b"),
        "external_files_path",
        "medium",
        "CWE-200",
        "external-files-path configured — exposes app's external files",
    ),
    (
        re.compile(rb"<external-cache-path\b"),
        "external_cache_path",
        "low",
        "CWE-200",
        "external-cache-path configured — exposes external cache",
    ),
    (
        re.compile(rb"<files-path\b"),
        "files_path",
        "low",
        "CWE-200",
        "files-path configured — exposes internal files directory",
    ),
    (
        re.compile(rb"<cache-path\b"),
        "cache_path",
        "low",
        "CWE-200",
        "cache-path configured — exposes cache directory",
    ),
]

# Wildcard path (path=".") exposure
_WILDCARD_PATH_PATTERN = re.compile(rb'path\s*=\s*["\']\.["\']\s*/?>', re.IGNORECASE)


class FileProviderInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_fileprovider_security", args_schema=FileProviderInput)
@standardize_tool_output
def audit_fileprovider_security(apk_path: str) -> Dict[str, Any]:
    """Audit FileProvider configuration security: path traversal via root-path, over-exposed directories, wildcard paths."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        file_paths_data = b""
        dex_data = b""

        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            if "AndroidManifest.xml" in entries:
                manifest_data = zf.read("AndroidManifest.xml")

            # Look for file_paths.xml in res/xml/
            for entry in entries:
                if "file_paths" in entry.lower() or "filepaths" in entry.lower():
                    try:
                        file_paths_data += zf.read(entry)
                    except Exception:
                        pass
                # Also check provider_paths
                if "provider_paths" in entry.lower():
                    try:
                        file_paths_data += zf.read(entry)
                    except Exception:
                        pass

            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []
        path_configs: List[Dict[str, Any]] = []

        # Check for FileProvider in manifest/dex
        has_fileprovider = bool(_FILEPROVIDER_MANIFEST_PATTERN.search(manifest_data)) or bool(
            _FILEPROVIDER_MANIFEST_PATTERN.search(dex_data)
        )

        # Check export status
        exports = _FILEPROVIDER_EXPORTED_PATTERN.findall(manifest_data)
        has_exported_provider = any(e.lower() == b"true" for e in exports)

        # Check grantUriPermissions
        grants = _FILEPROVIDER_GRANT_PATTERN.findall(manifest_data)
        has_grant_uri = any(g.lower() == b"true" for g in grants)

        if not has_fileprovider:
            return {
                "has_fileprovider": False,
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "risk_level": "none",
                "path_configs": [],
                "recommendations": [],
            }

        # Analyze path configuration
        has_wildcard = bool(_WILDCARD_PATH_PATTERN.search(file_paths_data))

        for pattern, name, severity, cwe, description in _PATH_CONFIG_PATTERNS:
            if pattern.search(file_paths_data):
                path_configs.append(
                    {
                        "type": name,
                        "severity": severity,
                        "description": description,
                    }
                )
                # root-path is always a vulnerability
                if name == "root_path":
                    vulnerabilities.append(
                        {
                            "type": "root_path_exposed",
                            "severity": "critical",
                            "cwe": cwe,
                            "description": description,
                        }
                    )
                # external-path with wildcard
                elif name == "external_path" and has_wildcard:
                    vulnerabilities.append(
                        {
                            "type": "external_path_wildcard",
                            "severity": "high",
                            "cwe": cwe,
                            "description": f"{description} with wildcard path='.'",
                        }
                    )

        # Wildcard path exposure
        if has_wildcard and not any(v["type"] == "root_path_exposed" for v in vulnerabilities):
            vulnerabilities.append(
                {
                    "type": "wildcard_path",
                    "severity": "medium",
                    "cwe": "CWE-22",
                    "description": "FileProvider uses path='.' wildcard — exposes entire directory contents",
                }
            )

        # Exported FileProvider (should never be exported)
        if has_exported_provider and has_fileprovider:
            vulnerabilities.append(
                {
                    "type": "exported_fileprovider",
                    "severity": "critical",
                    "cwe": "CWE-926",
                    "description": "FileProvider is exported — any app can access shared files",
                }
            )

        # Cross-reference with ContentProvider audit
        cp_artifact = ArtifactRegistry.find("audit_content_provider_security")
        cp_vuln_count = 0
        if cp_artifact:
            cp_vuln_count = cp_artifact.get("vulnerability_count", 0)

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
            risk_level = "low" if has_fileprovider else "none"

        recommendations: List[str] = []
        if any(v["type"] == "root_path_exposed" for v in vulnerabilities):
            recommendations.append(
                "Never use <root-path> in FileProvider — restrict to specific subdirectories"
            )
        if any(v["type"] == "exported_fileprovider" for v in vulnerabilities):
            recommendations.append(
                "Set android:exported='false' for FileProvider (it uses grantUriPermission instead)"
            )
        if has_wildcard:
            recommendations.append(
                "Avoid path='.' wildcard — specify exact subdirectory paths to minimize exposure"
            )
        if path_configs and not vulnerabilities:
            recommendations.append(
                "Review FileProvider path configuration to ensure only necessary directories are shared"
            )

        return {
            "has_fileprovider": has_fileprovider,
            "has_exported_provider": has_exported_provider,
            "has_grant_uri": has_grant_uri,
            "has_wildcard_path": has_wildcard,
            "path_configs": path_configs,
            "cp_vuln_count": cp_vuln_count,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_fileprovider_security failed: %s", e)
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
# Tool B: audit_proguard_config
# =========================================================================

# ProGuard/R8 indicators in APK
_PROGUARD_FILE_PATTERNS = [
    "proguard-rules.pro",
    "proguard.cfg",
    "proguard-project.txt",
    "mapping.txt",
    "seeds.txt",
    "usage.txt",
]

# Obfuscation indicators in DEX
_OBFUSCATION_INDICATORS = [
    (
        re.compile(rb"\ba\b\.\bb\b\.\bc\b"),
        "short_class_names",
        "Short a.b.c class names — likely ProGuard obfuscation applied",
    ),
    (
        re.compile(rb"SourceFile\b"),
        "source_file_attr",
        "SourceFile attribute present — debug info not fully stripped",
    ),
    (
        re.compile(rb"LineNumberTable\b"),
        "line_number_table",
        "LineNumberTable present — debug info not stripped",
    ),
]

# Build config indicators
_BUILD_CONFIG_PATTERNS = [
    (re.compile(rb"BuildConfig\b"), "build_config", "BuildConfig class found"),
    (re.compile(rb"DEBUG.*?=.*?true", re.IGNORECASE), "debug_true", "DEBUG flag set to true"),
    (re.compile(rb"\.debug\b"), "debug_suffix", "Debug suffix in class/package names"),
]


class ProguardAuditInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_proguard_config", args_schema=ProguardAuditInput)
@standardize_tool_output
def audit_proguard_config(apk_path: str) -> Dict[str, Any]:
    """Audit ProGuard/R8 configuration: mapping file leakage, minification verification, debug info stripping, source file exposure."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_data = b""
        leaked_files: List[Dict[str, Any]] = []
        all_entries: List[str] = []

        with zipfile.ZipFile(apk_path, "r") as zf:
            all_entries = zf.namelist()

            for name in all_entries:
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

            # Check for leaked ProGuard files
            for entry in all_entries:
                basename = os.path.basename(entry).lower()
                for pg_file in _PROGUARD_FILE_PATTERNS:
                    if basename == pg_file.lower():
                        size = zf.getinfo(entry).file_size
                        leaked_files.append(
                            {
                                "file": entry,
                                "type": pg_file,
                                "size": size,
                            }
                        )

        vulnerabilities: List[Dict[str, Any]] = []
        obfuscation_findings: List[Dict[str, Any]] = []
        build_findings: List[Dict[str, Any]] = []

        # Check obfuscation indicators
        has_obfuscation = False
        has_debug_info = False

        for pattern, name, description in _OBFUSCATION_INDICATORS:
            found = bool(pattern.search(dex_data))
            obfuscation_findings.append(
                {
                    "indicator": name,
                    "present": found,
                    "description": description,
                }
            )
            if name == "short_class_names" and found:
                has_obfuscation = True
            if name in ("source_file_attr", "line_number_table") and found:
                has_debug_info = True

        # Check build config
        for pattern, name, description in _BUILD_CONFIG_PATTERNS:
            if pattern.search(dex_data):
                build_findings.append(
                    {
                        "pattern": name,
                        "description": description,
                    }
                )

        # Vulnerability analysis
        if leaked_files:
            mapping_leaked = any(f["type"] == "mapping.txt" for f in leaked_files)
            if mapping_leaked:
                vulnerabilities.append(
                    {
                        "type": "mapping_file_leaked",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": "ProGuard mapping.txt included in APK — allows complete deobfuscation of all class/method names",
                    }
                )
            for lf in leaked_files:
                if lf["type"] != "mapping.txt":
                    vulnerabilities.append(
                        {
                            "type": "proguard_config_leaked",
                            "severity": "medium",
                            "cwe": "CWE-200",
                            "description": f"ProGuard config file '{lf['file']}' included in APK — reveals obfuscation rules",
                        }
                    )

        if not has_obfuscation:
            vulnerabilities.append(
                {
                    "type": "no_obfuscation_detected",
                    "severity": "high",
                    "cwe": "CWE-693",
                    "description": "No code obfuscation detected — app code is easily reverse-engineered",
                }
            )

        if has_debug_info:
            vulnerabilities.append(
                {
                    "type": "debug_info_present",
                    "severity": "medium",
                    "cwe": "CWE-200",
                    "description": "Debug info (SourceFile/LineNumberTable) not stripped — aids reverse engineering",
                }
            )

        has_debug_flag = any(b["pattern"] == "debug_true" for b in build_findings)
        if has_debug_flag:
            vulnerabilities.append(
                {
                    "type": "debug_build",
                    "severity": "high",
                    "cwe": "CWE-489",
                    "description": "DEBUG flag is true — this appears to be a debug/development build",
                }
            )

        # Cross-reference with obfuscation classification
        obf_artifact = ArtifactRegistry.find("classify_obfuscation_level")
        obf_level = None
        if obf_artifact:
            obf_level = obf_artifact.get("obfuscation_level")

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif high_count > 0 or len(vulnerabilities) > 2:
            risk_level = "medium"
        elif len(vulnerabilities) > 0:
            risk_level = "low"
        else:
            risk_level = "none"

        recommendations: List[str] = []
        if any(v["type"] == "mapping_file_leaked" for v in vulnerabilities):
            recommendations.append(
                "Remove mapping.txt from APK — store it securely for crash report symbolication only"
            )
        if any(v["type"] == "no_obfuscation_detected" for v in vulnerabilities):
            recommendations.append(
                "Enable minifyEnabled=true in build.gradle to apply ProGuard/R8 obfuscation"
            )
        if any(v["type"] == "debug_info_present" for v in vulnerabilities):
            recommendations.append(
                "Add -renamesourcefileattribute '' and -keepattributes !LineNumberTable to ProGuard rules"
            )
        if any(v["type"] == "debug_build" for v in vulnerabilities):
            recommendations.append("Ensure release builds use debuggable=false and DEBUG=false")

        return {
            "has_obfuscation": has_obfuscation,
            "has_debug_info": has_debug_info,
            "leaked_files": leaked_files,
            "leaked_file_count": len(leaked_files),
            "obfuscation_findings": obfuscation_findings,
            "build_findings": build_findings,
            "obfuscation_level": obf_level,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_proguard_config failed: %s", e)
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
