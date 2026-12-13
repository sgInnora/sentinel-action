#!/usr/bin/env python3
"""
Hybrid Framework & Repackaging Detection Tools (iter30 Cycle 11)
=================================================================

2 tools:
  - audit_hybrid_framework_security: Cordova/React Native/Flutter config security
  - detect_apk_repackaging: Repackaging/tampering indicator detection
"""

import hashlib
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
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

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
# Tool A: audit_hybrid_framework_security
# =========================================================================

# Framework detection files
_FRAMEWORK_SIGNATURES = {
    "cordova": {
        "files": ["assets/www/cordova.js", "assets/www/index.html", "res/xml/config.xml"],
        "config_file": "res/xml/config.xml",
    },
    "react_native": {
        "files": ["assets/index.android.bundle", "libreactnativejni.so", "libreactnative.so"],
        "config_file": None,
    },
    "flutter": {
        "files": [
            "assets/flutter_assets/",
            "libflutter.so",
            "assets/flutter_assets/kernel_blob.bin",
        ],
        "config_file": None,
    },
}

# Cordova insecure config patterns
_CORDOVA_RISKS = [
    (
        re.compile(rb'<access\s+origin\s*=\s*["\']?\*', re.IGNORECASE),
        "wildcard_access",
        "critical",
        "CWE-942",
        "Cordova allows access to all domains (access origin='*')",
    ),
    (
        re.compile(rb'<allow-navigation\s+href\s*=\s*["\']?\*', re.IGNORECASE),
        "wildcard_navigation",
        "high",
        "CWE-942",
        "Cordova allows navigation to all domains",
    ),
    (
        re.compile(rb'<allow-intent\s+href\s*=\s*["\']?\*', re.IGNORECASE),
        "wildcard_intent",
        "medium",
        "CWE-939",
        "Cordova allows all intent schemes",
    ),
    (
        re.compile(rb"DisallowOverscroll.*?false", re.IGNORECASE | re.DOTALL),
        "overscroll_enabled",
        "low",
        "CWE-200",
        "Overscroll may reveal underlying content",
    ),
]

# React Native risks in DEX/bundle
_RN_RISKS = [
    (
        re.compile(rb"__DEV__\s*(?:=|:)\s*true"),
        "dev_mode_enabled",
        "high",
        "CWE-489",
        "React Native dev mode enabled in production",
    ),
    (
        re.compile(rb"debuggerHost"),
        "debugger_host_exposed",
        "critical",
        "CWE-489",
        "React Native debugger host configured",
    ),
    (
        re.compile(rb"enableHermes.*?false", re.IGNORECASE),
        "hermes_disabled",
        "medium",
        "CWE-693",
        "Hermes engine disabled (less code protection)",
    ),
]

# Flutter risks
_FLUTTER_RISKS = [
    (
        re.compile(rb"flutter\.buildMode.*?debug", re.IGNORECASE),
        "flutter_debug_mode",
        "critical",
        "CWE-489",
        "Flutter debug build mode detected",
    ),
    (
        re.compile(rb"observatory"),
        "dart_observatory_enabled",
        "high",
        "CWE-489",
        "Dart Observatory/DevTools enabled in build",
    ),
]


class HybridAuditInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_hybrid_framework_security", args_schema=HybridAuditInput)
@standardize_tool_output
def audit_hybrid_framework_security(apk_path: str) -> Dict[str, Any]:
    """Audit Cordova/React Native/Flutter security configs: wildcard CORS, debug flags, dev mode exposure."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_entries = zf.namelist()

            # Detect framework
            detected_framework = None
            framework_files: List[str] = []
            for fw_name, fw_info in _FRAMEWORK_SIGNATURES.items():
                for sig_file in fw_info["files"]:
                    matching = [e for e in all_entries if sig_file in e]
                    if matching:
                        detected_framework = fw_name
                        framework_files.extend(matching[:3])

            if not detected_framework:
                return {
                    "framework": None,
                    "is_hybrid": False,
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            vulnerabilities: List[Dict[str, Any]] = []

            # Read relevant files
            config_data = b""
            bundle_data = b""
            dex_data = b""

            # Cordova config.xml
            for entry in all_entries:
                if "config.xml" in entry:
                    config_data = zf.read(entry)
                    break

            # React Native bundle
            for entry in all_entries:
                if entry.endswith(".bundle") or entry == "assets/index.android.bundle":
                    try:
                        bundle_data = zf.read(entry)[:100000]  # First 100KB
                    except Exception:
                        pass
                    break

            # DEX for all frameworks
            for entry in all_entries:
                if entry.endswith(".dex"):
                    dex_data = zf.read(entry)
                    break

            # Check Cordova risks
            if detected_framework == "cordova" and config_data:
                for pattern, name, severity, cwe, desc in _CORDOVA_RISKS:
                    if pattern.search(config_data):
                        vulnerabilities.append(
                            {
                                "type": name,
                                "framework": "cordova",
                                "severity": severity,
                                "cwe": cwe,
                                "description": desc,
                            }
                        )

            # Check React Native risks
            if detected_framework == "react_native":
                search_data = bundle_data + dex_data
                for pattern, name, severity, cwe, desc in _RN_RISKS:
                    if pattern.search(search_data):
                        vulnerabilities.append(
                            {
                                "type": name,
                                "framework": "react_native",
                                "severity": severity,
                                "cwe": cwe,
                                "description": desc,
                            }
                        )

            # Check Flutter risks
            if detected_framework == "flutter":
                # Check all flutter asset files + dex
                flutter_data = dex_data
                for entry in all_entries:
                    if "flutter_assets" in entry and entry.endswith(".json"):
                        try:
                            flutter_data += zf.read(entry)
                        except Exception:
                            pass

                for pattern, name, severity, cwe, desc in _FLUTTER_RISKS:
                    if pattern.search(flutter_data):
                        vulnerabilities.append(
                            {
                                "type": name,
                                "framework": "flutter",
                                "severity": severity,
                                "cwe": cwe,
                                "description": desc,
                            }
                        )

            # Common hybrid risks (check for all)
            if b"setWebContentsDebuggingEnabled" in dex_data:
                has_true = b"setWebContentsDebuggingEnabled" in dex_data and b"true" in dex_data
                if has_true:
                    vulnerabilities.append(
                        {
                            "type": "webview_debugging_enabled",
                            "framework": detected_framework,
                            "severity": "critical",
                            "cwe": "CWE-489",
                            "description": "WebView remote debugging enabled (WebContentsDebuggingEnabled)",
                        }
                    )

            # Risk assessment
            critical = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
            high = sum(1 for v in vulnerabilities if v.get("severity") == "high")

            if critical > 0:
                risk_level = "critical"
            elif high > 0:
                risk_level = "high"
            elif vulnerabilities:
                risk_level = "medium"
            else:
                risk_level = "low"

            recommendations: List[str] = []
            if detected_framework == "cordova":
                recommendations.append(
                    "Restrict <access origin> to specific domains instead of '*'"
                )
                recommendations.append("Use Content Security Policy (CSP) meta tags in index.html")
            elif detected_framework == "react_native":
                recommendations.append(
                    "Ensure __DEV__ is false and remove debuggerHost in production builds"
                )
                recommendations.append("Enable Hermes engine for better code protection")
            elif detected_framework == "flutter":
                recommendations.append("Build with --release flag, never ship debug builds")
                recommendations.append("Disable Dart Observatory in production")

            return {
                "framework": detected_framework,
                "is_hybrid": True,
                "framework_files": framework_files[:5],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }

    except Exception as e:
        logger.error("audit_hybrid_framework_security failed: %s", e)
        # Backend integration (quality deepening)
        if _HAS_ENHANCED_BINARY_ANALYZER:
            try:
                _be = EnhancedBinaryAnalyzer()
                _br = _be.analyze_file(apk_path)
                if isinstance(_br, dict):
                    result.setdefault("backend_findings", []).extend(
                        _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                    )
                    result["backend_enhanced"] = True
            except Exception:
                pass
        return {"error": str(e)}


# =========================================================================
# Tool B: detect_apk_repackaging
# =========================================================================

# Debug/test certificate indicators
_DEBUG_CERT_INDICATORS = [
    b"android debug",
    b"cn=android debug",
    b"cn=test",
    b"ou=test",
    b"o=android",
    b"c=us, o=android, cn=android debug",
]

# Repackaging tool signatures in DEX
_REPACK_TOOL_SIGNATURES = [
    (re.compile(rb"apktool", re.IGNORECASE), "apktool", "high"),
    (re.compile(rb"smali/baksmali", re.IGNORECASE), "smali", "high"),
    (re.compile(rb"dex2jar", re.IGNORECASE), "dex2jar", "medium"),
    (re.compile(rb"jadx", re.IGNORECASE), "jadx", "medium"),
    (re.compile(rb"uber-apk-signer"), "uber-apk-signer", "high"),
]

# Legitimate signing schemes
_SIGNING_SCHEMES = {
    b"X.509": True,
    b"META-INF/CERT.RSA": True,
    b"META-INF/CERT.DSA": True,
    b"META-INF/CERT.EC": True,
}


class RepackagingInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


def _check_cert_debug(cert_data: bytes) -> List[Dict[str, Any]]:
    """Check if certificate is a debug/test certificate."""
    issues: List[Dict[str, Any]] = []
    cert_lower = cert_data.lower()
    for indicator in _DEBUG_CERT_INDICATORS:
        if indicator in cert_lower:
            issues.append(
                {
                    "type": "debug_certificate",
                    "indicator": indicator.decode("utf-8", errors="ignore"),
                    "severity": "critical",
                    "cwe": "CWE-295",
                    "description": "APK signed with debug/test certificate (likely repackaged)",
                }
            )
            break
    return issues


@tool("detect_apk_repackaging", args_schema=RepackagingInput)
@standardize_tool_output
def detect_apk_repackaging(apk_path: str) -> Dict[str, Any]:
    """Detect APK repackaging/tampering indicators: debug certs, tool artifacts, signature anomalies."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        indicators: List[Dict[str, Any]] = []
        cert_data = b""
        dex_data = b""
        manifest_data = b""

        with zipfile.ZipFile(apk_path, "r") as zf:
            all_entries = zf.namelist()

            # Read certificate
            for entry in all_entries:
                if entry.startswith("META-INF/") and entry.endswith((".RSA", ".DSA", ".EC")):
                    cert_data = zf.read(entry)
                    break

            # Read manifest
            if "AndroidManifest.xml" in all_entries:
                manifest_data = zf.read("AndroidManifest.xml")

            # Read DEX
            for entry in all_entries:
                if entry.endswith(".dex"):
                    dex_data = zf.read(entry)
                    break

            # Check 1: Debug certificate
            if cert_data:
                cert_issues = _check_cert_debug(cert_data)
                indicators.extend(cert_issues)
            else:
                indicators.append(
                    {
                        "type": "missing_certificate",
                        "severity": "critical",
                        "cwe": "CWE-295",
                        "description": "No signing certificate found in APK",
                    }
                )

            # Check 2: Repackaging tool artifacts
            for pattern, tool_name, severity in _REPACK_TOOL_SIGNATURES:
                if pattern.search(dex_data) or pattern.search(manifest_data):
                    indicators.append(
                        {
                            "type": "repack_tool_artifact",
                            "tool": tool_name,
                            "severity": severity,
                            "cwe": "CWE-494",
                            "description": f"Repackaging tool artifact found: {tool_name}",
                        }
                    )

            # Check 3: V1-only signature (easier to forge)
            has_sf = any(e.endswith(".SF") for e in all_entries if e.startswith("META-INF/"))
            has_signing_block = False
            # V2+ signature is in APK Signing Block (before central directory)
            # Simple heuristic: check if apksigner markers exist
            try:
                with open(apk_path, "rb") as f:
                    tail = f.read()[-1024:]
                    has_signing_block = b"APK Sig Block" in tail or b"\x02\x01" in tail[-64:]
            except Exception:
                pass

            if has_sf and not has_signing_block:
                indicators.append(
                    {
                        "type": "v1_only_signature",
                        "severity": "medium",
                        "cwe": "CWE-345",
                        "description": "V1 (JAR) signature only; V2+ provides stronger integrity",
                    }
                )

            # Check 4: Multiple DEX files (may indicate injection)
            dex_files = [e for e in all_entries if e.endswith(".dex")]
            if len(dex_files) > 3:
                indicators.append(
                    {
                        "type": "excessive_dex_files",
                        "count": len(dex_files),
                        "severity": "medium",
                        "cwe": "CWE-494",
                        "description": f"Unusual number of DEX files ({len(dex_files)}): may indicate code injection",
                    }
                )

            # Check 5: Debuggable flag in manifest
            if b"debuggable" in manifest_data and b"true" in manifest_data:
                indicators.append(
                    {
                        "type": "debuggable_enabled",
                        "severity": "high",
                        "cwe": "CWE-489",
                        "description": "android:debuggable=true (common in repackaged APKs)",
                    }
                )

        # Cross-reference signature from ArtifactRegistry
        sig_artifact = ArtifactRegistry.find("verify_apk_signature")
        if sig_artifact:
            # K59 debug: find() 可能返回外层包装 {status,message,data} — 兼容双层结构
            schemes = sig_artifact.get("signing_schemes", [])
            if not schemes and isinstance(sig_artifact.get("data"), dict):
                schemes = sig_artifact["data"].get("signing_schemes", [])
            if schemes and all("v1" in s.lower() for s in schemes):
                if not any(i["type"] == "v1_only_signature" for i in indicators):
                    indicators.append(
                        {
                            "type": "v1_only_signature",
                            "severity": "medium",
                            "cwe": "CWE-345",
                            "description": "Only V1 signature detected by verify_apk_signature",
                        }
                    )

        # Compute repackaging score
        critical = sum(1 for i in indicators if i.get("severity") == "critical")
        high = sum(1 for i in indicators if i.get("severity") == "high")

        if critical > 0:
            risk_level = "critical"
            repackaged_likely = True
        elif high >= 2:
            risk_level = "high"
            repackaged_likely = True
        elif len(indicators) > 0:
            risk_level = "medium"
            repackaged_likely = False
        else:
            risk_level = "none"
            repackaged_likely = False

        recommendations: List[str] = []
        if any(i["type"] == "debug_certificate" for i in indicators):
            recommendations.append(
                "APK is signed with debug certificate - verify authenticity before analysis"
            )
        if any(i["type"] == "repack_tool_artifact" for i in indicators):
            recommendations.append("Repackaging tool artifacts found - APK may have been modified")
        if any(i["type"] == "v1_only_signature" for i in indicators):
            recommendations.append("Upgrade to V2/V3 APK Signature Scheme for tamper protection")
        if any(i["type"] == "debuggable_enabled" for i in indicators):
            recommendations.append("Remove android:debuggable=true for production builds")

        return {
            "indicators": indicators,
            "indicator_count": len(indicators),
            "repackaged_likely": repackaged_likely,
            "risk_level": risk_level,
            "dex_count": len(
                [e for e in zipfile.ZipFile(apk_path).namelist() if e.endswith(".dex")]
            ),
            "has_certificate": bool(cert_data),
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("detect_apk_repackaging failed: %s", e)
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
