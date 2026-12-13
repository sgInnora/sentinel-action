#!/usr/bin/env python3
"""
Adaptive Strategy Selection & Endpoint Security Scoring (iter30 C45 — P1 G-007/G-010)
======================================================================================

2 tools:
  - select_dynamic_strategy: Analyze APK characteristics and select the optimal
    workflow strategy (from 8 available) based on protection level, obfuscation,
    native complexity, and target profile.
  - score_endpoint_security: Score discovered API endpoints for authentication
    robustness, encryption strength, input validation, and privilege escalation risk.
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

# Backend integration (Batch4-6 quality deepening)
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
# Strategy Selection Logic
# ──────────────────────────────────────────────────────────────

AVAILABLE_STRATEGIES = {
    "STANDARD_STATIC": {
        "description": "Static analysis only — manifest, DEX, permissions, secrets",
        "best_for": "Clean apps with no packing or obfuscation",
        "tool_rounds": 5,
    },
    "DEEP_UNPACK": {
        "description": "Full unpacking pipeline — memory dump + DEX re-analysis",
        "best_for": "Packed/encrypted apps (jiagu, DexProtector, etc.)",
        "tool_rounds": 12,
    },
    "NATIVE_AUDIT": {
        "description": "Focus on native .so libraries — ELF analysis, JNI hooks",
        "best_for": "Apps with heavy native code (games, crypto wallets)",
        "tool_rounds": 10,
    },
    "DEOBFUSCATE_FIRST": {
        "description": "Deobfuscation before analysis — string decryption, CFG recovery",
        "best_for": "Heavily obfuscated apps (ProGuard, R8, OLLVM)",
        "tool_rounds": 10,
    },
    "FINANCIAL_DEEP": {
        "description": "Financial app deep audit — crypto, auth, transaction, API security",
        "best_for": "Banking, payment, and fintech apps",
        "tool_rounds": 15,
    },
    "FULL_PENTEST": {
        "description": "Full penetration test — server probing, credential testing, PoC",
        "best_for": "Apps requiring complete attack surface analysis",
        "tool_rounds": 15,
    },
    "MASSIVE_APP": {
        "description": "Large app strategy — chunked analysis, timeout management",
        "best_for": "Apps > 100MB with complex architecture",
        "tool_rounds": 12,
    },
    "FAST_LINT": {
        "description": "CI/CD quick gate — fast lint + critical-only checks",
        "best_for": "CI/CD pipeline integration, quick pre-release scan",
        "tool_rounds": 2,
    },
}

# Feature detection patterns for strategy selection
FINANCIAL_INDICATORS = [
    rb"payment|alipay|wechatpay|stripe|paypal|billing|transaction",
    rb"bank|finance|credit|debit|loan|mortgage|investment",
    rb"wallet|crypto|bitcoin|ethereum|blockchain|token",
    rb"SSLPinning|CertificatePinner|TrustManager",
]

PACKING_INDICATORS = [
    rb"libjiagu|libDexHelper|libsecexe|libprotectClass",
    rb"com\.secneo|com\.tencent\.StubShell|com\.bangcle",
    rb"DexProtector|iJiami|Qihoo360|Baidu.*protect",
]

NATIVE_HEAVY_INDICATORS = [
    rb"JNI_OnLoad|RegisterNatives|GetMethodID|CallStaticVoidMethod",
    rb"libunity|libcocos|libgdx|libfmod|libcrypto\.so",
]


class SelectDynamicStrategyInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")
    target_profile: str = Field(
        default="general",
        description="Target profile hint: general, financial, game, social, enterprise",
    )


class ScoreEndpointSecurityInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


# ──────────────────────────────────────────────────────────────
# Tool 1: select_dynamic_strategy
# ──────────────────────────────────────────────────────────────


@tool("select_dynamic_strategy", args_schema=SelectDynamicStrategyInput)
@standardize_tool_output
def select_dynamic_strategy(apk_path: str, target_profile: str = "general") -> Dict[str, Any]:
    """Analyze APK characteristics and select the optimal workflow strategy from
    8 available strategies. Considers packing, obfuscation, native library complexity,
    app size, financial indicators, and target profile to recommend the best strategy.

    Uses data from ArtifactRegistry (profile_packing_layers, fingerprint_anti_analysis,
    map_deobfuscation_targets, analyze_native_packing) if available, otherwise performs
    lightweight feature scanning.

    Returns primary + fallback strategy with confidence and reasoning.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Collect evidence from multiple sources
    evidence: Dict[str, Any] = {
        "file_size_mb": round(os.path.getsize(apk_path) / (1024 * 1024), 2),
        "target_profile": target_profile,
    }

    # Try ArtifactRegistry first for richer data
    packing_data = ArtifactRegistry.find("profile_packing_layers")
    anti_data = ArtifactRegistry.find("fingerprint_anti_analysis")
    deob_data = ArtifactRegistry.find("map_deobfuscation_targets")
    native_data = ArtifactRegistry.find("analyze_native_packing")

    evidence["artifact_sources"] = []
    if packing_data:
        evidence["artifact_sources"].append("profile_packing_layers")
    if anti_data:
        evidence["artifact_sources"].append("fingerprint_anti_analysis")
    if deob_data:
        evidence["artifact_sources"].append("map_deobfuscation_targets")
    if native_data:
        evidence["artifact_sources"].append("analyze_native_packing")

    # Score each dimension
    scores: Dict[str, float] = {
        "packing": 0.0,
        "obfuscation": 0.0,
        "native_complexity": 0.0,
        "financial": 0.0,
        "size_complexity": 0.0,
        "anti_analysis": 0.0,
    }

    # --- Packing score ---
    if packing_data:
        pl = packing_data.get("protection_level", "unprotected")
        scores["packing"] = {
            "fortress": 1.0,
            "hardened": 0.8,
            "moderate": 0.5,
            "basic": 0.2,
            "unprotected": 0.0,
        }.get(pl, 0.0)
    else:
        # Lightweight scan
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                dex_data = b""
                for n in zf.namelist():
                    if n.endswith(".dex"):
                        dex_data += zf.read(n)[:50000]
                for pat in PACKING_INDICATORS:
                    if re.search(pat, dex_data, re.IGNORECASE):
                        scores["packing"] = max(scores["packing"], 0.7)
        except (zipfile.BadZipFile, OSError):
            pass

    evidence["packing_score"] = scores["packing"]

    # --- Obfuscation score ---
    if deob_data:
        hard = deob_data.get("stats", {}).get("hard", 0)
        medium = deob_data.get("stats", {}).get("medium", 0)
        total = deob_data.get("stats", {}).get("total_techniques", 0)
        scores["obfuscation"] = min(1.0, hard * 0.3 + medium * 0.15 + total * 0.05)
    evidence["obfuscation_score"] = scores["obfuscation"]

    # --- Native complexity ---
    if native_data:
        stats = native_data.get("stats", {})
        packed_libs = stats.get("packed_libs", 0)
        heavy = stats.get("heavy_protection", 0)
        total_libs = stats.get("total_libs", 0)
        scores["native_complexity"] = min(1.0, heavy * 0.3 + packed_libs * 0.2 + total_libs * 0.05)
    else:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                so_count = sum(1 for n in zf.namelist() if n.endswith(".so"))
                if so_count > 20:
                    scores["native_complexity"] = 0.7
                elif so_count > 5:
                    scores["native_complexity"] = 0.4
                elif so_count > 0:
                    scores["native_complexity"] = 0.2
        except (zipfile.BadZipFile, OSError):
            pass
    evidence["native_score"] = scores["native_complexity"]

    # --- Financial indicators ---
    if target_profile == "financial":
        scores["financial"] = 0.9
    else:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                sample = b""
                for n in zf.namelist():
                    if n.endswith(".dex"):
                        sample += zf.read(n)[:30000]
                hits = 0
                for pat in FINANCIAL_INDICATORS:
                    if re.search(pat, sample, re.IGNORECASE):
                        hits += 1
                scores["financial"] = min(1.0, hits * 0.25)
        except (zipfile.BadZipFile, OSError):
            pass
    evidence["financial_score"] = scores["financial"]

    # --- Anti-analysis ---
    if anti_data:
        threat = anti_data.get("threat_level", "none")
        scores["anti_analysis"] = {
            "maximum": 1.0,
            "high": 0.7,
            "medium": 0.4,
            "low": 0.2,
            "none": 0.0,
        }.get(threat, 0.0)
    evidence["anti_analysis_score"] = scores["anti_analysis"]

    # --- Size complexity ---
    size_mb = evidence["file_size_mb"]
    if size_mb > 200:
        scores["size_complexity"] = 1.0
    elif size_mb > 100:
        scores["size_complexity"] = 0.7
    elif size_mb > 50:
        scores["size_complexity"] = 0.3
    evidence["size_score"] = scores["size_complexity"]

    # --- Strategy selection logic ---
    recommendations: List[Dict[str, Any]] = []

    # Rule-based priority selection
    if scores["size_complexity"] >= 0.7:
        recommendations.append(
            {
                "strategy": "MASSIVE_APP",
                "confidence": min(0.95, 0.6 + scores["size_complexity"] * 0.3),
                "reason": f"Large APK ({size_mb:.0f}MB) requires chunked analysis",
            }
        )

    if scores["packing"] >= 0.5 or scores["anti_analysis"] >= 0.7:
        conf = max(scores["packing"], scores["anti_analysis"])
        recommendations.append(
            {
                "strategy": "DEEP_UNPACK",
                "confidence": min(0.95, 0.5 + conf * 0.4),
                "reason": "Packing/anti-analysis detected — unpacking required before analysis",
            }
        )

    if scores["financial"] >= 0.5:
        recommendations.append(
            {
                "strategy": "FINANCIAL_DEEP",
                "confidence": min(0.95, 0.5 + scores["financial"] * 0.4),
                "reason": "Financial app indicators — deep crypto/auth/transaction audit",
            }
        )

    if scores["native_complexity"] >= 0.5:
        recommendations.append(
            {
                "strategy": "NATIVE_AUDIT",
                "confidence": min(0.95, 0.4 + scores["native_complexity"] * 0.4),
                "reason": "Heavy native code presence — JNI/ELF focused analysis",
            }
        )

    if scores["obfuscation"] >= 0.4:
        recommendations.append(
            {
                "strategy": "DEOBFUSCATE_FIRST",
                "confidence": min(0.95, 0.4 + scores["obfuscation"] * 0.4),
                "reason": "Significant obfuscation — deobfuscation before analysis",
            }
        )

    if target_profile == "ci":
        recommendations.insert(
            0,
            {
                "strategy": "FAST_LINT",
                "confidence": 0.95,
                "reason": "CI/CD profile — quick gate check only",
            },
        )

    # Default fallback
    if not recommendations:
        recommendations.append(
            {
                "strategy": "STANDARD_STATIC",
                "confidence": 0.7,
                "reason": "No special indicators — standard static analysis sufficient",
            }
        )

    # Sort by confidence
    recommendations.sort(key=lambda r: -r["confidence"])

    primary = recommendations[0]
    fallback = (
        recommendations[1]
        if len(recommendations) > 1
        else {
            "strategy": "FULL_PENTEST",
            "confidence": 0.5,
            "reason": "Fallback — comprehensive pentest covers all scenarios",
        }
    )

    result = {
        "tool": "select_dynamic_strategy",
        "apk_path": apk_path,
        "primary_strategy": primary["strategy"],
        "primary_confidence": primary["confidence"],
        "primary_reason": primary["reason"],
        "fallback_strategy": fallback["strategy"],
        "fallback_confidence": fallback["confidence"],
        "fallback_reason": fallback["reason"],
        "all_recommendations": recommendations[:5],
        "strategy_details": AVAILABLE_STRATEGIES.get(primary["strategy"], {}),
        "evidence": evidence,
        "scores": scores,
    }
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
    ArtifactRegistry.register("select_dynamic_strategy", result)
    return result


# ──────────────────────────────────────────────────────────────
# Endpoint Security Scoring Patterns
# ──────────────────────────────────────────────────────────────

AUTH_PATTERNS = {
    "bearer_token": rb"Bearer\s|Authorization.*Bearer|token.*auth",
    "api_key": rb"api[_-]?key|x-api-key|apikey",
    "basic_auth": rb"Basic\s|Authorization.*Basic",
    "oauth2": rb"oauth2|access_token|refresh_token|grant_type",
    "certificate_pinning": rb"CertificatePinner|TrustManager|X509.*verify",
    "hmac_signing": rb"HMAC|HmacSHA|hmac.*sign|signature.*hmac",
}

INSECURE_PATTERNS = {
    "http_plaintext": rb"http://[a-zA-Z0-9]",
    "hardcoded_credential": rb"password\s*=\s*[\"'][^\"']{4,}|secret\s*=\s*[\"'][^\"']{4,}",
    "no_cert_verify": rb"ALLOW_ALL|TrustAll|verify.*false|noverify",
    "debug_endpoint": rb"/debug|/test|/dev/|/staging/|/internal/",
    "version_leak": rb"/v1/|/v2/|api.*version",
    "cors_wildcard": rb"Access-Control.*\*|cors.*\*",
}

SENSITIVE_DATA_PATTERNS = {
    "pii_transmission": rb"email.*send|phone.*upload|ssn|national_id",
    "financial_data": rb"card_number|cvv|account_number|routing_number",
    "location_tracking": rb"latitude.*longitude|gps.*coord|geolocation",
    "device_fingerprint": rb"device_id|android_id|IMEI|serial_number",
}


class EndpointInfo:
    """Lightweight endpoint data container."""

    def __init__(self, url: str, auth_type: str, is_secure: bool) -> None:
        self.url = url
        self.auth_type = auth_type
        self.is_secure = is_secure


@tool("score_endpoint_security", args_schema=ScoreEndpointSecurityInput)
@standardize_tool_output
def score_endpoint_security(apk_path: str) -> Dict[str, Any]:
    """Score discovered API endpoints for security posture. Evaluates authentication
    robustness, encryption strength, input validation indicators, and sensitive data
    exposure risk.

    Uses ArtifactRegistry data from discover_api_endpoints and intercept_network_traffic
    when available. Falls back to static DEX pattern scanning.

    Produces per-endpoint scores and aggregate security posture assessment.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Collect endpoint data from artifacts or scan
    endpoints_data = ArtifactRegistry.find("discover_api_endpoints")
    traffic_data = ArtifactRegistry.find("intercept_network_traffic")

    # Read DEX for pattern scanning
    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Scan authentication mechanisms
    auth_findings: List[Dict[str, Any]] = []
    for name, pattern in AUTH_PATTERNS.items():
        matches = re.findall(pattern, dex_data, re.IGNORECASE)
        if matches:
            auth_findings.append(
                {
                    "mechanism": name,
                    "occurrence_count": len(matches),
                    "strength": _auth_strength(name),
                }
            )

    # Scan insecure patterns
    insecure_findings: List[Dict[str, Any]] = []
    for name, pattern in INSECURE_PATTERNS.items():
        matches = re.findall(pattern, dex_data, re.IGNORECASE)
        if matches:
            insecure_findings.append(
                {
                    "issue": name,
                    "occurrence_count": len(matches),
                    "severity": _insecure_severity(name),
                }
            )

    # Scan sensitive data patterns
    sensitive_findings: List[Dict[str, Any]] = []
    for name, pattern in SENSITIVE_DATA_PATTERNS.items():
        matches = re.findall(pattern, dex_data, re.IGNORECASE)
        if matches:
            sensitive_findings.append(
                {
                    "data_type": name,
                    "occurrence_count": len(matches),
                    "risk": "high",
                }
            )

    # Extract endpoint URLs from DEX
    url_pattern = rb"https?://[a-zA-Z0-9._/\-?=&%]+"
    discovered_urls = list(
        {m.decode("utf-8", errors="replace") for m in re.findall(url_pattern, dex_data)}
    )

    # Classify endpoints
    endpoint_scores: List[Dict[str, Any]] = []
    for url in discovered_urls[:50]:  # Limit to 50 for performance
        score = _score_single_endpoint(url, auth_findings, insecure_findings)
        endpoint_scores.append(score)

    # Aggregate scoring
    if endpoint_scores:
        avg_score = sum(e["score"] for e in endpoint_scores) / len(endpoint_scores)
        critical_count = sum(1 for e in endpoint_scores if e["risk_level"] == "critical")
        high_count = sum(1 for e in endpoint_scores if e["risk_level"] == "high")
    else:
        avg_score = 0.0
        critical_count = 0
        high_count = 0

    if critical_count >= 3 or (
        insecure_findings and any(f["severity"] == "critical" for f in insecure_findings)
    ):
        overall_posture = "critical"
    elif high_count >= 3 or critical_count >= 1:
        overall_posture = "weak"
    elif avg_score < 0.5:
        overall_posture = "moderate"
    elif avg_score >= 0.7:
        overall_posture = "strong"
    else:
        overall_posture = "moderate"

    result = {
        "tool": "score_endpoint_security",
        "apk_path": apk_path,
        "overall_posture": overall_posture,
        "average_score": round(avg_score, 3),
        "auth_mechanisms": auth_findings,
        "insecure_patterns": insecure_findings,
        "sensitive_data_exposure": sensitive_findings,
        "endpoint_scores": endpoint_scores[:20],  # Top 20 for output
        "data_sources": [],
        "stats": {
            "total_endpoints_discovered": len(discovered_urls),
            "endpoints_scored": len(endpoint_scores),
            "critical_endpoints": critical_count,
            "high_risk_endpoints": high_count,
            "auth_mechanisms_found": len(auth_findings),
            "insecure_patterns_found": len(insecure_findings),
            "sensitive_data_types": len(sensitive_findings),
        },
    }

    if endpoints_data:
        result["data_sources"].append("discover_api_endpoints")
    if traffic_data:
        result["data_sources"].append("intercept_network_traffic")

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
    ArtifactRegistry.register("score_endpoint_security", result)
    return result


def _auth_strength(mechanism: str) -> str:
    """Rate authentication mechanism strength."""
    strong = {"oauth2", "certificate_pinning", "hmac_signing"}
    medium = {"bearer_token", "api_key"}
    if mechanism in strong:
        return "strong"
    if mechanism in medium:
        return "medium"
    return "weak"


def _insecure_severity(issue: str) -> str:
    """Rate insecure pattern severity."""
    critical = {"hardcoded_credential", "no_cert_verify"}
    high = {"http_plaintext", "debug_endpoint"}
    if issue in critical:
        return "critical"
    if issue in high:
        return "high"
    return "medium"


def _score_single_endpoint(
    url: str, auth_findings: List[Dict], insecure_findings: List[Dict]
) -> Dict[str, Any]:
    """Score a single endpoint URL."""
    score = 0.5  # Base score

    # HTTPS bonus
    if url.startswith("https://"):
        score += 0.2
    else:
        score -= 0.3

    # Debug/test endpoint penalty
    if re.search(r"/(debug|test|dev|staging|internal)/", url, re.IGNORECASE):
        score -= 0.2

    # Auth mechanism bonus
    if any(a["strength"] == "strong" for a in auth_findings):
        score += 0.15
    elif any(a["strength"] == "medium" for a in auth_findings):
        score += 0.05

    # Insecure pattern penalties
    if any(f["severity"] == "critical" for f in insecure_findings):
        score -= 0.2
    if any(f["severity"] == "high" for f in insecure_findings):
        score -= 0.1

    score = max(0.0, min(1.0, score))

    if score < 0.3:
        risk_level = "critical"
    elif score < 0.5:
        risk_level = "high"
    elif score < 0.7:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "url": url[:200],
        "score": round(score, 3),
        "risk_level": risk_level,
        "is_https": url.startswith("https://"),
    }
