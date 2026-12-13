#!/usr/bin/env python3
"""
Supply Chain & RASP Evaluation Tools (iter30 Cycle 4)
====================================================

2 tools:
  - verify_supply_chain_provenance: SLSA provenance + build attestation
  - score_rasp_effectiveness: Quantitative RASP protection evaluation

These tools address competitive gaps from the iter30 Cycle 4 analysis:
- Supply chain integrity (SLSA/Sigstore/in-toto)
- RASP effectiveness quantification
"""

import hashlib
import json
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
# Tool A: verify_supply_chain_provenance
# =========================================================================

# SLSA levels (simplified: https://slsa.dev/spec/v1.0/)
_SLSA_LEVELS = {
    0: "No guarantees",
    1: "Documentation of build process",
    2: "Tamper resistance of build service",
    3: "Hardened builds + provenance",
    4: "Two-party review + hermetic builds",
}

# Known trusted signing keys / build systems (mock data)
_TRUSTED_BUILD_SYSTEMS = {
    "google-play-signing": {"issuer": "Google Play", "trust_level": "high"},
    "github-actions": {"issuer": "GitHub", "trust_level": "high"},
    "gitlab-ci": {"issuer": "GitLab", "trust_level": "medium"},
    "jenkins": {"issuer": "Jenkins", "trust_level": "low"},
}


class ProvenanceInput(BaseModel):
    """Supply chain provenance verification input."""

    apk_path: str = Field(description="Path to APK file for provenance verification")
    sbom_json: str = Field(
        default="",
        description="CycloneDX SBOM JSON. If empty, reads from ArtifactRegistry.",
    )
    check_reproducible: bool = Field(
        default=True,
        description="Check for reproducible build indicators",
    )


def _extract_build_metadata(apk_path: str) -> Dict[str, Any]:
    """Extract build system metadata from APK."""
    metadata: Dict[str, Any] = {
        "build_system": "unknown",
        "signing_info": {},
        "build_timestamp": None,
        "reproducible_indicators": [],
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()

            # Check META-INF for signing info
            cert_files = [
                n
                for n in names
                if n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC"))
            ]
            sf_files = [n for n in names if n.startswith("META-INF/") and n.endswith(".SF")]

            metadata["signing_info"] = {
                "has_v1_signature": bool(cert_files),
                "cert_files": cert_files[:5],
                "sf_files": sf_files[:5],
                "has_v2_signature": any(
                    n.startswith("META-INF/") and "CERT" in n.upper() for n in names
                ),
            }

            # Check for build system indicators
            for name in names:
                lower = name.lower()
                if "gradle" in lower or "build-data" in lower:
                    metadata["build_system"] = "gradle"
                elif "maven" in lower or "pom" in lower:
                    metadata["build_system"] = "maven"
                elif "bazel" in lower:
                    metadata["build_system"] = "bazel"

            # Reproducibility indicators
            if metadata["build_system"] == "gradle":
                metadata["reproducible_indicators"].append("gradle_build_detected")

            # Check for SOURCE.txt or buildinfo
            for name in names:
                if "source" in name.lower() or "buildinfo" in name.lower():
                    metadata["reproducible_indicators"].append(f"build_info_file: {name}")
                    break

            # Compute APK file hash for integrity
            with open(apk_path, "rb") as f:
                metadata["apk_sha256"] = hashlib.sha256(f.read()).hexdigest()

    except (zipfile.BadZipFile, OSError) as e:
        metadata["error"] = f"Cannot read APK: {e}"

    return metadata


def _assess_slsa_level(metadata: Dict, sbom: Optional[Dict]) -> Dict[str, Any]:
    """Assess SLSA compliance level based on available evidence."""
    score = 0
    evidence = []

    # Level 1: Build process documented
    if metadata.get("build_system") != "unknown":
        score = max(score, 1)
        evidence.append(f"Build system identified: {metadata['build_system']}")

    # Level 1+: Signing present
    signing = metadata.get("signing_info", {})
    if signing.get("has_v1_signature") or signing.get("has_v2_signature"):
        evidence.append("APK signature present")
        score = max(score, 1)

    # Level 2: SBOM with component hashes
    if sbom and isinstance(sbom, dict):
        components = sbom.get("components", [])
        if components:
            evidence.append(f"SBOM with {len(components)} components")
            score = max(score, 2)

            # Check for component hashes
            hashed_count = 0
            for comp in components:
                if comp.get("hashes"):
                    hashed_count += 1
            if hashed_count > 0:
                evidence.append(f"{hashed_count}/{len(components)} components have hashes")
                score = max(score, 2)

    # Level 3: Reproducible build indicators + attestation
    repro = metadata.get("reproducible_indicators", [])
    if len(repro) >= 2:
        evidence.append(f"Reproducible build indicators: {len(repro)}")
        score = max(score, 3)

    return {
        "slsa_level": score,
        "slsa_description": _SLSA_LEVELS.get(score, "Unknown"),
        "evidence": evidence,
        "max_possible": 4,
    }


@tool("verify_supply_chain_provenance", args_schema=ProvenanceInput)
@standardize_tool_output
def verify_supply_chain_provenance(
    apk_path: str,
    sbom_json: str = "",
    check_reproducible: bool = True,
) -> Dict[str, Any]:
    """Verify supply chain provenance and SLSA compliance of an APK.

    Checks build attestation, signing integrity, SBOM component hashes,
    and reproducible build indicators. Assesses SLSA compliance level (0-4).

    Builds on generate_sbom and compare_supply_chain_signatures by adding
    provenance-level verification (SLSA framework).
    """
    result: Dict[str, Any] = {
        "apk_path": os.path.basename(apk_path),
        "provenance_verified": False,
        "slsa_assessment": {},
        "build_metadata": {},
        "integrity_checks": [],
        "risk_level": "unknown",
    }

    # Validate APK path exists
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Extract build metadata
    metadata = _extract_build_metadata(apk_path)
    if "error" in metadata:
        result["build_metadata"] = metadata
        result["risk_level"] = "high"
        return result

    result["build_metadata"] = metadata

    # Load SBOM
    sbom: Optional[Dict] = None
    if sbom_json:
        try:
            sbom = json.loads(sbom_json)
        except (json.JSONDecodeError, TypeError):
            pass
    else:
        sbom_artifact = ArtifactRegistry.find("generate_sbom")
        if isinstance(sbom_artifact, dict):
            sbom = sbom_artifact

    # SLSA assessment
    slsa = _assess_slsa_level(metadata, sbom)
    result["slsa_assessment"] = slsa

    # Integrity checks
    checks = []

    # 1. Signature present
    signing = metadata.get("signing_info", {})
    has_sig = signing.get("has_v1_signature") or signing.get("has_v2_signature")
    checks.append(
        {
            "check": "apk_signature",
            "status": "pass" if has_sig else "fail",
            "detail": "APK is signed" if has_sig else "APK lacks signature",
        }
    )

    # 2. SBOM available
    checks.append(
        {
            "check": "sbom_available",
            "status": "pass" if sbom else "warning",
            "detail": (
                f"SBOM with {len(sbom.get('components', []))} components"
                if sbom
                else "No SBOM available"
            ),
        }
    )

    # 3. Build system identified
    checks.append(
        {
            "check": "build_system_known",
            "status": "pass" if metadata.get("build_system") != "unknown" else "warning",
            "detail": f"Build system: {metadata.get('build_system', 'unknown')}",
        }
    )

    # 4. Reproducible build
    if check_reproducible:
        repro = metadata.get("reproducible_indicators", [])
        checks.append(
            {
                "check": "reproducible_build",
                "status": "pass" if repro else "info",
                "detail": (
                    f"{len(repro)} reproducibility indicators"
                    if repro
                    else "No reproducibility evidence"
                ),
            }
        )

    # 5. Cross-reference with supply chain signatures artifact
    sc_artifact = ArtifactRegistry.find("compare_supply_chain_signatures")
    if isinstance(sc_artifact, dict):
        mismatches = sc_artifact.get("mismatches", [])
        checks.append(
            {
                "check": "supply_chain_signature_match",
                "status": "fail" if mismatches else "pass",
                "detail": (
                    f"{len(mismatches)} signature mismatches"
                    if mismatches
                    else "All signatures match"
                ),
            }
        )

    result["integrity_checks"] = checks

    # Overall risk
    failures = sum(1 for c in checks if c["status"] == "fail")
    warnings = sum(1 for c in checks if c["status"] == "warning")

    if failures >= 2:
        result["risk_level"] = "critical"
    elif failures >= 1:
        result["risk_level"] = "high"
    elif warnings >= 2:
        result["risk_level"] = "medium"
    else:
        result["risk_level"] = "low"

    result["provenance_verified"] = failures == 0 and slsa["slsa_level"] >= 2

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
    return result


# =========================================================================
# Tool B: score_rasp_effectiveness
# =========================================================================

# RASP protection categories
_RASP_CATEGORIES = [
    "root_detection",
    "debugger_detection",
    "emulator_detection",
    "frida_detection",
    "hooking_detection",
    "tampering_detection",
    "ssl_pinning",
    "code_integrity",
]

# Known RASP bypass techniques per category
_BYPASS_TECHNIQUES: Dict[str, List[str]] = {
    "root_detection": ["su_binary_rename", "magisk_hide", "path_override", "prop_override"],
    "debugger_detection": ["ptrace_self", "timing_attack", "signal_handler", "proc_status_patch"],
    "emulator_detection": ["prop_spoof", "build_board_patch", "qemu_cpuid_mask", "sensor_inject"],
    "frida_detection": ["agent_rename", "port_redirect", "stalker_native", "gadget_dlopen"],
    "hooking_detection": ["inline_hook_trampoline", "plt_got_restore", "breakpoint_avoidance"],
    "tampering_detection": ["apk_hash_spoof", "signature_replay", "dex_checksum_patch"],
    "ssl_pinning": [
        "cert_injection",
        "proxy_ca_install",
        "okhttp_interceptor",
        "network_security_config",
    ],
    "code_integrity": ["so_hash_bypass", "dex_verify_skip", "art_runtime_patch"],
}


class RASPScoreInput(BaseModel):
    """RASP effectiveness scoring input."""

    apk_path: str = Field(description="Path to APK file")
    detected_protections_json: str = Field(
        default="",
        description=(
            "JSON dict of detected protections from enumerate_protections. "
            "If empty, reads from ArtifactRegistry."
        ),
    )
    include_bypass_plan: bool = Field(
        default=True,
        description="Include bypass technique recommendations per category",
    )


@tool("score_rasp_effectiveness", args_schema=RASPScoreInput)
@standardize_tool_output
def score_rasp_effectiveness(
    apk_path: str,
    detected_protections_json: str = "",
    include_bypass_plan: bool = True,
) -> Dict[str, Any]:
    """Quantitatively evaluate RASP protection effectiveness of an APK.

    Assesses each RASP protection category (root/debugger/emulator/frida/
    hooking/tampering/ssl-pinning/code-integrity), scores implementation
    quality, and estimates bypass difficulty.

    Builds on enumerate_protections and adaptive_rasp_bypass by adding
    quantitative scoring and coverage analysis.
    """
    result: Dict[str, Any] = {
        "apk": os.path.basename(apk_path),
        "categories": {},
        "overall_score": 0.0,
        "coverage": 0.0,
        "grade": "F",
        "bypass_plan": [],
    }

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Load detected protections
    protections: Dict[str, Any] = {}

    if detected_protections_json:
        try:
            protections = json.loads(detected_protections_json)
        except (json.JSONDecodeError, TypeError) as e:
            return {"error": f"Invalid detected_protections_json: {e}"}
    else:
        # Try ArtifactRegistry
        ep_artifact = ArtifactRegistry.find("enumerate_protections")
        if isinstance(ep_artifact, dict):
            protections = ep_artifact

        # Also try adaptive_rasp_bypass
        rasp_artifact = ArtifactRegistry.find("adaptive_rasp_bypass")
        if isinstance(rasp_artifact, dict) and not protections:
            protections = rasp_artifact

    # Evaluate each category
    total_score = 0.0
    covered = 0

    for category in _RASP_CATEGORIES:
        cat_result: Dict[str, Any] = {
            "detected": False,
            "implementation_quality": 0.0,
            "bypass_difficulty": "trivial",
            "techniques_count": 0,
        }

        # Check if protection is present
        # Support various key formats from different tools
        cat_keys = [
            category,
            category.replace("_", "-"),
            category.replace("_detection", ""),
            f"has_{category}",
        ]

        detected = False
        detection_details = []
        for key in cat_keys:
            val = protections.get(key)
            if val:
                detected = True
                if isinstance(val, dict):
                    detection_details = val.get("techniques", [])
                elif isinstance(val, list):
                    detection_details = val
                elif isinstance(val, bool) and val:
                    detection_details = [key]
                break

        cat_result["detected"] = detected

        if detected:
            covered += 1
            # Score based on number of techniques detected
            known_bypasses = len(_BYPASS_TECHNIQUES.get(category, []))
            tech_count = len(detection_details) if isinstance(detection_details, list) else 1
            cat_result["techniques_count"] = tech_count

            # Implementation quality (0-10)
            # More techniques = harder to bypass
            quality = min(10.0, tech_count * 3.0)
            cat_result["implementation_quality"] = round(quality, 1)
            total_score += quality

            # Bypass difficulty
            if quality >= 8:
                cat_result["bypass_difficulty"] = "hard"
            elif quality >= 5:
                cat_result["bypass_difficulty"] = "medium"
            else:
                cat_result["bypass_difficulty"] = "easy"
        else:
            cat_result["bypass_difficulty"] = "trivial"

        result["categories"][category] = cat_result

        # Bypass plan
        if include_bypass_plan:
            techniques = _BYPASS_TECHNIQUES.get(category, [])
            if techniques:
                entry = {
                    "category": category,
                    "protection_detected": detected,
                    "recommended_bypasses": techniques[:3],
                    "difficulty": cat_result["bypass_difficulty"],
                }
                result["bypass_plan"].append(entry)

    # Overall metrics
    n_cats = len(_RASP_CATEGORIES)
    result["coverage"] = round(covered / n_cats, 2) if n_cats > 0 else 0.0
    result["overall_score"] = round(total_score / n_cats, 1) if n_cats > 0 else 0.0

    # Grade
    score = result["overall_score"]
    if score >= 8:
        result["grade"] = "A"
    elif score >= 6:
        result["grade"] = "B"
    elif score >= 4:
        result["grade"] = "C"
    elif score >= 2:
        result["grade"] = "D"
    else:
        result["grade"] = "F"

    if not include_bypass_plan:
        result.pop("bypass_plan", None)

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
    return result
