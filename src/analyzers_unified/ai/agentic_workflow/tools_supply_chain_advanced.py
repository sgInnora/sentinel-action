#!/usr/bin/env python3
"""
Supply Chain Advanced Tools (iter30 Cycle 5)
=============================================

2 tools:
  - detect_dependency_confusion: Detect dependency confusion attack vectors
  - analyze_certificate_transparency: Certificate chain & transparency analysis

Builds on existing tools:
  - generate_sbom → component list for package name checks
  - verify_apk_signature → signing info base
  - compare_supply_chain_signatures → signature history
"""

import hashlib
import json
import logging
import os
import re
import struct
import zipfile
from typing import Any, Dict, List, Optional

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
# Tool A: detect_dependency_confusion
# =========================================================================

# Known public Maven Central top-level group IDs (common prefixes)
_PUBLIC_GROUP_PREFIXES = frozenset(
    [
        "com.google",
        "com.squareup",
        "com.facebook",
        "com.github",
        "org.apache",
        "org.jetbrains",
        "org.json",
        "org.slf4j",
        "io.reactivex",
        "io.netty",
        "io.grpc",
        "io.ktor",
        "androidx",
        "com.android",
        "com.airbnb",
        "com.alibaba",
        "com.tencent",
        "com.bytedance",
        "com.huawei",
        "com.baidu",
        "com.twitter",
        "com.stripe",
        "com.paypal",
        "com.braintree",
        "com.jakewharton",
        "com.fasterxml",
        "com.amazonaws",
        "net.bytebuddy",
        "junit",
        "org.mockito",
        "org.robolectric",
    ]
)

# Known risky repo patterns (outdated/insecure)
_RISKY_REPOS = {
    "jcenter": {
        "pattern": re.compile(r"jcenter\s*\(\s*\)", re.IGNORECASE),
        "risk": "high",
        "reason": "JCenter is deprecated since Feb 2021 and could be hijacked",
    },
    "jitpack": {
        "pattern": re.compile(r"maven\s*\{[^}]*jitpack\.io", re.IGNORECASE | re.DOTALL),
        "risk": "medium",
        "reason": "JitPack builds from arbitrary GitHub repos — supply chain risk",
    },
    "http_repo": {
        "pattern": re.compile(r"url\s*[=(\'\" ]\s*['\"]?http://", re.IGNORECASE),
        "risk": "critical",
        "reason": "HTTP Maven repo is vulnerable to MITM attacks",
    },
}

# Patterns for internal/private repo indicators
_INTERNAL_REPO_PATTERNS = [
    re.compile(
        r"url\s*[=(\s'\"]\s*['\"]?https?://[^'\"]*(?:nexus|artifactory|jfrog|internal|private|corp)",
        re.IGNORECASE,
    ),
    re.compile(r"maven\s*\{[^}]*credentials\s*\{", re.IGNORECASE | re.DOTALL),
]

# Gradle dependency declaration pattern
_GRADLE_DEP_PATTERN = re.compile(
    r"(?:implementation|api|compile|runtimeOnly|compileOnly)\s*[( ]['\"]"
    r"([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):([a-zA-Z0-9._+-]+)['\"]",
)


def _find_repositories_block(content: str) -> List[str]:
    """Find repositories blocks handling nested braces."""
    blocks = []
    pattern = re.compile(r"repositories\s*\{", re.IGNORECASE)
    for m in pattern.finditer(content):
        start = m.end()
        depth = 1
        pos = start
        while pos < len(content) and depth > 0:
            if content[pos] == "{":
                depth += 1
            elif content[pos] == "}":
                depth -= 1
            pos += 1
        if depth == 0:
            blocks.append(content[start : pos - 1])
    return blocks


class DepConfusionInput(BaseModel):
    """Dependency confusion detection input."""

    apk_path: str = Field(description="Path to APK file for dependency confusion analysis")
    check_public_registry: bool = Field(
        default=True,
        description="Check if internal package names collide with public registries",
    )


def _extract_gradle_from_apk(apk_path: str) -> Dict[str, str]:
    """Extract Gradle/build config files from APK."""
    configs: Dict[str, str] = {}
    gradle_names = {
        "build.gradle",
        "settings.gradle",
        "gradle.properties",
        "build-data.properties",
        "local.properties",
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                basename = os.path.basename(name).lower()
                if basename in {n.lower() for n in gradle_names}:
                    try:
                        raw = zf.read(name)
                        configs[name] = raw.decode("utf-8", errors="replace")
                    except Exception:
                        pass
                # Also extract META-INF build info
                if name.startswith("META-INF/") and (
                    "build" in name.lower() or "gradle" in name.lower()
                ):
                    try:
                        raw = zf.read(name)
                        configs[name] = raw.decode("utf-8", errors="replace")
                    except Exception:
                        pass
    except (zipfile.BadZipFile, OSError):
        pass

    return configs


def _analyze_repo_ordering(content: str) -> List[Dict[str, Any]]:
    """Analyze repository declaration ordering for confusion risks."""
    issues = []

    for block in _find_repositories_block(content):
        repos_in_order = []

        # Detect repo types in order
        mc_match = re.search(r"mavenCentral\s*\(\s*\)", block, re.IGNORECASE)
        if mc_match:
            repos_in_order.append(("mavenCentral", mc_match.start()))
        g_match = re.search(r"google\s*\(\s*\)", block, re.IGNORECASE)
        if g_match:
            repos_in_order.append(("google", g_match.start()))
        for pattern in _INTERNAL_REPO_PATTERNS:
            m = pattern.search(block)
            if m:
                repos_in_order.append(("internal", m.start()))
                break

        repos_in_order.sort(key=lambda x: x[1])
        repo_names = [r[0] for r in repos_in_order]

        # Risk: public repos listed before internal
        if "internal" in repo_names:
            internal_idx = repo_names.index("internal")
            public_before = [
                r for r in repo_names[:internal_idx] if r in ("mavenCentral", "google")
            ]
            if public_before:
                issues.append(
                    {
                        "type": "repo_ordering",
                        "severity": "high",
                        "description": (
                            f"Public repos ({', '.join(public_before)}) declared before internal repo. "
                            "Attacker can publish same-name package to public repo with higher version."
                        ),
                        "repos_order": repo_names,
                    }
                )

    return issues


def _check_package_collisions(
    deps: List[Dict[str, str]],
    sbom_components: List[Dict],
) -> List[Dict[str, Any]]:
    """Check for package name collisions between internal and public registries."""
    findings = []

    # Build set of dependency group:artifact pairs
    all_packages = set()
    for dep in deps:
        all_packages.add((dep.get("group", ""), dep.get("artifact", "")))
    for comp in sbom_components:
        name = comp.get("name", "")
        group = comp.get("group", name.rsplit(":", 1)[0] if ":" in name else "")
        artifact = name.rsplit(":", 1)[-1] if ":" in name else name
        all_packages.add((group, artifact))

    for group, artifact in all_packages:
        if not group:
            continue

        # Check if the group ID looks internal/private
        is_potentially_internal = not any(group.startswith(pub) for pub in _PUBLIC_GROUP_PREFIXES)

        if is_potentially_internal and group and artifact:
            # Internal package that could be confused with public
            findings.append(
                {
                    "type": "potential_confusion",
                    "severity": "medium",
                    "group_id": group,
                    "artifact_id": artifact,
                    "description": (
                        f"Package '{group}:{artifact}' uses non-standard group ID. "
                        "If this is an internal package, ensure private repo is "
                        "configured with higher priority than public repos."
                    ),
                }
            )

    return findings


@tool("detect_dependency_confusion", args_schema=DepConfusionInput)
@standardize_tool_output
def detect_dependency_confusion(
    apk_path: str,
    check_public_registry: bool = True,
) -> Dict[str, Any]:
    """Detect dependency confusion attack vectors in an APK's build configuration.

    Analyzes Gradle configurations, repository ordering, and package naming
    to identify supply chain risks from dependency confusion attacks.

    Checks:
    1. Repository ordering (public vs private priority)
    2. Deprecated/risky repositories (JCenter, HTTP repos)
    3. Internal package name collision with public registries
    4. Exposed internal repository URLs in APK
    """
    result: Dict[str, Any] = {
        "apk": os.path.basename(apk_path),
        "findings": [],
        "risky_repos": [],
        "repo_ordering_issues": [],
        "internal_packages_at_risk": [],
        "risk_level": "low",
        "total_deps_analyzed": 0,
    }

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Step 1: Extract build configs from APK
    configs = _extract_gradle_from_apk(apk_path)

    all_content = "\n".join(configs.values())

    # Step 2: Check for risky repositories
    for repo_id, repo_info in _RISKY_REPOS.items():
        if repo_info["pattern"].search(all_content):
            entry = {
                "repo": repo_id,
                "risk": repo_info["risk"],
                "reason": repo_info["reason"],
            }
            result["risky_repos"].append(entry)
            result["findings"].append(
                {
                    "type": "risky_repository",
                    "severity": repo_info["risk"],
                    "description": f"Risky repo '{repo_id}': {repo_info['reason']}",
                }
            )

    # Step 3: Analyze repository ordering
    ordering_issues = _analyze_repo_ordering(all_content)
    result["repo_ordering_issues"] = ordering_issues
    for issue in ordering_issues:
        result["findings"].append(issue)

    # Step 4: Extract dependencies
    deps: List[Dict[str, str]] = []
    for match in _GRADLE_DEP_PATTERN.finditer(all_content):
        deps.append(
            {
                "group": match.group(1),
                "artifact": match.group(2),
                "version": match.group(3),
            }
        )
    result["total_deps_analyzed"] = len(deps)

    # Step 5: Load SBOM from ArtifactRegistry if available
    sbom_components: List[Dict] = []
    sbom_artifact = ArtifactRegistry.find("generate_sbom")
    if isinstance(sbom_artifact, dict):
        sbom_components = sbom_artifact.get("components", [])

    # Step 6: Check package name collisions
    if check_public_registry:
        collisions = _check_package_collisions(deps, sbom_components)
        result["internal_packages_at_risk"] = [
            f"{c['group_id']}:{c['artifact_id']}" for c in collisions
        ]
        for collision in collisions:
            result["findings"].append(collision)

    # Step 7: Check for exposed internal repo URLs
    for pattern in _INTERNAL_REPO_PATTERNS:
        for match in pattern.finditer(all_content):
            result["findings"].append(
                {
                    "type": "exposed_internal_repo",
                    "severity": "medium",
                    "description": f"Internal repository URL exposed in APK build config: {match.group()[:100]}",
                }
            )

    # Overall risk assessment
    severities = [f.get("severity", "low") for f in result["findings"]]
    if "critical" in severities:
        result["risk_level"] = "critical"
    elif severities.count("high") >= 2:
        result["risk_level"] = "high"
    elif "high" in severities:
        result["risk_level"] = "medium"
    elif severities:
        result["risk_level"] = "low"
    else:
        result["risk_level"] = "none"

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
# Tool B: analyze_certificate_transparency
# =========================================================================

# Known test/debug certificate indicators
_TEST_CERT_INDICATORS = [
    b"android debug",
    b"cn=android debug",
    b"ou=android",
    b"o=android",
    b"cn=test",
    b"cn=debug",
    b"cn=dev",
    b"cn=localhost",
    b"cn=example",
]

# Known trusted CA issuers (simplified list)
_TRUSTED_CA_ISSUERS = {
    "digicert",
    "lets encrypt",
    "comodo",
    "globalsign",
    "godaddy",
    "entrust",
    "verisign",
    "thawte",
    "geotrust",
    "amazon",
    "google trust services",
    "microsoft",
    "apple",
}


class CertTransparencyInput(BaseModel):
    """Certificate transparency analysis input."""

    apk_path: str = Field(description="Path to APK file for certificate analysis")
    check_revocation: bool = Field(
        default=True,
        description="Check certificate revocation status (offline heuristic)",
    )


def _extract_certs_from_apk(apk_path: str) -> List[Dict[str, Any]]:
    """Extract and analyze signing certificates from APK."""
    certs = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            # Find certificate files
            cert_files = [
                n
                for n in zf.namelist()
                if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
            ]

            for cert_file in cert_files:
                cert_data = zf.read(cert_file)
                cert_info = _analyze_cert_data(cert_data, cert_file)
                if cert_info:
                    certs.append(cert_info)

    except (zipfile.BadZipFile, OSError) as e:
        logger.warning(f"Cannot read APK certs: {e}")

    return certs


def _analyze_cert_data(data: bytes, filename: str) -> Optional[Dict[str, Any]]:
    """Analyze raw certificate data and extract key properties."""
    info: Dict[str, Any] = {
        "filename": filename,
        "fingerprint_sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "is_self_signed": False,
        "is_test_cert": False,
        "is_expired": False,
        "issuer": "unknown",
        "subject": "unknown",
        "warnings": [],
        "ct_status": "unknown",
    }

    data_lower = data.lower()

    # Check for test/debug certificate indicators
    for indicator in _TEST_CERT_INDICATORS:
        if indicator in data_lower:
            info["is_test_cert"] = True
            info["warnings"].append(f"Test/debug certificate indicator found: {indicator.decode()}")
            break

    # Self-signed detection: issuer == subject heuristic
    # In DER-encoded certs, self-signed certs have identical issuer/subject sequences
    # Simple heuristic: small cert size + test indicators
    if len(data) < 1000 and info["is_test_cert"]:
        info["is_self_signed"] = True
        info["warnings"].append("Likely self-signed certificate (small size + test indicators)")

    # Extract issuer/subject from readable portions
    # Look for common name patterns in the binary data
    cn_pattern = re.compile(rb"CN=([^\x00-\x1f,/]+)", re.IGNORECASE)
    ou_pattern = re.compile(rb"OU=([^\x00-\x1f,/]+)", re.IGNORECASE)
    o_pattern = re.compile(rb"O=([^\x00-\x1f,/]+)", re.IGNORECASE)

    cn_matches = cn_pattern.findall(data)
    if cn_matches:
        # First CN is typically subject, second (if different) is issuer
        info["subject"] = cn_matches[0].decode("utf-8", errors="replace").strip()
        if len(cn_matches) > 1 and cn_matches[0] != cn_matches[1]:
            info["issuer"] = cn_matches[1].decode("utf-8", errors="replace").strip()
        else:
            info["issuer"] = info["subject"]
            if not info["is_test_cert"]:
                info["is_self_signed"] = True

    o_matches = o_pattern.findall(data)
    if o_matches:
        info["organization"] = o_matches[0].decode("utf-8", errors="replace").strip()

    # Check if issuer is a known trusted CA
    issuer_lower = info["issuer"].lower()
    info["trusted_ca"] = any(ca in issuer_lower for ca in _TRUSTED_CA_ISSUERS)

    if not info["trusted_ca"] and not info["is_test_cert"]:
        info["warnings"].append(
            f"Certificate issuer '{info['issuer']}' is not in known trusted CA list"
        )

    # CT log status (offline heuristic)
    if info["is_self_signed"]:
        info["ct_status"] = "not_applicable"
        info["warnings"].append("Self-signed certs are not submitted to CT logs")
    elif info["trusted_ca"]:
        info["ct_status"] = "likely_logged"
    else:
        info["ct_status"] = "unknown"
        info["warnings"].append("Cannot verify CT log presence offline")

    return info


@tool("analyze_certificate_transparency", args_schema=CertTransparencyInput)
@standardize_tool_output
def analyze_certificate_transparency(
    apk_path: str,
    check_revocation: bool = True,
) -> Dict[str, Any]:
    """Analyze APK signing certificate transparency and chain validity.

    Examines the APK's signing certificates for:
    1. Self-signed/test certificate detection
    2. Certificate chain trust validation
    3. CT (Certificate Transparency) log presence heuristic
    4. Known trusted CA issuer verification
    5. Certificate anomaly detection

    Builds on verify_apk_signature by adding certificate-level analysis
    beyond simple signature presence/validity checks.
    """
    result: Dict[str, Any] = {
        "apk": os.path.basename(apk_path),
        "certificates": [],
        "total_certs": 0,
        "overall_risk": "unknown",
        "risk_factors": [],
        "recommendations": [],
    }

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Step 1: Extract certificates
    certs = _extract_certs_from_apk(apk_path)
    result["certificates"] = certs
    result["total_certs"] = len(certs)

    if not certs:
        result["overall_risk"] = "critical"
        result["risk_factors"].append("No signing certificates found in APK")
        result["recommendations"].append("APK must be signed before distribution")
        return result

    # Step 2: Analyze each certificate
    has_test_cert = False
    has_self_signed = False
    has_untrusted_ca = False
    all_warnings: List[str] = []

    for cert in certs:
        if cert.get("is_test_cert"):
            has_test_cert = True
            result["risk_factors"].append(
                f"Test/debug certificate detected: {cert.get('subject', 'unknown')}"
            )
        if cert.get("is_self_signed"):
            has_self_signed = True
            result["risk_factors"].append(
                f"Self-signed certificate: {cert.get('subject', 'unknown')}"
            )
        if not cert.get("trusted_ca") and not cert.get("is_self_signed"):
            has_untrusted_ca = True
            result["risk_factors"].append(f"Untrusted CA issuer: {cert.get('issuer', 'unknown')}")
        all_warnings.extend(cert.get("warnings", []))

    # Step 3: Cross-reference with existing signature data
    sig_artifact = ArtifactRegistry.find("verify_apk_signature")
    if isinstance(sig_artifact, dict):
        result["signature_cross_ref"] = {
            "v1_valid": sig_artifact.get("v1_valid"),
            "v2_valid": sig_artifact.get("v2_valid"),
        }

    # Step 4: Overall risk assessment
    if has_test_cert:
        result["overall_risk"] = "critical"
        result["recommendations"].append(
            "Replace test/debug certificate with production signing key"
        )
    elif has_self_signed and not has_test_cert:
        result["overall_risk"] = "high"
        result["recommendations"].append(
            "Self-signed certificates should be replaced with CA-issued certificates for production"
        )
    elif has_untrusted_ca:
        result["overall_risk"] = "medium"
        result["recommendations"].append(
            "Verify the CA issuer is legitimate and the certificate was properly issued"
        )
    elif all_warnings:
        result["overall_risk"] = "low"
    else:
        result["overall_risk"] = "pass"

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
