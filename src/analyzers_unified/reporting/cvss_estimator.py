"""CVSS 3.1 Base Score Estimator from CWE.

Estimates CVSS base scores for common CWEs found in mobile security analysis.
Uses pre-computed score ranges from NVD statistical analysis.
"""

from typing import Dict, Optional, Tuple


# CWE → (CVSS base score, attack_vector, impact)
# Based on NVD median scores per CWE (2023-2025 data)
_CWE_CVSS: Dict[str, Tuple[float, str, str]] = {
    # Critical (9.0+)
    "CWE-78": (9.8, "N", "command_injection"),
    "CWE-94": (9.8, "N", "code_injection"),
    "CWE-502": (9.8, "N", "deserialization"),
    "CWE-89": (9.8, "N", "sql_injection"),
    "CWE-287": (9.8, "N", "auth_bypass"),
    # High (7.0-8.9)
    "CWE-798": (8.6, "N", "hardcoded_credentials"),
    "CWE-22": (8.1, "N", "path_traversal"),
    "CWE-269": (8.0, "L", "privilege_escalation"),
    "CWE-862": (8.0, "N", "missing_authz"),
    "CWE-119": (7.8, "L", "buffer_overflow"),
    "CWE-787": (7.8, "L", "oob_write"),
    "CWE-416": (7.8, "L", "use_after_free"),
    "CWE-79": (7.5, "N", "xss"),
    "CWE-306": (7.5, "N", "missing_auth"),
    "CWE-295": (7.4, "N", "improper_cert_validation"),
    "CWE-297": (7.4, "N", "improper_host_validation"),
    "CWE-319": (7.4, "N", "cleartext_transmission"),
    "CWE-927": (7.3, "L", "improper_ipc"),
    "CWE-926": (7.3, "L", "improper_export"),
    # Medium (4.0-6.9)
    "CWE-312": (6.5, "L", "cleartext_storage"),
    "CWE-532": (6.5, "L", "log_sensitive_info"),
    "CWE-200": (6.5, "N", "info_disclosure"),
    "CWE-327": (6.2, "N", "weak_crypto"),
    "CWE-330": (6.2, "N", "weak_random"),
    "CWE-521": (6.0, "N", "weak_password"),
    "CWE-1021": (5.4, "N", "tapjacking"),
    "CWE-749": (5.3, "L", "exposed_method"),
    "CWE-732": (5.3, "L", "incorrect_permissions"),
    "CWE-922": (5.0, "L", "insecure_storage"),
    # Low (0.1-3.9)
    "CWE-693": (3.7, "N", "protection_bypass"),
    "CWE-215": (3.3, "L", "debug_info"),
}


def estimate_cvss(cwe_id: str) -> Optional[float]:
    """Estimate CVSS 3.1 base score from CWE ID.

    Returns None if CWE is unknown.
    """
    cwe = _normalize_cwe(cwe_id)
    entry = _CWE_CVSS.get(cwe)
    return entry[0] if entry else None


def estimate_cvss_details(cwe_id: str) -> Dict:
    """Return CVSS details including vector and impact category.

    Returns dict with: score, severity_label, attack_vector, impact_type.
    """
    cwe = _normalize_cwe(cwe_id)
    entry = _CWE_CVSS.get(cwe)
    if not entry:
        return {
            "score": None,
            "severity_label": "unknown",
            "attack_vector": "unknown",
            "impact_type": "unknown",
        }
    score, av, impact = entry
    return {
        "score": score,
        "severity_label": _score_to_label(score),
        "attack_vector": "Network" if av == "N" else "Local",
        "impact_type": impact,
    }


def enrich_findings_with_cvss(findings: list) -> list:
    """Add cvss_score and cvss_severity to each finding dict in-place.

    Returns the same list for chaining.
    """
    for f in findings:
        cwe = f.get("cwe_id", f.get("cwe", ""))
        score = estimate_cvss(cwe)
        if score is not None:
            f["cvss_score"] = score
            f["cvss_severity"] = _score_to_label(score)
    return findings


def _normalize_cwe(cwe_id: str) -> str:
    if not cwe_id:
        return ""
    cwe = cwe_id.upper().strip()
    if not cwe.startswith("CWE-"):
        cwe = f"CWE-{cwe}"
    return cwe


def _score_to_label(score: float) -> str:
    if score >= 9.0:
        return "critical"
    elif score >= 7.0:
        return "high"
    elif score >= 4.0:
        return "medium"
    elif score >= 0.1:
        return "low"
    return "none"
