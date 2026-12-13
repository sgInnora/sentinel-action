#!/usr/bin/env python3
"""
CVSS Attack Chain Validator — Ensures CVSS vectors match actual attack prerequisites.

Catches the #1 anti-pattern: claiming AV:N (Network) when the attack actually
requires physical access or MITM, or AC:L when complex prerequisites exist.

Based on H1 30-round CIC consensus + FIRST CVSS v3.1 specification Section 2.4.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import List, Optional, Set


logger = logging.getLogger(__name__)

# CVSS 3.1 vector regex
_CVSS31_RE = re.compile(
    r"CVSS:3\.[01]/"
    r"AV:(?P<AV>[NALP])/"
    r"AC:(?P<AC>[LH])/"
    r"PR:(?P<PR>[NLH])/"
    r"UI:(?P<UI>[NR])/"
    r"S:(?P<S>[UC])/"
    r"C:(?P<C>[NLH])/"
    r"I:(?P<I>[NLH])/"
    r"A:(?P<A>[NLH])"
)

# Base score lookup (approximate, AV/AC/PR/UI impact)
_AV_WEIGHT = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHT = {"L": 0.77, "H": 0.44}

# Prerequisite → required CVSS constraints
_PREREQ_CONSTRAINTS = {
    "MITM": {
        "AV_max": "A",  # Must be Adjacent or lower, not Network
        "AC_min": "H",  # Must be High complexity
        "reason": "MITM requires adjacent network position (AV:A) and high complexity (AC:H)",
    },
    "PHYSICAL": {
        "AV_max": "P",  # Must be Physical
        "reason": "Physical access attacks must use AV:P",
    },
    "ROOT": {
        "PR_min": "H",  # Must be High privilege
        "reason": "Root/admin access requires high privileges (PR:H)",
    },
    "SOCIAL_ENGINEERING": {
        "UI_min": "R",  # Must require user interaction
        "reason": "Social engineering requires user interaction (UI:R)",
    },
    "INSIDER": {
        "PR_min": "L",  # At least low privilege
        "reason": "Insider attacks require at least low privileges (PR:L)",
    },
    "IDOR_UNPREDICTABLE": {
        "AC_min": "H",  # H1 Platform Standards: IDOR with unpredictable IDs → AC:H
        "reason": "IDOR with unpredictable IDs requires AC:H per H1 Platform Standards",
    },
}

# H1-specific business rules (not CVSS metric constraints, but submission quality)
_H1_BUSINESS_RULES = {
    "CERT_PINNING_ONLY": {
        "description": "Certificate pinning bypass alone is not a valid H1 finding (Core Ineligible)",
        "check": "cert_pinning_without_exploit",
    },
    "COOKIE_FLAGS_NO_IMPACT": {
        "description": "Missing cookie flags (HttpOnly/Secure) without demonstrated impact is Core Ineligible",
        "check": "cookie_flags_no_impact",
    },
    "HARDCODED_PUBLIC_KEY": {
        "description": "Hardcoded API keys that are public by design (Firebase, Sentry DSN) are not secrets",
        "check": "public_identifier_as_secret",
    },
}

# AV ordering: N > A > L > P (higher = broader access)
_AV_ORDER = {"N": 3, "A": 2, "L": 1, "P": 0}
# AC ordering: L > H (L = less complex)
_AC_ORDER = {"L": 1, "H": 0}
# PR ordering: N > L > H (N = no privs needed)
_PR_ORDER = {"N": 2, "L": 1, "H": 0}


@dataclass
class CVSSIssue:
    """A single CVSS vector inconsistency."""

    metric: str  # "AV", "AC", "PR", "UI"
    claimed: str  # e.g., "N"
    corrected: str  # e.g., "A"
    reason: str
    prereq_tag: str  # Which prerequisite triggered this


@dataclass
class CVSSValidation:
    """Result of CVSS vector validation against prerequisites."""

    is_consistent: bool
    issues: list[CVSSIssue] = field(default_factory=list)
    h1_violations: List[str] = field(default_factory=list)
    original_vector: str = ""
    corrected_vector: str = ""
    original_score_estimate: float = 0.0
    corrected_score_estimate: float = 0.0

    @property
    def summary(self) -> str:
        parts = []
        if self.issues:
            parts.extend(f"{i.metric}:{i.claimed}→{i.corrected} ({i.reason})" for i in self.issues)
        if self.h1_violations:
            parts.extend(f"H1: {v}" for v in self.h1_violations)
        if not parts:
            return "CVSS vector is consistent with attack prerequisites"
        return "; ".join(parts)


class CVSSValidator:
    """Validates CVSS 3.1 vectors against attack prerequisite tags."""

    def validate(
        self,
        cvss_vector: str,
        prereq_tags: Set[str],
    ) -> CVSSValidation:
        """Validate a CVSS vector against prerequisite tags.

        Args:
            cvss_vector: CVSS 3.1 vector string
            prereq_tags: Set of prerequisite tags (MITM, PHYSICAL, ROOT, etc)

        Returns:
            CVSSValidation with issues and corrected vector if needed
        """
        match = _CVSS31_RE.search(cvss_vector)
        if not match:
            return CVSSValidation(
                is_consistent=True,
                original_vector=cvss_vector,
                corrected_vector=cvss_vector,
            )

        metrics = {k: v for k, v in match.groupdict().items()}
        issues: list[CVSSIssue] = []
        corrected = dict(metrics)

        for tag in prereq_tags:
            constraints = _PREREQ_CONSTRAINTS.get(tag)
            if not constraints:
                continue

            # Check AV constraint
            if "AV_max" in constraints:
                max_av = constraints["AV_max"]
                if _AV_ORDER.get(metrics["AV"], 0) > _AV_ORDER.get(max_av, 0):
                    issues.append(
                        CVSSIssue(
                            metric="AV",
                            claimed=metrics["AV"],
                            corrected=max_av,
                            reason=constraints["reason"],
                            prereq_tag=tag,
                        )
                    )
                    if _AV_ORDER.get(corrected["AV"], 0) > _AV_ORDER.get(max_av, 0):
                        corrected["AV"] = max_av

            # Check AC constraint
            if "AC_min" in constraints:
                min_ac = constraints["AC_min"]
                if _AC_ORDER.get(metrics["AC"], 0) > _AC_ORDER.get(min_ac, 0):
                    issues.append(
                        CVSSIssue(
                            metric="AC",
                            claimed=metrics["AC"],
                            corrected=min_ac,
                            reason=constraints["reason"],
                            prereq_tag=tag,
                        )
                    )
                    corrected["AC"] = min_ac

            # Check PR constraint
            if "PR_min" in constraints:
                min_pr = constraints["PR_min"]
                if _PR_ORDER.get(metrics["PR"], 0) > _PR_ORDER.get(min_pr, 0):
                    issues.append(
                        CVSSIssue(
                            metric="PR",
                            claimed=metrics["PR"],
                            corrected=min_pr,
                            reason=constraints["reason"],
                            prereq_tag=tag,
                        )
                    )
                    if _PR_ORDER.get(corrected["PR"], 0) > _PR_ORDER.get(min_pr, 0):
                        corrected["PR"] = min_pr

            # Check UI constraint
            if "UI_min" in constraints:
                min_ui = constraints["UI_min"]
                if metrics["UI"] == "N" and min_ui == "R":
                    issues.append(
                        CVSSIssue(
                            metric="UI",
                            claimed="N",
                            corrected="R",
                            reason=constraints["reason"],
                            prereq_tag=tag,
                        )
                    )
                    corrected["UI"] = "R"

        # Check H1-specific business rules
        h1_violations = self._check_h1_business_rules(metrics, prereq_tags)

        # Build corrected vector
        corrected_vector = (
            f"CVSS:3.1/AV:{corrected['AV']}/AC:{corrected['AC']}/"
            f"PR:{corrected['PR']}/UI:{corrected['UI']}/"
            f"S:{corrected['S']}/C:{corrected['C']}/"
            f"I:{corrected['I']}/A:{corrected['A']}"
        )

        # Estimate scores
        orig_score = self._estimate_base_score(metrics)
        corr_score = self._estimate_base_score(corrected)

        return CVSSValidation(
            is_consistent=len(issues) == 0 and len(h1_violations) == 0,
            issues=issues,
            h1_violations=h1_violations,
            original_vector=cvss_vector,
            corrected_vector=corrected_vector,
            original_score_estimate=orig_score,
            corrected_score_estimate=corr_score,
        )

    @staticmethod
    def _check_h1_business_rules(
        metrics: dict,
        prereq_tags: Set[str],
    ) -> List[str]:
        """Check H1-specific business rules beyond CVSS metric constraints.

        These catch findings that are technically valid CVSS but would be
        rejected by H1 triagers based on platform standards.
        """
        violations: List[str] = []

        # Rule 1: Cert pinning bypass alone is Core Ineligible
        if "CERT_PINNING_ONLY" in prereq_tags:
            violations.append(
                "Certificate pinning bypass alone is not a valid H1 finding "
                "(Core Ineligible #14). Must demonstrate additional exploitable weakness."
            )

        # Rule 2: Cookie flag issues without C/I impact are Core Ineligible
        if "COOKIE_FLAGS_NO_IMPACT" in prereq_tags:
            if metrics.get("C") == "N" and metrics.get("I") == "N":
                violations.append(
                    "Missing cookie flags with no confidentiality/integrity impact "
                    "is Core Ineligible. Must demonstrate actual security consequence."
                )

        # Rule 3: Public identifiers reported as secrets (FP pattern)
        if "HARDCODED_PUBLIC_KEY" in prereq_tags:
            violations.append(
                "Hardcoded public API key (Firebase, Sentry DSN, etc.) is not a secret. "
                "These are designed to be embedded in client apps."
            )

        return violations

    @staticmethod
    def _estimate_base_score(metrics: dict) -> float:
        """Rough base score estimate from metrics."""
        av = _AV_WEIGHT.get(metrics.get("AV", "N"), 0.85)
        ac = _AC_WEIGHT.get(metrics.get("AC", "L"), 0.77)

        # Impact from C/I/A
        c_val = {"N": 0, "L": 0.22, "H": 0.56}.get(metrics.get("C", "N"), 0)
        i_val = {"N": 0, "L": 0.22, "H": 0.56}.get(metrics.get("I", "N"), 0)
        a_val = {"N": 0, "L": 0.22, "H": 0.56}.get(metrics.get("A", "N"), 0)

        impact = 1 - (1 - c_val) * (1 - i_val) * (1 - a_val)
        if impact <= 0:
            return 0.0

        exploitability = 8.22 * av * ac
        pr_factor = {"N": 0.85, "L": 0.62, "H": 0.27}.get(metrics.get("PR", "N"), 0.85)
        ui_factor = {"N": 0.85, "R": 0.62}.get(metrics.get("UI", "N"), 0.85)
        exploitability *= pr_factor * ui_factor

        base = min(10.0, round(1.08 * (impact * 6.42 + exploitability) / 2, 1))
        return max(0.0, base)
