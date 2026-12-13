#!/usr/bin/env python3
"""
Pre-Submission Gate — Unified GO/NO_GO decision for H1 submissions.

Integrates all Pipeline v2.1 checks into a single entry point:
1. Scope Check (CIL + OOS + prerequisites)
2. FP Suppression (known false positives)
3. FP Root Cause Tagging (systemic pattern detection)
4. FQS Score (finding quality ≥ 70)
5. CVSS Validation (vector matches prerequisites)
6. Rate Limiting (≤2/program/day, ≤5/total/day)

Based on H1 30-round CIC consensus.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

_MODULE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _MODULE_DIR.parents[3]
_SUBMISSION_LOG = _PROJECT_ROOT / "data" / "h1_submission_log.json"


@dataclass
class GateBlocker:
    """A single reason blocking submission."""

    source: str  # "scope", "fp", "fqs", "cvss", "rate_limit"
    rule_id: str
    description: str
    severity: str  # "BLOCK", "WARN"


@dataclass
class GateDecision:
    """Final pre-submission gate decision."""

    verdict: str  # "GO", "NO_GO", "HOLD"
    blockers: List[GateBlocker] = field(default_factory=list)
    warnings: List[GateBlocker] = field(default_factory=list)
    scores: Dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""

    @property
    def is_go(self) -> bool:
        return self.verdict == "GO"

    @property
    def summary(self) -> str:
        if self.is_go:
            warns = f" ({len(self.warnings)} warnings)" if self.warnings else ""
            return f"GO{warns}: Ready for submission"
        reasons = "; ".join(b.description for b in self.blockers[:3])
        return f"NO_GO: {reasons}"


# ─── FP Root Cause Patterns ──────────────────────────────────────────────────
# High-confidence regex patterns that detect systemic FP root causes.
# Tagged as NEEDS_MANUAL_REVIEW (warn, not block) — human decides final action.

_FP_ROOT_CAUSE_PATTERNS: List[Dict[str, Any]] = [
    {
        "id": "FPRC-001",
        "name": "test_stripe_key",
        "description": "Stripe test key (sk_test_) is not a production secret",
        "pattern": re.compile(r"sk_test_[A-Za-z0-9]{20,}"),
        "fields": ("value", "evidence", "secret_value", "description", "raw"),
        "root_cause": "public_identifier_as_secret",
    },
    {
        "id": "FPRC-002",
        "name": "public_example_credential",
        "description": "Placeholder/example/demo credential, not real secret",
        "pattern": re.compile(
            r"\b(?:example|demo|placeholder|test123|sample|changeme|password1)\b"
            r"|(?:user:password|admin:admin|root:root|test:test)",
            re.IGNORECASE,
        ),
        "fields": ("value", "evidence", "secret_value", "raw"),
        "root_cause": "placeholder_credential",
    },
    {
        "id": "FPRC-003",
        "name": "firebase_public_key",
        "description": "Firebase API key (AIzaSy prefix) is public by design",
        "pattern": re.compile(r"AIzaSy[A-Za-z0-9_\-]{33}"),
        "fields": ("value", "evidence", "secret_value", "description", "raw"),
        "root_cause": "public_identifier_as_secret",
    },
    {
        "id": "FPRC-004",
        "name": "standard_config_as_vuln",
        "description": "allowBackup=true or debuggable=false reported as vulnerability",
        "pattern": re.compile(
            r"(?:allowBackup\s*=\s*\"?true|android:debuggable\s*=\s*\"?false)",
            re.IGNORECASE,
        ),
        "fields": ("value", "evidence", "description", "raw", "title"),
        "root_cause": "standard_config_as_vuln",
    },
    {
        "id": "FPRC-005",
        "name": "incomplete_attack_chain",
        "description": "Missing certificate pinning without MITM proof",
        "pattern": re.compile(
            r"(?:missing\s+(?:certificate\s+)?pinning|no\s+cert(?:ificate)?\s+pin)",
            re.IGNORECASE,
        ),
        "fields": ("title", "description", "finding_type", "type"),
        "root_cause": "incomplete_attack_chain",
        "check_extra": "no_mitm_proof",
    },
]


class PreSubmissionGate:
    """Unified gate for H1 submission readiness."""

    def __init__(self) -> None:
        self._submission_log: List[Dict[str, Any]] = []
        self._load_submission_log()

    def evaluate(
        self,
        finding: Dict[str, Any],
        program_handle: str = "",
        fqs_score: Optional[float] = None,
        scope_verdict: Optional[Any] = None,
        fp_verdict: Optional[Any] = None,
        cvss_vector: str = "",
        prereq_tags: Optional[set] = None,
    ) -> GateDecision:
        """Run all checks and return GO/NO_GO decision."""
        blockers: List[GateBlocker] = []
        warnings: List[GateBlocker] = []
        scores: Dict[str, Any] = {}

        # 1. Scope Check
        if scope_verdict is not None:
            if hasattr(scope_verdict, "status"):
                scores["scope"] = scope_verdict.status
                if scope_verdict.status == "BLOCK":
                    for hit in getattr(scope_verdict, "hits", []):
                        blockers.append(
                            GateBlocker(
                                source="scope",
                                rule_id=getattr(hit, "rule_id", "unknown"),
                                description=f"Scope violation: {getattr(hit, 'rule_name', '')}",
                                severity="BLOCK",
                            )
                        )
                elif scope_verdict.status == "WARN":
                    for hit in getattr(scope_verdict, "hits", []):
                        warnings.append(
                            GateBlocker(
                                source="scope",
                                rule_id=getattr(hit, "rule_id", "unknown"),
                                description=f"Scope warning: {getattr(hit, 'rule_name', '')}",
                                severity="WARN",
                            )
                        )

        # 2. FP Suppression
        if fp_verdict is not None:
            if hasattr(fp_verdict, "action") and fp_verdict.action == "suppress":
                blockers.append(
                    GateBlocker(
                        source="fp",
                        rule_id=getattr(fp_verdict, "rule_id", "unknown"),
                        description=f"False positive: {getattr(fp_verdict, 'justification', '')}",
                        severity="BLOCK",
                    )
                )
                scores["fp"] = "suppressed"
            else:
                scores["fp"] = "passed"

        # 2b. FP Root Cause Tagging
        fp_tags = self._check_fp_root_causes(finding)
        if fp_tags:
            scores["fp_root_causes"] = [t["id"] for t in fp_tags]
            for tag in fp_tags:
                warnings.append(
                    GateBlocker(
                        source="fp_root_cause",
                        rule_id=tag["id"],
                        description=f"FP pattern: {tag['description']} (root_cause={tag['root_cause']})",
                        severity="WARN",
                    )
                )

        # 3. FQS Score
        if fqs_score is not None:
            scores["fqs"] = fqs_score
            if fqs_score < 50:
                blockers.append(
                    GateBlocker(
                        source="fqs",
                        rule_id="FQS-LOW",
                        description=f"FQS score {fqs_score}/100 below minimum threshold (50)",
                        severity="BLOCK",
                    )
                )
            elif fqs_score < 70:
                warnings.append(
                    GateBlocker(
                        source="fqs",
                        rule_id="FQS-MARGINAL",
                        description=f"FQS score {fqs_score}/100 below recommended threshold (70)",
                        severity="WARN",
                    )
                )

        # 4. CVSS Validation
        if cvss_vector and prereq_tags:
            from src.analyzers_unified.formats.apk.cvss_validator import CVSSValidator

            validator = CVSSValidator()
            cvss_result = validator.validate(cvss_vector, prereq_tags)
            scores["cvss_consistent"] = cvss_result.is_consistent
            if cvss_result.issues:
                scores["cvss_original"] = cvss_result.original_score_estimate
                scores["cvss_corrected"] = cvss_result.corrected_score_estimate
                blockers.append(
                    GateBlocker(
                        source="cvss",
                        rule_id="CVSS-MISMATCH",
                        description=f"CVSS mismatch: {cvss_result.summary}",
                        severity="BLOCK",
                    )
                )
            # H1-specific business rule violations
            for violation in cvss_result.h1_violations:
                blockers.append(
                    GateBlocker(
                        source="h1_rules",
                        rule_id="H1-BUSINESS-RULE",
                        description=violation,
                        severity="BLOCK",
                    )
                )

        # 5. Rate Limiting
        rate_result = self._check_rate_limit(program_handle)
        if rate_result:
            scores["rate_limit"] = rate_result
            if not rate_result["allowed"]:
                blockers.append(
                    GateBlocker(
                        source="rate_limit",
                        rule_id="RATE-EXCEEDED",
                        description=rate_result["reason"],
                        severity="BLOCK",
                    )
                )

        # Determine verdict
        has_blockers = any(b.severity == "BLOCK" for b in blockers)
        verdict = "NO_GO" if has_blockers else ("HOLD" if warnings else "GO")

        # Build recommendation
        if verdict == "GO":
            recommendation = "Finding passes all gates. Ready for H1 submission."
        elif verdict == "HOLD":
            recommendation = "Finding has warnings. Review manually before submitting."
        else:
            recommendation = "DO NOT SUBMIT. Fix blocking issues first: " + "; ".join(
                b.description for b in blockers[:3]
            )

        return GateDecision(
            verdict=verdict,
            blockers=blockers,
            warnings=warnings,
            scores=scores,
            recommendation=recommendation,
        )

    def record_submission(
        self,
        program_handle: str,
        report_id: str,
        finding_type: str,
    ) -> None:
        """Record a submission for rate limiting."""
        self._submission_log.append(
            {
                "program": program_handle,
                "report_id": report_id,
                "finding_type": finding_type,
                "timestamp": datetime.utcnow().isoformat(),
                "result": "pending",
            }
        )
        self._save_submission_log()

    def record_result(
        self,
        report_id: str,
        result: str,  # "triaged", "informative", "not_applicable", "duplicate"
    ) -> None:
        """Record the result of a submission."""
        for entry in self._submission_log:
            if entry["report_id"] == report_id:
                entry["result"] = result
                entry["result_timestamp"] = datetime.utcnow().isoformat()
                break
        self._save_submission_log()

    @staticmethod
    def _check_fp_root_causes(finding: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect systemic FP root causes in a finding.

        Returns list of matched pattern dicts with id, description, root_cause.
        """
        matched: List[Dict[str, Any]] = []
        for pat in _FP_ROOT_CAUSE_PATTERNS:
            # Check specified fields for pattern match
            for field_name in pat["fields"]:
                val = finding.get(field_name, "")
                if val is None:
                    continue
                text = str(val) if not isinstance(val, list) else " ".join(str(v) for v in val)
                if pat["pattern"].search(text):
                    # Extra check for incomplete_attack_chain: only flag if no MITM proof
                    if pat.get("check_extra") == "no_mitm_proof":
                        has_proof = any(
                            finding.get(k)
                            for k in ("mitm_proof", "sensitive_data_captured", "traffic_capture")
                        )
                        if has_proof:
                            break  # Has proof, skip this pattern
                    matched.append(
                        {
                            "id": pat["id"],
                            "description": pat["description"],
                            "root_cause": pat["root_cause"],
                        }
                    )
                    break  # One match per pattern is enough
        return matched

    def _check_rate_limit(self, program_handle: str) -> Dict[str, Any]:
        """Check submission rate limits."""
        now = datetime.utcnow()
        day_ago = now - timedelta(hours=24)
        week_ago = now - timedelta(days=7)

        # Count submissions in last 24h
        today_program = sum(
            1
            for e in self._submission_log
            if e["program"] == program_handle and datetime.fromisoformat(e["timestamp"]) > day_ago
        )
        today_total = sum(
            1 for e in self._submission_log if datetime.fromisoformat(e["timestamp"]) > day_ago
        )

        # Check cooldown after informative/not_applicable
        recent_failures = [
            e
            for e in self._submission_log
            if e.get("result") in ("informative", "not_applicable")
            and datetime.fromisoformat(e.get("result_timestamp", e["timestamp"])) > week_ago
        ]

        if today_program >= 2:
            return {
                "allowed": False,
                "reason": f"Rate limit: {today_program}/2 submissions to {program_handle} today",
                "cooldown_hours": 24,
            }
        if today_total >= 5:
            return {
                "allowed": False,
                "reason": f"Rate limit: {today_total}/5 total submissions today",
                "cooldown_hours": 24,
            }
        if recent_failures:
            latest_fail = max(
                datetime.fromisoformat(e.get("result_timestamp", e["timestamp"]))
                for e in recent_failures
            )
            cooldown_end = latest_fail + timedelta(days=7)
            if now < cooldown_end:
                hours_left = int((cooldown_end - now).total_seconds() / 3600)
                return {
                    "allowed": False,
                    "reason": f"7-day cooldown after Informative/NA. {hours_left}h remaining.",
                    "cooldown_hours": hours_left,
                }

        return {
            "allowed": True,
            "submissions_today_program": today_program,
            "submissions_today_total": today_total,
        }

    def _load_submission_log(self) -> None:
        """Load submission log from disk."""
        if _SUBMISSION_LOG.exists():
            try:
                with open(_SUBMISSION_LOG) as f:
                    self._submission_log = json.load(f)
            except (json.JSONDecodeError, OSError):
                self._submission_log = []

    def _save_submission_log(self) -> None:
        """Save submission log to disk."""
        _SUBMISSION_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(_SUBMISSION_LOG, "w") as f:
            json.dump(self._submission_log, f, indent=2)
