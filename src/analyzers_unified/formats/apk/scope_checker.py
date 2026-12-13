#!/usr/bin/env python3
"""
H1 Scope Checker — Pre-Submission Scope Validation Engine
============================================================

Validates findings against BBP scope rules, H1 Core Ineligible List (CIL),
and attack chain prerequisites BEFORE FP suppression.

Based on 30-round CIC discussion (Opus 4.6 + kimi-k2 + mistral-large-3).

Pipeline position: Stage 2 (after normalization, before FP suppression).

Modes:
- "warn": Log warnings but don't block (first month deployment)
- "block": Block findings that match scope violations
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import yaml


logger = logging.getLogger(__name__)

_MODULE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _MODULE_DIR.parents[3]
_DEFAULT_RULES_PATH = _PROJECT_ROOT / "config" / "scope_rules.yml"


# ─── Result dataclasses ────────────────────────────────────────────────────────


@dataclass
class ScopeHit:
    """A single scope violation match."""

    rule_id: str
    rule_name: str
    category: str  # "CIL", "OOS", "PREREQ", "APK_FP"
    severity: str  # "BLOCK", "WARN", "INFO", "SUPPRESS"
    matched_text: str
    description: str
    note: str = ""


@dataclass
class ScopeVerdict:
    """Aggregate scope check result for a finding."""

    status: str  # "PASS", "WARN", "BLOCK"
    hits: List[ScopeHit] = field(default_factory=list)
    prerequisite_tags: Set[str] = field(default_factory=set)

    @property
    def reasons(self) -> List[str]:
        return [f"[{h.rule_id}] {h.rule_name}: {h.description}" for h in self.hits]


@dataclass
class ScopeCheckResult:
    """Result of checking all findings through scope validation."""

    passed: List[Dict[str, Any]] = field(default_factory=list)
    warned: List[tuple[Dict[str, Any], ScopeVerdict]] = field(default_factory=list)
    blocked: List[tuple[Dict[str, Any], ScopeVerdict]] = field(default_factory=list)


# ─── Compiled rule representations ─────────────────────────────────────────────


@dataclass
class _CompiledCIL:
    rule_id: str
    name: str
    description: str
    patterns: List[re.Pattern[str]]
    severity: str


@dataclass
class _CompiledOOS:
    rule_id: str
    phrase: str
    pattern: re.Pattern[str]
    note: str


@dataclass
class _CompiledPrereq:
    tag: str
    description: str
    patterns: List[re.Pattern[str]]
    excludes_programs_with: str


@dataclass
class _CompiledAPKFP:
    rule_id: str
    name: str
    description: str
    patterns: List[re.Pattern[str]]
    prereq: Optional[str]
    verdict: str


# ─── Engine ───────────────────────────────────────────────────────────────────


class ScopeChecker:
    """
    Validates findings against H1 scope rules.

    Usage:
        checker = ScopeChecker()
        result = checker.check_findings(findings, program_scope={"excludes": ["physical access"]})
    """

    def __init__(self, rules_path: Optional[Path] = None) -> None:
        self._rules_path = rules_path or _DEFAULT_RULES_PATH
        self._cil_rules: List[_CompiledCIL] = []
        self._oos_rules: List[_CompiledOOS] = []
        self._prereq_rules: List[_CompiledPrereq] = []
        self._apk_fp_rules: List[_CompiledAPKFP] = []
        self._rate_limits: Dict[str, int] = {}
        self._mode: str = "warn"
        self._load_rules()

    def _load_rules(self) -> None:
        if not self._rules_path.exists():
            logger.warning("Scope rules file not found: %s", self._rules_path)
            return

        with open(self._rules_path) as f:
            raw = yaml.safe_load(f)

        if not raw:
            logger.warning("Empty scope rules file: %s", self._rules_path)
            return

        self._mode = raw.get("mode", "warn")

        # Compile CIL rules
        for item in raw.get("h1_core_ineligible", []):
            patterns = []
            for p in item.get("patterns", []):
                try:
                    patterns.append(re.compile(p))
                except re.error as e:
                    logger.warning("Bad CIL regex %s in %s: %s", p, item["id"], e)
            self._cil_rules.append(
                _CompiledCIL(
                    rule_id=item["id"],
                    name=item["name"],
                    description=item.get("description", ""),
                    patterns=patterns,
                    severity=item.get("severity", "WARN"),
                )
            )

        # Compile OOS rules
        for item in raw.get("oos_exclusion_phrases", []):
            try:
                pattern = re.compile(item["regex"])
            except re.error as e:
                logger.warning("Bad OOS regex in %s: %s", item["id"], e)
                continue
            self._oos_rules.append(
                _CompiledOOS(
                    rule_id=item["id"],
                    phrase=item["phrase"],
                    pattern=pattern,
                    note=item.get("note", ""),
                )
            )

        # Compile prerequisite tag rules
        for item in raw.get("prerequisite_tags", []):
            patterns = []
            for p in item.get("patterns", []):
                try:
                    patterns.append(re.compile(p))
                except re.error as e:
                    logger.warning("Bad prereq regex in %s: %s", item["tag"], e)
            self._prereq_rules.append(
                _CompiledPrereq(
                    tag=item["tag"],
                    description=item.get("description", ""),
                    patterns=patterns,
                    excludes_programs_with=item.get("excludes_programs_with", ""),
                )
            )

        # Compile APK FP indicators
        for item in raw.get("apk_fp_indicators", []):
            patterns = []
            for p in item.get("patterns", []):
                try:
                    patterns.append(re.compile(p))
                except re.error as e:
                    logger.warning("Bad APK FP regex in %s: %s", item["id"], e)
            self._apk_fp_rules.append(
                _CompiledAPKFP(
                    rule_id=item["id"],
                    name=item["name"],
                    description=item.get("description", ""),
                    patterns=patterns,
                    prereq=item.get("prereq"),
                    verdict=item.get("verdict", "INFO"),
                )
            )

        # Rate limits
        self._rate_limits = raw.get("rate_limits", {})

        logger.info(
            "Loaded scope rules: %d CIL, %d OOS, %d prereq, %d APK-FP (mode=%s)",
            len(self._cil_rules),
            len(self._oos_rules),
            len(self._prereq_rules),
            len(self._apk_fp_rules),
            self._mode,
        )

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def rate_limits(self) -> Dict[str, int]:
        return dict(self._rate_limits)

    def check_finding(
        self,
        finding: Dict[str, Any],
        program_scope: Optional[Dict[str, Any]] = None,
    ) -> ScopeVerdict:
        """Check a single finding against all scope rules."""
        hits: List[ScopeHit] = []
        prereq_tags: Set[str] = set()

        # Build searchable text from finding fields
        search_text = self._extract_text(finding)
        scope_excludes = set()
        if program_scope:
            for exc in program_scope.get("excludes", []):
                scope_excludes.add(exc.lower())

        # 1. Check H1-CIL
        for rule in self._cil_rules:
            for pattern in rule.patterns:
                m = pattern.search(search_text)
                if m:
                    hits.append(
                        ScopeHit(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            category="CIL",
                            severity=rule.severity,
                            matched_text=m.group(0),
                            description=rule.description,
                        )
                    )
                    break  # One match per CIL rule is enough

        # 2. Check OOS exclusion phrases
        for rule in self._oos_rules:
            m = rule.pattern.search(search_text)
            if m:
                hits.append(
                    ScopeHit(
                        rule_id=rule.rule_id,
                        rule_name=f"OOS: {rule.phrase}",
                        category="OOS",
                        severity="WARN",
                        matched_text=m.group(0),
                        description=rule.note,
                    )
                )

        # 3. Check prerequisite tags and cross-ref with program scope
        for rule in self._prereq_rules:
            for pattern in rule.patterns:
                m = pattern.search(search_text)
                if m:
                    prereq_tags.add(rule.tag)
                    # Check if program excludes this prerequisite
                    if rule.excludes_programs_with and scope_excludes:
                        for exc_phrase in rule.excludes_programs_with.split("|"):
                            if exc_phrase.strip().lower() in scope_excludes:
                                hits.append(
                                    ScopeHit(
                                        rule_id=f"PREREQ-{rule.tag}",
                                        rule_name=f"Prerequisite: {rule.tag}",
                                        category="PREREQ",
                                        severity="BLOCK",
                                        matched_text=m.group(0),
                                        description=(
                                            f"{rule.description}. "
                                            f"Program excludes '{exc_phrase.strip()}'."
                                        ),
                                    )
                                )
                                break
                    break

        # 4. Check APK-specific FP indicators
        for rule in self._apk_fp_rules:
            for pattern in rule.patterns:
                m = pattern.search(search_text)
                if m:
                    severity = rule.verdict
                    # Elevate if prereq matches program exclusion
                    if rule.prereq and rule.prereq in prereq_tags:
                        severity = "WARN"
                    if rule.prereq and scope_excludes:
                        for exc in scope_excludes:
                            if rule.prereq.lower() in exc:
                                severity = "BLOCK"
                                break
                    hits.append(
                        ScopeHit(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            category="APK_FP",
                            severity=severity,
                            matched_text=m.group(0),
                            description=rule.description,
                        )
                    )
                    break

        # Determine overall verdict
        status = "PASS"
        if any(h.severity == "BLOCK" for h in hits):
            status = "BLOCK" if self._mode == "block" else "WARN"
        elif hits:
            status = "WARN"

        return ScopeVerdict(status=status, hits=hits, prerequisite_tags=prereq_tags)

    def check_findings(
        self,
        findings: List[Dict[str, Any]],
        program_scope: Optional[Dict[str, Any]] = None,
    ) -> ScopeCheckResult:
        """Check multiple findings. Returns categorized results."""
        result = ScopeCheckResult()

        for finding in findings:
            verdict = self.check_finding(finding, program_scope)
            if verdict.status == "PASS":
                result.passed.append(finding)
            elif verdict.status == "BLOCK":
                result.blocked.append((finding, verdict))
                logger.warning(
                    "SCOPE BLOCKED: %s — %s",
                    finding.get("id", "unknown"),
                    "; ".join(verdict.reasons),
                )
            else:  # WARN
                result.warned.append((finding, verdict))
                logger.info(
                    "SCOPE WARN: %s — %s",
                    finding.get("id", "unknown"),
                    "; ".join(verdict.reasons),
                )

        logger.info(
            "Scope check complete: %d passed, %d warned, %d blocked",
            len(result.passed),
            len(result.warned),
            len(result.blocked),
        )
        return result

    @staticmethod
    def _extract_text(finding: Dict[str, Any]) -> str:
        """Extract searchable text from a finding dict."""
        parts = []
        for key in (
            "title",
            "description",
            "details",
            "summary",
            "finding_type",
            "vulnerability_type",
            "attack_vector",
            "prerequisites",
            "impact",
            "steps_to_reproduce",
            "poc",
            "remediation",
        ):
            val = finding.get(key)
            if isinstance(val, str):
                parts.append(val)
            elif isinstance(val, list):
                parts.extend(str(v) for v in val)

        # Also check nested metadata
        meta = finding.get("metadata", {})
        if isinstance(meta, dict):
            for key in ("attack_prerequisites", "scope_notes", "cvss_vector"):
                val = meta.get(key)
                if isinstance(val, str):
                    parts.append(val)

        return "\n".join(parts)
