#!/usr/bin/env python3
"""
False Positive Suppression Engine for APK Analysis Pipeline
=============================================================

Loads suppression rules from config/fp_suppression_rules.yml and evaluates
findings against them. Based on H1 CIC 30-round discussion results.

Rule categories:
- Auto-suppress: always false positives (public keys, test creds, known patterns)
- Require verification: may be valid with dynamic proof
- Cap severity: findings with restricted threat models
- SDK exports whitelist: known legitimate component exports
- CVSS sanity checks: override inflated CVSS scores
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml


logger = logging.getLogger(__name__)

# Path resolution: walk up from this file to find config/
_MODULE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _MODULE_DIR.parents[3]  # apk -> formats -> analyzers_unified -> src -> project root
_DEFAULT_RULES_PATH = _PROJECT_ROOT / "config" / "fp_suppression_rules.yml"

# Severity ranking for cap enforcement
_SEVERITY_RANK: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


# ─── Result dataclasses ────────────────────────────────────────────────────────


@dataclass
class FPVerdict:
    action: str  # "suppress", "require_verification", "pass", "cap_severity"
    rule_id: str
    justification: str
    max_severity: Optional[str] = None
    verification_instructions: Optional[str] = None
    dynamic_proof_present: bool = False  # Dynamic Proof Gate: finding carried execution_proof


@dataclass
class FilterResult:
    passed: List[Dict[str, Any]] = field(default_factory=list)
    suppressed: List[Tuple[Dict[str, Any], FPVerdict]] = field(default_factory=list)
    needs_verification: List[Tuple[Dict[str, Any], FPVerdict]] = field(default_factory=list)
    severity_capped: List[Tuple[Dict[str, Any], FPVerdict, str]] = field(default_factory=list)


# ─── Internal rule representations ────────────────────────────────────────────


@dataclass
class _CompiledRule:
    rule_id: str
    action: str
    finding_type: Optional[str]
    finding_type_pattern: Optional[re.Pattern[str]]
    value_pattern: Optional[re.Pattern[str]]
    context_pattern: Optional[re.Pattern[str]]
    url_pattern: Optional[re.Pattern[str]]
    justification: str
    max_severity: Optional[str]
    instructions: Optional[str]
    proof_gated: bool = False  # cap only applies when finding lacks dynamic execution_proof


@dataclass
class _SdkEntry:
    sdk_name: str
    pattern: re.Pattern[str]
    justification: str


@dataclass
class _CvssOverride:
    condition_raw: str
    finding_type: Optional[str]
    requires_local: bool
    requires_root: bool
    no_sensitive_data_proof: bool
    min_key_length: Optional[int]
    max_cvss: float
    justification: str


# ─── Engine ───────────────────────────────────────────────────────────────────


class FPSuppressionEngine:
    """
    Evaluates APK analysis findings against a YAML rule set and returns
    structured verdicts (suppress / require_verification / cap_severity / pass).
    """

    def __init__(self, rules_path: Optional[Path] = None) -> None:
        self._rules_path = Path(rules_path) if rules_path else _DEFAULT_RULES_PATH
        self._suppress_rules: List[_CompiledRule] = []
        self._verify_rules: List[_CompiledRule] = []
        self._sdk_entries: List[_SdkEntry] = []
        self._cvss_overrides: List[_CvssOverride] = []
        self._loaded = False
        self._load_rules()

    # ── Loading ──────────────────────────────────────────────────────────────

    def _load_rules(self) -> None:
        if not self._rules_path.exists():
            logger.warning("fp_suppression_rules not found, engine disabled: %s", self._rules_path)
            return

        try:
            with self._rules_path.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except Exception:
            logger.exception("Failed to load FP suppression rules: %s", self._rules_path)
            return

        for raw in data.get("suppressions", []):
            rule = self._compile_rule(raw, default_action="suppress")
            if rule:
                self._suppress_rules.append(rule)

        for raw in data.get("verifications", []):
            rule = self._compile_rule(raw, default_action=raw.get("action", "require_verification"))
            if rule:
                self._verify_rules.append(rule)

        for sdk_name, sdk_block in data.get("sdk_exports_whitelist", {}).items():
            justification = sdk_block.get("justification", "")
            for pattern_str in sdk_block.get("patterns", []):
                if not pattern_str:
                    continue
                try:
                    compiled = re.compile(str(pattern_str), re.IGNORECASE)
                    self._sdk_entries.append(
                        _SdkEntry(sdk_name=sdk_name, pattern=compiled, justification=justification)
                    )
                except re.error:
                    logger.warning("Invalid SDK pattern sdk=%s pattern=%s", sdk_name, pattern_str)

        for raw in data.get("cvss_overrides", []):
            override = self._compile_cvss_override(raw)
            if override:
                self._cvss_overrides.append(override)

        self._loaded = True
        logger.info(
            "FP suppression rules loaded: suppress=%d verify=%d sdk=%d cvss=%d",
            len(self._suppress_rules),
            len(self._verify_rules),
            len(self._sdk_entries),
            len(self._cvss_overrides),
        )

    def _compile_rule(self, raw: Dict[str, Any], default_action: str) -> Optional[_CompiledRule]:
        rule_id = raw.get("id", "UNKNOWN")
        action = raw.get("action", default_action)

        finding_type = raw.get("finding_type")
        finding_type_pattern: Optional[re.Pattern[str]] = None
        raw_ftp = raw.get("finding_type_pattern")
        if raw_ftp:
            try:
                finding_type_pattern = re.compile(raw_ftp, re.IGNORECASE)
            except re.error:
                logger.warning(
                    "Invalid finding_type_pattern rule_id=%s pattern=%s", rule_id, raw_ftp
                )
                return None

        match_block = raw.get("match", {})
        value_pattern: Optional[re.Pattern[str]] = None
        context_pattern: Optional[re.Pattern[str]] = None
        url_pattern: Optional[re.Pattern[str]] = None

        raw_pattern = match_block.get("pattern", "")
        if raw_pattern:
            try:
                value_pattern = re.compile(raw_pattern, re.IGNORECASE)
            except re.error:
                logger.warning("Invalid match pattern rule_id=%s pattern=%s", rule_id, raw_pattern)

        raw_context = match_block.get("context", "")
        if raw_context:
            try:
                context_pattern = re.compile(raw_context, re.IGNORECASE)
            except re.error:
                logger.warning(
                    "Invalid context pattern rule_id=%s pattern=%s", rule_id, raw_context
                )

        # VERIFY-URL-CREDS-EXTERNAL uses a URL-level pattern on match.pattern
        if rule_id == "VERIFY-URL-CREDS-EXTERNAL" and raw_pattern:
            url_pattern = value_pattern
            value_pattern = None

        max_severity = raw.get("max_severity") or raw.get("max_severity_without_proof")
        if isinstance(max_severity, str):
            max_severity = max_severity.upper()

        # Dynamic Proof Gate: a rule is proof-gated when it caps severity ONLY in the
        # absence of runtime evidence. Triggered by `max_severity_without_proof` key or
        # an explicit `requires_dynamic_proof: true`. Backward compatible — plain
        # `max_severity` cap rules stay non-gated (always cap).
        proof_gated = bool(raw.get("max_severity_without_proof")) or bool(
            raw.get("requires_dynamic_proof")
        )

        return _CompiledRule(
            rule_id=rule_id,
            action=action,
            finding_type=finding_type,
            finding_type_pattern=finding_type_pattern,
            value_pattern=value_pattern,
            context_pattern=context_pattern,
            url_pattern=url_pattern,
            justification=raw.get("justification", raw.get("description", "")),
            max_severity=max_severity,
            instructions=raw.get("instructions"),
            proof_gated=proof_gated,
        )

    def _compile_cvss_override(self, raw: Dict[str, Any]) -> Optional[_CvssOverride]:
        condition = raw.get("condition", "")
        finding_type: Optional[str] = None
        requires_local = "attack_vector == LOCAL" in condition
        requires_root = "requires_root" in condition
        no_sensitive_data_proof = "no_sensitive_data_proof" in condition
        min_key_length: Optional[int] = None

        ft_match = re.search(r"finding_type == (\w+)", condition)
        if ft_match:
            finding_type = ft_match.group(1)

        kl_match = re.search(r"key_length >= (\d+)", condition)
        if kl_match:
            min_key_length = int(kl_match.group(1))

        try:
            max_cvss = float(raw.get("max_cvss", 10.0))
        except (TypeError, ValueError):
            return None

        return _CvssOverride(
            condition_raw=condition,
            finding_type=finding_type,
            requires_local=requires_local,
            requires_root=requires_root,
            no_sensitive_data_proof=no_sensitive_data_proof,
            min_key_length=min_key_length,
            max_cvss=max_cvss,
            justification=raw.get("justification", ""),
        )

    # ── Core evaluation ───────────────────────────────────────────────────────

    def evaluate_finding(self, finding: Dict[str, Any]) -> FPVerdict:
        """
        Evaluate a single finding dict against all loaded rules.

        Returns the first matching verdict. If no rule matches, returns a PASS
        verdict with rule_id "PASS" and an empty justification.
        """
        if not self._loaded:
            return FPVerdict(
                action="pass", rule_id="ENGINE_DISABLED", justification="Rules not loaded"
            )

        finding_type = self._extract_finding_type(finding)
        value = self._extract_searchable_value(finding)

        # 1. Auto-suppress rules
        for rule in self._suppress_rules:
            if self._rule_matches(rule, finding_type, value, finding):
                return FPVerdict(
                    action="suppress",
                    rule_id=rule.rule_id,
                    justification=rule.justification,
                )

        # 2. Verification / cap rules (with Dynamic Proof Gate)
        for rule in self._verify_rules:
            if self._rule_matches(rule, finding_type, value, finding):
                has_proof = self._has_execution_proof(finding)
                # Dynamic Proof Gate: a proof-gated cap rule retains full severity
                # when the finding carries runtime evidence (anti-deception: only
                # dynamically-confirmed findings keep their elevated severity).
                if rule.proof_gated and rule.action == "cap_severity" and has_proof:
                    return FPVerdict(
                        action="pass",
                        rule_id=f"{rule.rule_id}_PROOF_CONFIRMED",
                        justification=(
                            "Dynamic execution_proof present; full severity retained. "
                            + rule.justification
                        ),
                        dynamic_proof_present=True,
                    )
                return FPVerdict(
                    action=rule.action,
                    rule_id=rule.rule_id,
                    justification=rule.justification,
                    max_severity=rule.max_severity,
                    verification_instructions=rule.instructions,
                    dynamic_proof_present=has_proof,
                )

        return FPVerdict(action="pass", rule_id="PASS", justification="")

    def _has_execution_proof(self, finding: Dict[str, Any]) -> bool:
        """Dynamic Proof Gate predicate.

        Returns True when a finding carries genuine runtime/dynamic evidence.
        Aligns with the CLAUDE.md anti-deception contract: dynamic tools must
        return execution_proof (process id / timestamp / command output), and
        backends must mark backend_status. A finding without any such proof is
        treated as static-only and is eligible for severity capping.
        """
        for key in ("execution_proof", "dynamic_proof", "runtime_proof", "poc_proof"):
            if finding.get(key):  # non-empty dict/str/list
                return True
        if str(finding.get("backend_status", "")).lower() == "real":
            return True
        if finding.get("runtime_executed") is True:
            return True
        if finding.get("dynamically_verified") is True:
            return True
        return False

    def _rule_matches(
        self,
        rule: _CompiledRule,
        finding_type: str,
        value: str,
        finding: Dict[str, Any],
    ) -> bool:
        # Type matching (exact string or regex pattern)
        if rule.finding_type is not None:
            if finding_type.upper() != rule.finding_type.upper():
                return False
        elif rule.finding_type_pattern is not None:
            if not rule.finding_type_pattern.search(finding_type):
                return False
        # If neither field set: rule matches any type (pure pattern match)

        # Value pattern
        if rule.value_pattern is not None:
            if not rule.value_pattern.search(value):
                return False

        # Context pattern (must appear somewhere in the full finding text)
        if rule.context_pattern is not None:
            full_text = self._full_finding_text(finding)
            if not rule.context_pattern.search(full_text):
                return False

        # URL pattern (specific to VERIFY-URL-CREDS-EXTERNAL)
        if rule.url_pattern is not None:
            if not rule.url_pattern.search(value):
                return False

        return True

    # ── Batch filter ─────────────────────────────────────────────────────────

    def filter_findings(self, findings: List[Dict[str, Any]]) -> FilterResult:
        result = FilterResult()
        for finding in findings:
            verdict = self.evaluate_finding(finding)
            if verdict.action == "suppress":
                result.suppressed.append((finding, verdict))
            elif verdict.action == "require_verification":
                result.needs_verification.append((finding, verdict))
            elif verdict.action == "cap_severity":
                original_severity = str(finding.get("severity", "")).upper()
                capped = self._apply_severity_cap(original_severity, verdict.max_severity)
                result.severity_capped.append((finding, verdict, original_severity))
                # Also add to passed with updated severity, caller can apply cap
                capped_finding = dict(finding)
                capped_finding["severity"] = capped
                result.passed.append(capped_finding)
            else:
                result.passed.append(finding)
        return result

    def _apply_severity_cap(self, current: str, max_sev: Optional[str]) -> str:
        if not max_sev:
            return current
        max_sev_upper = max_sev.upper()
        current_rank = _SEVERITY_RANK.get(current, 0)
        cap_rank = _SEVERITY_RANK.get(max_sev_upper, 0)
        if current_rank > cap_rank:
            return max_sev_upper
        return current

    # ── SDK export matching ───────────────────────────────────────────────────

    def match_sdk_export(self, component: str) -> Optional[str]:
        """
        Check if a component name matches a known SDK-required export.

        Returns the SDK name if matched, None otherwise.
        """
        for entry in self._sdk_entries:
            if entry.pattern.search(component):
                return entry.sdk_name
        return None

    # ── CVSS validation ───────────────────────────────────────────────────────

    def validate_cvss(self, finding: Dict[str, Any]) -> Optional[float]:
        """
        Apply CVSS sanity checks from the rules file.

        Returns the maximum allowed CVSS score for this finding based on its
        attributes, or None if no override applies.
        """
        finding_type = self._extract_finding_type(finding)
        attack_vector = str(finding.get("attack_vector", finding.get("cvss_av", ""))).upper()
        requires_root = bool(finding.get("requires_root", False))
        no_sensitive_proof = not bool(finding.get("sensitive_data_captured", False))
        key_length = finding.get("key_length")

        applicable: List[_CvssOverride] = []

        for override in self._cvss_overrides:
            if override.finding_type and finding_type.upper() != override.finding_type.upper():
                continue
            if override.requires_local and attack_vector not in ("LOCAL", "L"):
                continue
            if override.requires_root and not requires_root:
                continue
            if override.no_sensitive_data_proof and not no_sensitive_proof:
                continue
            if override.min_key_length is not None:
                if key_length is None:
                    continue
                if int(key_length) < override.min_key_length:
                    continue
            applicable.append(override)

        if not applicable:
            return None

        return min(o.max_cvss for o in applicable)

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _extract_finding_type(finding: Dict[str, Any]) -> str:
        for key in ("finding_type", "type", "vuln_type", "category", "title"):
            val = finding.get(key)
            if val:
                return str(val)
        return ""

    @staticmethod
    def _extract_searchable_value(finding: Dict[str, Any]) -> str:
        parts: List[str] = []
        for key in ("value", "evidence", "description", "detail", "url", "secret_value", "raw"):
            val = finding.get(key)
            if val is None:
                continue
            if isinstance(val, list):
                parts.extend(str(v) for v in val)
            else:
                parts.append(str(val))
        return " ".join(parts)

    @staticmethod
    def _full_finding_text(finding: Dict[str, Any]) -> str:
        return " ".join(str(v) for v in finding.values() if v is not None)

    # ── Stats / introspection ─────────────────────────────────────────────────

    def rule_count(self) -> Dict[str, int]:
        return {
            "suppress": len(self._suppress_rules),
            "verify_or_cap": len(self._verify_rules),
            "sdk_entries": len(self._sdk_entries),
            "cvss_overrides": len(self._cvss_overrides),
        }

    @property
    def is_loaded(self) -> bool:
        return self._loaded
