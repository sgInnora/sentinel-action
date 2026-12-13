"""Spec Kit pattern: AnalysisSpec — spec-first analysis contract.

Borrowed from GitHub Spec Kit (120K+ stars): force the AI to produce a
detailed specification BEFORE executing, reducing invalid tool calls
and unverifiable conclusions.

3LLM 20-round converged design (top1_cycle_20261031, R1-R20):
- Stage 0 gate: spec generated + cross-validated before full_scan
- Evidence reconciliation: tool results bound to evidence requirements
- Spec itself is a 3LLM cross-validation object
- 2LLM REVISE applied: spec_id/hash/budget/falsification_criterion

Usage:
    spec = AnalysisSpec.generate(apk_path, findings_context)
    report = spec.validate_execution(tool_results)
    if report.gate == "FAIL": ...
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Hypothesis:
    """A falsifiable security hypothesis about the target."""

    statement: str
    falsification_criterion: str  # what evidence would DISPROVE this
    supporting_evidence: list[str] = field(default_factory=list)
    disconfirming_evidence: list[str] = field(default_factory=list)

    def status(self) -> str:
        if self.disconfirming_evidence and not self.supporting_evidence:
            return "REFUTED"
        if self.supporting_evidence:
            return "SUPPORTED"
        return "UNTESTED"


@dataclass
class EvidenceRequirement:
    """What evidence must be collected to satisfy the spec."""

    requirement_id: str
    description: str
    tool_hint: str = ""  # suggested tool name
    artifact_type: str = "finding"  # finding | log | screenshot | network
    satisfied_by: str = ""  # evidence_id that satisfied this (filled during reconciliation)


@dataclass
class ToolConstraints:
    """Runtime-enforceable tool budget (2LLM REVISE: numeric caps)."""

    allowed_tools: list[str] = field(default_factory=list)  # empty = all
    max_tool_calls: int = 1000
    max_wall_clock_s: float = 1800.0


@dataclass
class AnalysisSpec:
    """Spec-first analysis contract (Spec Kit pattern for security scanning).

    Generated BEFORE tool execution; validated AFTER via reconciliation.
    The spec itself is a cross-validation object (3LLM independent review).
    """

    # Identity & audit (2LLM REVISE: spec_id/hash/author)
    spec_id: str = ""
    content_hash: str = ""
    author: str = "sentinel-ai"
    version: str = "1.0"

    # Scope
    target_path: str = ""
    target_format: str = ""  # apk | elf | pe | macho
    out_of_scope: list[str] = field(default_factory=list)  # non-goals

    # Hypotheses (falsifiable)
    hypotheses: list[Hypothesis] = field(default_factory=list)

    # Evidence contract
    evidence_requirements: list[EvidenceRequirement] = field(default_factory=list)

    # Success/stop criteria
    success_criteria: list[str] = field(default_factory=list)
    stop_criteria: list[str] = field(default_factory=list)

    # Tool budget (runtime-enforceable)
    tool_constraints: ToolConstraints = field(default_factory=ToolConstraints)

    # Confidence
    confidence_target: float = 0.8

    # Metadata
    created_at: float = field(default_factory=time.time)
    cross_validation_status: str = "PENDING"  # PENDING | PASS | FAIL

    def __post_init__(self) -> None:
        if not self.spec_id:
            self.spec_id = f"spec-{int(self.created_at)}-{hash(self.target_path) % 10000}"
        self.content_hash = self._compute_hash()

    def _compute_hash(self) -> str:
        content = json.dumps(
            {
                "target": self.target_path,
                "format": self.target_format,
                "hypotheses": [h.statement for h in self.hypotheses],
                "evidence_reqs": [e.requirement_id for e in self.evidence_requirements],
                "out_of_scope": self.out_of_scope,
            },
            sort_keys=True,
        )
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec_id": self.spec_id,
            "content_hash": self.content_hash,
            "author": self.author,
            "version": self.version,
            "target_path": self.target_path,
            "target_format": self.target_format,
            "out_of_scope": self.out_of_scope,
            "hypotheses": [
                {
                    "statement": h.statement,
                    "falsification_criterion": h.falsification_criterion,
                    "status": h.status(),
                    "supporting": h.supporting_evidence,
                    "disconfirming": h.disconfirming_evidence,
                }
                for h in self.hypotheses
            ],
            "evidence_requirements": [
                {
                    "requirement_id": e.requirement_id,
                    "description": e.description,
                    "tool_hint": e.tool_hint,
                    "satisfied_by": e.satisfied_by,
                }
                for e in self.evidence_requirements
            ],
            "success_criteria": self.success_criteria,
            "stop_criteria": self.stop_criteria,
            "tool_constraints": {
                "allowed_tools": self.tool_constraints.allowed_tools,
                "max_tool_calls": self.tool_constraints.max_tool_calls,
                "max_wall_clock_s": self.tool_constraints.max_wall_clock_s,
            },
            "confidence_target": self.confidence_target,
            "cross_validation_status": self.cross_validation_status,
        }

    def reconcile(self, tool_results: dict[str, Any]) -> SpecReconciliationReport:
        """Evidence reconciliation: match tool results to evidence requirements.

        This is the pass/fail gate — unmet requirements are explicit gaps,
        not silent passes.
        """
        report = SpecReconciliationReport(spec_id=self.spec_id)
        findings_count = 0

        for req in self.evidence_requirements:
            # Simple matching: tool produced findings of the expected type
            matched = False
            for tool_name, result in tool_results.items():
                if req.tool_hint and req.tool_hint not in tool_name:
                    continue
                data = result.get("data") if isinstance(result, dict) else result
                if data and req.artifact_type in ("finding", "any"):
                    if isinstance(data, dict) and data.get("findings"):
                        matched = True
                        req.satisfied_by = f"{tool_name}:{hash(str(data)) % 100000}"
                        break
                    elif isinstance(data, list) and data:
                        matched = True
                        req.satisfied_by = f"{tool_name}:{len(data)}"
                        break
            if matched:
                report.satisfied.append(req.requirement_id)
            else:
                report.gaps.append(req.requirement_id)

        # Hypothesis evaluation
        for hyp in self.hypotheses:
            if hyp.status() == "SUPPORTED":
                report.hypotheses_supported += 1
            elif hyp.status() == "REFUTED":
                report.hypotheses_refuted += 1

        # Gate: all evidence requirements satisfied?
        report.gate = "PASS" if not report.gaps else "FAIL"
        report.gap_rate = len(report.gaps) / max(len(self.evidence_requirements), 1)
        return report


@dataclass
class SpecReconciliationReport:
    """Post-execution reconciliation: spec vs actual evidence."""

    spec_id: str
    satisfied: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    hypotheses_supported: int = 0
    hypotheses_refuted: int = 0
    gate: str = "PENDING"
    gap_rate: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec_id": self.spec_id,
            "gate": self.gate,
            "satisfied_count": len(self.satisfied),
            "gap_count": len(self.gaps),
            "gap_rate": round(self.gap_rate, 3),
            "gaps": self.gaps,
            "hypotheses_supported": self.hypotheses_supported,
            "hypotheses_refuted": self.hypotheses_refuted,
        }


def generate_spec(
    target_path: str,
    target_format: str = "apk",
    hypotheses: list[dict] | None = None,
    evidence_reqs: list[dict] | None = None,
) -> AnalysisSpec:
    """Generate an AnalysisSpec from target metadata + optional LLM output.

    In production, hypotheses/evidence_reqs come from LLM analysis of the
    target. This factory provides sensible defaults for common formats.
    """
    if hypotheses is None:
        hypotheses = _default_hypotheses(target_format)
    if evidence_reqs is None:
        evidence_reqs = _default_evidence_reqs(target_format)

    spec = AnalysisSpec(
        target_path=target_path,
        target_format=target_format,
        hypotheses=[
            Hypothesis(
                statement=h["statement"],
                falsification_criterion=h.get("falsification_criterion", ""),
            )
            for h in hypotheses
        ],
        evidence_requirements=[
            EvidenceRequirement(
                requirement_id=e["requirement_id"],
                description=e["description"],
                tool_hint=e.get("tool_hint", ""),
                artifact_type=e.get("artifact_type", "finding"),
            )
            for e in evidence_reqs
        ],
    )
    return spec


def _default_hypotheses(fmt: str) -> list[dict]:
    """Format-appropriate default hypotheses."""
    common = [
        {
            "statement": "Target contains hardcoded secrets or API keys",
            "falsification_criterion": "No secrets found after string extraction + entropy analysis",
        },
        {
            "statement": "Target has insecure network communication",
            "falsification_criterion": "All network traffic uses TLS with valid certificate pinning",
        },
    ]
    if fmt == "apk":
        common.extend(
            [
                {
                    "statement": "Target uses WebView with JavaScript interface (potential XSS)",
                    "falsification_criterion": "No WebView or no addJavascriptInterface usage",
                },
                {
                    "statement": "Target exports components without permission protection",
                    "falsification_criterion": "All exported components have permission guards",
                },
            ]
        )
    elif fmt in ("elf", "pe", "macho"):
        common.extend(
            [
                {
                    "statement": "Binary contains stack buffer overflow vulnerability",
                    "falsification_criterion": "No unsafe memory operations found in static analysis",
                },
            ]
        )
    return common


def _default_evidence_reqs(fmt: str) -> list[dict]:
    """Format-appropriate default evidence requirements."""
    reqs = [
        {
            "requirement_id": "EV-001",
            "description": "String extraction completed with findings",
            "tool_hint": "string",
            "artifact_type": "finding",
        },
        {
            "requirement_id": "EV-002",
            "description": "Permission/security manifest analysis completed",
            "tool_hint": "permission",
            "artifact_type": "finding",
        },
    ]
    if fmt == "apk":
        reqs.append(
            {
                "requirement_id": "EV-003",
                "description": "Component export analysis completed",
                "tool_hint": "component",
                "artifact_type": "finding",
            }
        )
    return reqs


__all__ = [
    "AnalysisSpec",
    "Hypothesis",
    "EvidenceRequirement",
    "ToolConstraints",
    "SpecReconciliationReport",
    "generate_spec",
]
