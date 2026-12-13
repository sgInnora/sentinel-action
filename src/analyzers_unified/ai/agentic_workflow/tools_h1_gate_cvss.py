"""H1 report renderer, pre-submission gate, and CVSS validator tools.

Top1 rationale (2026-07-26):
- H1ReportRenderer renders HackerOne vulnerability reports from structured data —
  core bug bounty workflow. Previously a capability island.
- PreSubmissionGate evaluates findings before submission (scope, FP, CVSS, prereq) —
  essential for submission quality control. Previously a capability island.
- CVSSValidator validates CVSS vectors against prerequisite tags (MITM, PHYSICAL, ROOT) —
  core for accurate severity scoring. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents report content, gate decisions, or CVSS corrections.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Lazy imports
_HAS_H1 = True
_HAS_GATE = True
_HAS_CVSS = True


class H1ReportInput(BaseModel):
    title: str = Field(description="Vulnerability title")
    severity: str = Field(description="Severity: critical, high, medium, low")
    description: str = Field(description="Vulnerability description")
    cwe_id: str = Field(default="", description="CWE identifier")
    cvss_score: Optional[float] = Field(default=None, description="CVSS score")
    evidence: str = Field(default="", description="Evidence/proof of concept")
    remediation: str = Field(default="", description="Remediation guidance")


class GateEvaluateInput(BaseModel):
    finding: Dict[str, Any] = Field(description="Finding dict to evaluate")
    cvss_vector: str = Field(default="", description="CVSS vector string")
    prereq_tags: List[str] = Field(
        default_factory=list, description="Prerequisite tags: MITM, PHYSICAL, ROOT, etc."
    )


class CvssValidateInput(BaseModel):
    cvss_vector: str = Field(description="CVSS 3.1 vector string")
    prereq_tags: List[str] = Field(
        default_factory=list, description="Prerequisite tags: MITM, PHYSICAL, ROOT, etc."
    )


@tool("render_h1_report", args_schema=H1ReportInput)
@standardize_tool_output
def render_h1_report(
    title: str,
    severity: str,
    description: str,
    cwe_id: str = "",
    cvss_score: Optional[float] = None,
    evidence: str = "",
    remediation: str = "",
) -> Dict[str, Any]:
    """Render a HackerOne vulnerability report from structured data.

    Produces a Markdown report formatted for HackerOne submission with
    title, severity, description, evidence, and remediation sections.
    """
    if not _HAS_H1:
        return {
            "backend_status": "unavailable",
            "error": "h1_report_renderer not importable",
        }

    if not title or not description:
        return {
            "backend_status": "unavailable",
            "error": "title and description are required",
        }

    try:
        from src.analyzers_unified.formats.apk.h1_report_renderer import (
            H1ReportData,
            H1ReportRenderer,
        )

        data = H1ReportData(
            title=title,
            severity=severity,
            description=description,
            cwe_id=cwe_id,
            cvss_score=cvss_score,
            evidence=evidence,
            remediation=remediation,
        )

        renderer = H1ReportRenderer()
        report = renderer.render(data)

        return {
            "backend_status": "real",
            "title": title,
            "severity": severity,
            "report_length": len(report) if report else 0,
            "report_content": report[:10000] if report else "",
        }
    except Exception as e:
        logger.warning("render_h1_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("evaluate_submission_gate", args_schema=GateEvaluateInput)
@standardize_tool_output
def evaluate_submission_gate(
    finding: Dict[str, Any],
    cvss_vector: str = "",
    prereq_tags: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Evaluate a finding against the pre-submission gate.

    Checks scope, false positive status, CVSS consistency, and prerequisites
    before allowing submission. Returns GO/NO_GO decision with blockers.
    """
    if not _HAS_GATE:
        return {
            "backend_status": "unavailable",
            "error": "pre_submission_gate not importable",
        }

    if not finding:
        return {
            "backend_status": "unavailable",
            "error": "finding is required",
        }

    try:
        from src.analyzers_unified.formats.apk.pre_submission_gate import PreSubmissionGate

        gate = PreSubmissionGate()
        tags_set = set(prereq_tags or [])
        decision = gate.evaluate(
            finding=finding,
            cvss_vector=cvss_vector,
            prereq_tags=tags_set,
        )

        return {
            "backend_status": "real",
            "decision": "GO" if decision.is_go() else "NO_GO",
            "summary": decision.summary() if hasattr(decision, "summary") else "",
            "blockers": [
                b.to_dict() if hasattr(b, "to_dict") else str(b)
                for b in (decision.blockers if hasattr(decision, "blockers") else [])
            ],
            "warnings": [
                w.to_dict() if hasattr(w, "to_dict") else str(w)
                for w in (decision.warnings if hasattr(decision, "warnings") else [])
            ],
            "scores": decision.scores if hasattr(decision, "scores") else {},
        }
    except Exception as e:
        logger.warning("evaluate_submission_gate failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("validate_cvss_vector", args_schema=CvssValidateInput)
@standardize_tool_output
def validate_cvss_vector(
    cvss_vector: str,
    prereq_tags: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Validate a CVSS 3.1 vector against prerequisite tags.

    Checks consistency between CVSS metrics and prerequisite conditions
    (e.g., AV:P should have PHYSICAL tag). Returns corrected vector if needed.
    """
    if not _HAS_CVSS:
        return {
            "backend_status": "unavailable",
            "error": "cvss_validator not importable",
        }

    if not cvss_vector:
        return {
            "backend_status": "unavailable",
            "error": "cvss_vector is required",
        }

    try:
        from src.analyzers_unified.formats.apk.cvss_validator import CVSSValidator

        validator = CVSSValidator()
        tags_set = set(prereq_tags or [])
        result = validator.validate(cvss_vector, tags_set)

        return {
            "backend_status": "real",
            "original_vector": (
                result.original_vector if hasattr(result, "original_vector") else cvss_vector
            ),
            "corrected_vector": (
                result.corrected_vector if hasattr(result, "corrected_vector") else cvss_vector
            ),
            "is_consistent": result.is_consistent if hasattr(result, "is_consistent") else True,
            "issues": [
                i.to_dict() if hasattr(i, "to_dict") else str(i)
                for i in (result.issues if hasattr(result, "issues") else [])
            ],
            "summary": result.summary() if hasattr(result, "summary") else "",
        }
    except Exception as e:
        logger.warning("validate_cvss_vector failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
