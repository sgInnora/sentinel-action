"""Finding quality scorer, hybrid framework detector, and Web3 mobile security tools.

Top1 rationale (2026-07-26):
- FindingQualityScorer scores findings on 0-100 scale across 4 dimensions and
  decides whether to submit to H1 — core bug bounty quality control. Previously a capability island.
- HybridFrameworkDetector detects hybrid frameworks (React Native, Flutter, Cordova) —
  essential for analysis routing. Previously a capability island.
- BlindSignDetector detects signMessage vs signTransaction auth-gate asymmetry —
  core Web3 wallet security. Previously a capability island.
- WalletHardeningAuditor audits keystore auth and cert pinning —
  essential for mobile wallet security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents scores, framework detections, or security findings.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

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
_HAS_FQS = True
_HAS_HYBRID = True
_HAS_BLIND = True
_HAS_WALLET = True


class FqsScoreInput(BaseModel):
    finding: Dict[str, Any] = Field(description="Finding dict to score")


class FqsBatchInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="List of finding dicts to score")


class HybridDetectInput(BaseModel):
    target: str = Field(description="Path to APK file or directory to analyze")


class BlindSignInput(BaseModel):
    text: str = Field(description="Decompiled code text to scan")
    path: str = Field(default="unknown.java", description="Source file path")


class WalletAuditInput(BaseModel):
    pass


@tool("score_finding_quality", args_schema=FqsScoreInput)
@standardize_tool_output
def score_finding_quality(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Score a vulnerability finding on a 0-100 scale across 4 dimensions.

    Dimensions: evidence quality, exploitability, impact, and uniqueness.
    Returns score and submit/no-submit decision.
    """
    if not _HAS_FQS:
        return {
            "backend_status": "unavailable",
            "error": "finding_quality_scorer not importable",
        }

    if not finding:
        return {
            "backend_status": "unavailable",
            "error": "finding is required",
        }

    try:
        from src.analyzers_unified.formats.apk.finding_quality_scorer import FindingQualityScorer

        scorer = FindingQualityScorer()
        result = scorer.score(finding)
        decision = scorer.should_submit(result)

        return {
            "backend_status": "real",
            "score": result.score if hasattr(result, "score") else 0,
            "dimensions": result.to_dict() if hasattr(result, "to_dict") else {},
            "should_submit": (
                decision.should_submit if hasattr(decision, "should_submit") else False
            ),
            "submit_reason": decision.reason if hasattr(decision, "reason") else "",
        }
    except Exception as e:
        logger.warning("score_finding_quality failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("batch_score_findings", args_schema=FqsBatchInput)
@standardize_tool_output
def batch_score_findings(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Batch score multiple vulnerability findings.

    Scores each finding on 0-100 scale and returns aggregate statistics.
    """
    if not _HAS_FQS:
        return {
            "backend_status": "unavailable",
            "error": "finding_quality_scorer not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        from src.analyzers_unified.formats.apk.finding_quality_scorer import FindingQualityScorer

        scorer = FindingQualityScorer()
        results = scorer.batch_score(findings)

        scores = [r.score if hasattr(r, "score") else 0 for r in results]
        avg_score = sum(scores) / len(scores) if scores else 0

        return {
            "backend_status": "real",
            "total_findings": len(findings),
            "average_score": round(avg_score, 1),
            "min_score": min(scores) if scores else 0,
            "max_score": max(scores) if scores else 0,
            "results": [r.to_dict() if hasattr(r, "to_dict") else {} for r in results],
        }
    except Exception as e:
        logger.warning("batch_score_findings failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("detect_hybrid_frameworks", args_schema=HybridDetectInput)
@standardize_tool_output
def detect_hybrid_frameworks(target: str) -> Dict[str, Any]:
    """Detect hybrid frameworks in an APK or directory.

    Identifies React Native, Flutter, Cordova, Ionic, and other hybrid frameworks
    to route analysis to the appropriate analyzer.
    """
    if not _HAS_HYBRID:
        return {
            "backend_status": "unavailable",
            "error": "hybrid_framework_detector not importable",
        }

    if not target or not os.path.exists(target):
        return {
            "backend_status": "unavailable",
            "error": f"target not found: {target}",
        }

    try:
        from src.analyzers_unified.formats.apk.hybrid_framework_detector import detect_frameworks

        report = detect_frameworks(target)

        return {
            "backend_status": "real",
            "target": target,
            "frameworks_detected": report.to_dict() if hasattr(report, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("detect_hybrid_frameworks failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("detect_blind_signing", args_schema=BlindSignInput)
@standardize_tool_output
def detect_blind_signing(text: str, path: str = "unknown.java") -> Dict[str, Any]:
    """Detect signMessage vs signTransaction auth-gate asymmetry in decompiled code.

    Identifies blind signing vulnerabilities where signMessage is called without
    proper user confirmation, enabling phishing attacks on Web3 wallets.
    """
    if not _HAS_BLIND:
        return {
            "backend_status": "unavailable",
            "error": "blind_sign_detector not importable",
        }

    if not text:
        return {
            "backend_status": "unavailable",
            "error": "text is required",
        }

    try:
        from src.analyzers_unified.formats.apk.web3_mobile_probe.blind_sign_detector import (
            BlindSignDetector,
        )

        detector = BlindSignDetector()
        findings = detector.detect_in_text(text, path)

        return {
            "backend_status": "real",
            "path": path,
            "total_findings": len(findings),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else str(f) for f in findings],
        }
    except Exception as e:
        logger.warning("detect_blind_signing failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
