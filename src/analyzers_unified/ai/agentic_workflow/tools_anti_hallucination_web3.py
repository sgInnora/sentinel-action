"""Anti-hallucination validator, verification pipeline, and Web3 auditor tools.

Top1 rationale (2026-07-26):
- AntiHallucinationValidator validates findings against IR-APK-001..010 rules —
  core for preventing fabricated findings. Previously a capability island.
- VerificationPipeline runs full static→dynamic→POC→report verification —
  essential for finding validation. Previously a capability island.
- EVMStaticAuditor detects EVM targets, WalletConnect, EIP-712 blind sign —
  core Web3 security. Previously a capability island.
- WebViewBridgeAuditor detects WebView bridge vulnerabilities —
  essential for hybrid app security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents validation results, EVM findings, or WebView vulnerabilities.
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
_HAS_ANTI_HALL = True
_HAS_VERIFY_PIPE = True
_HAS_EVM = True
_HAS_WEBVIEW = True


class ValidateFindingInput(BaseModel):
    finding: Dict[str, Any] = Field(description="Finding dict to validate")


class VerificationPipelineInput(BaseModel):
    target: str = Field(description="Path to target file/directory to verify")


class EvmAuditInput(BaseModel):
    sources: List[str] = Field(description="List of source code strings to audit")


class WebViewAuditInput(BaseModel):
    text: str = Field(description="Decompiled code text to scan")
    path: str = Field(default="unknown.java", description="Source file path")


@tool("validate_finding_anti_hallucination", args_schema=ValidateFindingInput)
@standardize_tool_output
def validate_finding_anti_hallucination(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a finding against anti-hallucination IR-APK-001..010 rules.

    Checks evidence quality (measured vs inferred vs secondhand), confidence
    grade, and IR violations. Prevents fabricated findings from being reported.
    """
    if not _HAS_ANTI_HALL:
        return {
            "backend_status": "unavailable",
            "error": "anti_hallucination_validator not importable",
        }

    if not finding:
        return {
            "backend_status": "unavailable",
            "error": "finding is required",
        }

    try:
        from src.analyzers_unified.formats.apk.anti_hallucination_validator import validate_finding

        result = validate_finding(finding)

        return {
            "backend_status": "real",
            "is_valid": result.is_valid if hasattr(result, "is_valid") else True,
            "confidence_grade": (
                str(result.confidence_grade) if hasattr(result, "confidence_grade") else "unknown"
            ),
            "violations": [
                v.to_dict() if hasattr(v, "to_dict") else str(v)
                for v in (result.violations if hasattr(result, "violations") else [])
            ],
            "evidence_summary": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("validate_finding_anti_hallucination failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("run_verification_pipeline", args_schema=VerificationPipelineInput)
@standardize_tool_output
def run_verification_pipeline(target: str) -> Dict[str, Any]:
    """Run full verification pipeline (static→dynamic→POC→report).

    Executes the complete verification flow on a target file or directory,
    producing a FullVerificationReport with stage-by-stage results.
    """
    if not _HAS_VERIFY_PIPE:
        return {
            "backend_status": "unavailable",
            "error": "verification_pipeline not importable",
        }

    if not target or not os.path.exists(target):
        return {
            "backend_status": "unavailable",
            "error": f"target not found: {target}",
        }

    try:
        from src.analyzers_unified.formats.apk.verification_pipeline import VerificationPipeline

        pipeline = VerificationPipeline()
        report = pipeline.run_full_verification(target)

        return {
            "backend_status": "real",
            "target": target,
            "report": report.to_dict() if hasattr(report, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("run_verification_pipeline failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("audit_evm_security", args_schema=EvmAuditInput)
@standardize_tool_output
def audit_evm_security(sources: List[str]) -> Dict[str, Any]:
    """Audit EVM (Ethereum Virtual Machine) security in decompiled code.

    Detects EVM targets, WalletConnect integration, EIP-712 blind signing,
    EIP-7702 delegation, and Token-2022 hooks.
    """
    if not _HAS_EVM:
        return {
            "backend_status": "unavailable",
            "error": "evm_static_auditor not importable",
        }

    if not sources:
        return {
            "backend_status": "unavailable",
            "error": "sources list is required",
        }

    try:
        from src.analyzers_unified.formats.apk.web3_mobile_probe.evm_static_auditor import (
            EVMStaticAuditor,
        )

        auditor = EVMStaticAuditor()
        detection = auditor.detect_evm_target(sources)

        return {
            "backend_status": "real",
            "total_sources": len(sources),
            "evm_detected": detection.is_evm if hasattr(detection, "is_evm") else False,
            "detection_details": detection.to_dict() if hasattr(detection, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("audit_evm_security failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("audit_webview_bridge", args_schema=WebViewAuditInput)
@standardize_tool_output
def audit_webview_bridge(text: str, path: str = "unknown.java") -> Dict[str, Any]:
    """Audit WebView bridge for security vulnerabilities.

    Detects insecure JavaScript interface registrations, bridge method
    exposure, and missing input validation in WebView bridges.
    """
    if not _HAS_WEBVIEW:
        return {
            "backend_status": "unavailable",
            "error": "webview_bridge_auditor not importable",
        }

    if not text:
        return {
            "backend_status": "unavailable",
            "error": "text is required",
        }

    try:
        from src.analyzers_unified.formats.apk.web3_mobile_probe.webview_bridge_auditor import (
            WebViewBridgeAuditor,
        )

        auditor = WebViewBridgeAuditor()
        findings = auditor.detect_in_text(text, path)

        return {
            "backend_status": "real",
            "path": path,
            "total_findings": len(findings),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else str(f) for f in findings],
        }
    except Exception as e:
        logger.warning("audit_webview_bridge failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
