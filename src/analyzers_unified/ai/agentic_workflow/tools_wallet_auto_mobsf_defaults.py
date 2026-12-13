"""Wallet hardening, auto-approve, MobSF, and APK defaults tools.

Top1 rationale (2026-07-26):
- WalletHardeningAuditor checks keystore user-auth and cert pinning —
  core for mobile wallet security. Previously a capability island.
- AutoApproveAuditor detects transaction auto-approve and third-party allowlists —
  essential for DeFi wallet security. Previously a capability island.
- MobSFAnalyzer provides MobSF-compatible APK analysis —
  industry-standard mobile security scanning. Previously a capability island.
- apk_analysis_defaults provides mandatory analysis dimensions and Frida hooks —
  core for analysis completeness. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents wallet findings, auto-approve results, or analysis defaults.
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
_HAS_WALLET = True
_HAS_AUTO = True
_HAS_MOBSF = True
_HAS_DEFAULTS = True


class WalletAuditInput(BaseModel):
    files: Dict[str, str] = Field(description="Dict of file path to decompiled code text")
    app_package_path: str = Field(
        default="", description="App package path for scoping (e.g. 'com/example/app')"
    )


class AutoApproveInput(BaseModel):
    text: str = Field(description="Decompiled code text to scan")
    path: str = Field(default="unknown.java", description="Source file path")


class MobsfAnalyzeInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")


class DefaultsInput(BaseModel):
    pass


@tool("audit_wallet_hardening", args_schema=WalletAuditInput)
@standardize_tool_output
def audit_wallet_hardening(
    files: Dict[str, str],
    app_package_path: str = "",
) -> Dict[str, Any]:
    """Audit mobile wallet hardening (keystore user-auth + cert pinning).

    Checks for keystore keys generated without user authentication binding
    and assesses certificate pinning implementation.
    """
    if not _HAS_WALLET:
        return {
            "backend_status": "unavailable",
            "error": "wallet_hardening_auditor not importable",
        }

    if not files:
        return {
            "backend_status": "unavailable",
            "error": "files dict is required",
        }

    try:
        from src.analyzers_unified.formats.apk.web3_mobile_probe.wallet_hardening_auditor import (
            WalletHardeningAuditor,
        )

        auditor = WalletHardeningAuditor()
        keystore_findings = auditor.detect_keystore_no_user_auth(files, app_package_path)
        cert_findings = auditor.assess_cert_pinning(files)

        return {
            "backend_status": "real",
            "total_files": len(files),
            "keystore_findings": keystore_findings,
            "cert_pinning_findings": cert_findings,
            "total_findings": len(keystore_findings) + len(cert_findings),
        }
    except Exception as e:
        logger.warning("audit_wallet_hardening failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("detect_auto_approve", args_schema=AutoApproveInput)
@standardize_tool_output
def detect_auto_approve(text: str, path: str = "unknown.java") -> Dict[str, Any]:
    """Detect transaction auto-approve settings and third-party allowlists.

    Identifies auto-approve keys and third-party auto-connect domains
    that may enable unauthorized transaction signing.
    """
    if not _HAS_AUTO:
        return {
            "backend_status": "unavailable",
            "error": "auto_approve_auditor not importable",
        }

    if not text:
        return {
            "backend_status": "unavailable",
            "error": "text is required",
        }

    try:
        from src.analyzers_unified.formats.apk.web3_mobile_probe.auto_approve_auditor import (
            AutoApproveAuditor,
        )

        auditor = AutoApproveAuditor()
        findings = auditor.detect_in_text(text, path)

        return {
            "backend_status": "real",
            "path": path,
            "total_findings": len(findings),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else str(f) for f in findings],
        }
    except Exception as e:
        logger.warning("detect_auto_approve failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_apk_mobsf", args_schema=MobsfAnalyzeInput)
@standardize_tool_output
def analyze_apk_mobsf(apk_path: str) -> Dict[str, Any]:
    """Analyze an APK using MobSF-compatible analysis.

    Provides industry-standard mobile security scanning including
    manifest analysis, certificate analysis, and string extraction.
    """
    if not _HAS_MOBSF:
        return {
            "backend_status": "unavailable",
            "error": "mobsf_analyzer not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        from src.analyzers_unified.formats.apk.mobsf_analyzer import MobSFAnalyzer

        analyzer = MobSFAnalyzer()
        result = analyzer.analyze_apk(apk_path)

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "analysis_result": (
                analyzer.get_analysis_result() if hasattr(analyzer, "get_analysis_result") else {}
            ),
        }
    except Exception as e:
        logger.warning("analyze_apk_mobsf failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_apk_analysis_defaults", args_schema=DefaultsInput)
@standardize_tool_output
def get_apk_analysis_defaults() -> Dict[str, Any]:
    """Get APK analysis default configuration.

    Returns mandatory analysis dimensions, Frida hook dimensions,
    and AI prompt template for comprehensive APK analysis.
    """
    if not _HAS_DEFAULTS:
        return {
            "backend_status": "unavailable",
            "error": "apk_analysis_defaults not importable",
        }

    try:
        from src.analyzers_unified.formats.apk.apk_analysis_defaults import (
            get_defaults,
            get_frida_hooks,
            get_mandatory_dimensions,
        )

        return {
            "backend_status": "real",
            "defaults": get_defaults(),
            "mandatory_dimensions": get_mandatory_dimensions(),
            "frida_hooks": get_frida_hooks(),
        }
    except Exception as e:
        logger.warning("get_apk_analysis_defaults failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
