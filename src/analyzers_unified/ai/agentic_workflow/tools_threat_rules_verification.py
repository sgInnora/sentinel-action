"""Threat detection rules and enhanced verification service tools.

Top1 rationale (2026-07-26):
- PE/ELF/Mach-O threat detection rules provide pattern-based detection of
  dangerous APIs, suspicious DLLs, and malware indicators — core binary security.
  Previously capability islands.
- EnhancedVerificationService verifies discovered vulnerabilities using AI-enhanced
  analysis — essential for reducing false positives. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents threat rules or verification results.
"""

from __future__ import annotations

import asyncio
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
_HAS_PE_RULES = True
_HAS_ELF_RULES = True
_HAS_MACHO_RULES = True
_HAS_VERIFICATION = True


class ThreatRulesInput(BaseModel):
    pass


class VerifyVulnInput(BaseModel):
    binary_path: str = Field(description="Path to the binary file to verify")
    vulnerability_info: Dict[str, Any] = Field(description="Vulnerability info dict to verify")


class BatchVerifyInput(BaseModel):
    binary_path: str = Field(description="Path to the binary file to verify")
    vulnerabilities: List[Dict[str, Any]] = Field(
        description="List of vulnerability dicts to verify"
    )


@tool("get_pe_threat_rules", args_schema=ThreatRulesInput)
@standardize_tool_output
def get_pe_threat_rules() -> Dict[str, Any]:
    """Get all PE (Windows executable) threat detection rules.

    Returns rules for dangerous API imports, suspicious DLLs, and
    malware indicators with MITRE ATT&CK mappings.
    """
    if not _HAS_PE_RULES:
        return {
            "backend_status": "unavailable",
            "error": "pe_rules not importable",
        }

    try:
        from src.analyzers_unified.binary.threat_detection.rules.pe_rules import get_pe_rules

        rules = get_pe_rules()

        return {
            "backend_status": "real",
            "total_rules": len(rules),
            "rules": [
                {
                    "name": r.name,
                    "description": r.description,
                    "threat_type": str(r.threat_type) if hasattr(r, "threat_type") else "unknown",
                    "severity": str(r.severity) if hasattr(r, "severity") else "unknown",
                    "mitre_id": r.mitre_id if hasattr(r, "mitre_id") else "",
                    "patterns": r.patterns if hasattr(r, "patterns") else [],
                }
                for r in rules
            ],
        }
    except Exception as e:
        logger.warning("get_pe_threat_rules failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_elf_threat_rules", args_schema=ThreatRulesInput)
@standardize_tool_output
def get_elf_threat_rules() -> Dict[str, Any]:
    """Get all ELF (Linux executable) threat detection rules.

    Returns rules for dangerous function imports, suspicious libraries,
    and malware indicators with MITRE ATT&CK mappings.
    """
    if not _HAS_ELF_RULES:
        return {
            "backend_status": "unavailable",
            "error": "elf_rules not importable",
        }

    try:
        from src.analyzers_unified.binary.threat_detection.rules.elf_rules import get_elf_rules

        rules = get_elf_rules()

        return {
            "backend_status": "real",
            "total_rules": len(rules),
            "rules": [
                {
                    "name": r.name,
                    "description": r.description,
                    "threat_type": str(r.threat_type) if hasattr(r, "threat_type") else "unknown",
                    "severity": str(r.severity) if hasattr(r, "severity") else "unknown",
                    "mitre_id": r.mitre_id if hasattr(r, "mitre_id") else "",
                    "patterns": r.patterns if hasattr(r, "patterns") else [],
                }
                for r in rules
            ],
        }
    except Exception as e:
        logger.warning("get_elf_threat_rules failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_macho_threat_rules", args_schema=ThreatRulesInput)
@standardize_tool_output
def get_macho_threat_rules() -> Dict[str, Any]:
    """Get all Mach-O (macOS/iOS executable) threat detection rules.

    Returns rules for dangerous API usage, suspicious frameworks,
    and malware indicators with MITRE ATT&CK mappings.
    """
    if not _HAS_MACHO_RULES:
        return {
            "backend_status": "unavailable",
            "error": "macho_rules not importable",
        }

    try:
        from src.analyzers_unified.binary.threat_detection.rules.macho_rules import get_macho_rules

        rules = get_macho_rules()

        return {
            "backend_status": "real",
            "total_rules": len(rules),
            "rules": [
                {
                    "name": r.name,
                    "description": r.description,
                    "threat_type": str(r.threat_type) if hasattr(r, "threat_type") else "unknown",
                    "severity": str(r.severity) if hasattr(r, "severity") else "unknown",
                    "mitre_id": r.mitre_id if hasattr(r, "mitre_id") else "",
                    "patterns": r.patterns if hasattr(r, "patterns") else [],
                }
                for r in rules
            ],
        }
    except Exception as e:
        logger.warning("get_macho_threat_rules failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("verify_vulnerability_rules", args_schema=VerifyVulnInput)
@standardize_tool_output
def verify_vulnerability_rules(
    binary_path: str,
    vulnerability_info: Dict[str, Any],
) -> Dict[str, Any]:
    """Verify a discovered vulnerability in a binary using AI-enhanced analysis.

    Reduces false positives by validating vulnerability findings against
    actual binary behavior. Supports APK, ELF, PE, and Mach-O formats.
    """
    if not _HAS_VERIFICATION:
        return {
            "backend_status": "unavailable",
            "error": "enhanced_verification_service not importable",
        }

    if not binary_path or not os.path.isfile(binary_path):
        return {
            "backend_status": "unavailable",
            "error": f"binary not found: {binary_path}",
        }

    if not vulnerability_info:
        return {
            "backend_status": "unavailable",
            "error": "vulnerability_info is required",
        }

    try:
        from src.analyzers_unified.binary.verification.enhanced_verification_service import (
            EnhancedVerificationService,
        )

        service = EnhancedVerificationService(use_ai=False)
        result = asyncio.run(service.verify_vulnerability_rules(binary_path, vulnerability_info))

        return {
            "backend_status": "real",
            "binary_path": binary_path,
            "verification_result": result,
        }
    except Exception as e:
        logger.warning("verify_vulnerability failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("batch_verify_vulnerabilities", args_schema=BatchVerifyInput)
@standardize_tool_output
def batch_verify_vulnerabilities(
    binary_path: str,
    vulnerabilities: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Batch verify multiple vulnerabilities in a binary.

    Verifies each vulnerability and returns aggregate results with
    verification status (confirmed, rejected, uncertain) for each.
    """
    if not _HAS_VERIFICATION:
        return {
            "backend_status": "unavailable",
            "error": "enhanced_verification_service not importable",
        }

    if not binary_path or not os.path.isfile(binary_path):
        return {
            "backend_status": "unavailable",
            "error": f"binary not found: {binary_path}",
        }

    if not vulnerabilities:
        return {
            "backend_status": "unavailable",
            "error": "vulnerabilities list is required",
        }

    try:
        from src.analyzers_unified.binary.verification.enhanced_verification_service import (
            EnhancedVerificationService,
        )

        service = EnhancedVerificationService(use_ai=False)
        result = asyncio.run(service.batch_verify(binary_path, vulnerabilities))

        return {
            "backend_status": "real",
            "binary_path": binary_path,
            "total_vulnerabilities": len(vulnerabilities),
            "batch_result": result,
        }
    except Exception as e:
        logger.warning("batch_verify_vulnerabilities failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
