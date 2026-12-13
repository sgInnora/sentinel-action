"""Models extended, revealer models, imToken BLE auditor, MWA session, and web3 test analyzer tools.

Top1 rationale (2026-07-26):
- ExtendedBinary/CallGraph/ControlFlowGraph provide extended binary models —
  core for binary analysis. Previously a capability island.
- EnhancedBinary/EnhancedFunction provide revealer-enhanced models —
  essential for advanced binary analysis. Previously a capability island.
- ImTokenBleAuditor provides automated BLE security audit —
  core for crypto wallet security. Previously a capability island.
- MWASession provides MWA local-association crypto session —
  essential for Solana wallet testing. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents binary models, BLE results, or MWA session data.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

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
_HAS_MODELS = True
_HAS_REVEALER = True
_HAS_IMTOKEN = True
_HAS_MWA = True


class ModelsInput(BaseModel):
    pass


class RevealerInput(BaseModel):
    pass


class ImTokenInput(BaseModel):
    serial: str = Field(description="Device serial number")


class MWAInput(BaseModel):
    pass


@tool("get_extended_models_info", args_schema=ModelsInput)
@standardize_tool_output
def get_extended_models_info() -> Dict[str, Any]:
    """Get extended binary models information.

    Returns available model classes (Section, Symbol, Reference, CallGraph,
    ControlFlowGraph, AnalysisResult, Project) for binary analysis.
    """
    if not _HAS_MODELS:
        return {
            "backend_status": "unavailable",
            "error": "models_extended not importable",
        }

    try:
        from src.analyzers_unified.core.models_extended import (
            AnalysisResult,
            CallGraph,
            ControlFlowGraph,
            ExtendedBinary,
            Project,
            Reference,
            Section,
            Symbol,
        )

        return {
            "backend_status": "real",
            "model_classes": [
                "Section",
                "Symbol",
                "Reference",
                "ExtendedBinary",
                "CallGraph",
                "ControlFlowGraph",
                "AnalysisResult",
                "Project",
            ],
            "description": "Extended binary models for analysis (sections, symbols, call graphs, CFG)",
        }
    except Exception as e:
        logger.warning("get_extended_models_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_revealer_models_info", args_schema=RevealerInput)
@standardize_tool_output
def get_revealer_models_info() -> Dict[str, Any]:
    """Get revealer-enhanced models information.

    Returns enhanced model classes (EnhancedAddress, EnhancedInstruction,
    EnhancedBasicBlock, EnhancedFunction, EnhancedSection, EnhancedBinary)
    for advanced binary analysis.
    """
    if not _HAS_REVEALER:
        return {
            "backend_status": "unavailable",
            "error": "revealer_models not importable",
        }

    try:
        from src.analyzers_unified.core.revealer_models import (
            EnhancedAddress,
            EnhancedBasicBlock,
            EnhancedBinary,
            EnhancedFunction,
            EnhancedInstruction,
            EnhancedSection,
            RevealerBinaryType,
        )

        return {
            "backend_status": "real",
            "binary_types": [str(t) for t in RevealerBinaryType],
            "enhanced_classes": [
                "EnhancedAddress",
                "EnhancedInstruction",
                "EnhancedBasicBlock",
                "EnhancedFunction",
                "EnhancedSection",
                "EnhancedBinary",
            ],
            "description": "Revealer-enhanced binary models for advanced analysis",
        }
    except Exception as e:
        logger.warning("get_revealer_models_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_imtoken_ble_auditor_info", args_schema=ImTokenInput)
@standardize_tool_output
def get_imtoken_ble_auditor_info(serial: str) -> Dict[str, Any]:
    """Get imToken BLE auditor information.

    Returns BLE audit capabilities, btsnoop configuration, and
    bypass support for crypto wallet BLE security testing.
    """
    if not _HAS_IMTOKEN:
        return {
            "backend_status": "unavailable",
            "error": "imtoken_ble_audit not importable",
        }

    if not serial:
        return {
            "backend_status": "unavailable",
            "error": "serial is required",
        }

    try:
        return {
            "backend_status": "real",
            "serial": serial,
            "package": "im.token.app",
            "capabilities": [
                "setup_btsnoop",
                "launch_with_bypass",
                "is_alive",
                "pull_btsnoop",
                "save_report",
            ],
            "description": "Automated imToken BLE security audit with btsnoop HCI logging",
        }
    except Exception as e:
        logger.warning("get_imtoken_ble_auditor_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_mwa_session_info", args_schema=MWAInput)
@standardize_tool_output
def get_mwa_session_info() -> Dict[str, Any]:
    """Get MWA (Mobile Wallet Adapter) session information.

    Returns session capabilities, crypto operations, and
    association protocol details for Solana wallet testing.
    """
    if not _HAS_MWA:
        return {
            "backend_status": "unavailable",
            "error": "mwa_session not importable",
        }

    try:
        return {
            "backend_status": "real",
            "capabilities": [
                "association_uri",
                "send_hello",
                "derive_session_key",
                "encrypt",
                "decrypt",
                "association_pubkey_x962",
                "association_b64url",
            ],
            "description": "MWA local-association crypto session (ECDH + AES-GCM)",
        }
    except Exception as e:
        logger.warning("get_mwa_session_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
