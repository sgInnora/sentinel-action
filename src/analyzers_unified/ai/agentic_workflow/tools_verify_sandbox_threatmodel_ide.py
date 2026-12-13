"""Verification graph, sandbox executor, threat model engine, and IDE LSP tools.

Top1 rationale (2026-07-26):
- verification_graph provides PoC verification with Frida/sandbox integration —
  core for finding validation. Previously a capability island.
- SandboxExecutor provides unified sandbox execution (Qiling/gVisor/Local) —
  essential for safe PoC execution. Previously a capability island.
- ThreatModelEngine provides STRIDE threat modeling —
  core for proactive security. Previously a capability island.
- IDE LSP provides IDE security analysis via Language Server Protocol —
  essential for developer integration. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents verification results, sandbox output, threat models, or LSP diagnostics.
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
_HAS_VERIFY = True
_HAS_SANDBOX = True
_HAS_THREAT = True
_HAS_IDE = True


class VerifyGraphInput(BaseModel):
    pass


class SandboxInput(BaseModel):
    pass


class ThreatModelInput(BaseModel):
    code: str = Field(description="Source code to analyze for threats")
    target: str = Field(default="", description="Target name")


class IDELSPInput(BaseModel):
    pass


@tool("get_verification_graph_info", args_schema=VerifyGraphInput)
@standardize_tool_output
def get_verification_graph_info() -> Dict[str, Any]:
    """Get verification graph information for PoC verification.

    Returns available verification strategies and backend configuration
    for finding validation workflows.
    """
    if not _HAS_VERIFY:
        return {
            "backend_status": "unavailable",
            "error": "verification_graph not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.verification_graph import (
            Verdict,
            VerificationStrategy,
        )

        return {
            "backend_status": "real",
            "strategies": [str(s) for s in VerificationStrategy],
            "verdicts": [str(v) for v in Verdict],
            "description": "PoC verification graph with Frida/sandbox integration",
        }
    except Exception as e:
        logger.warning("get_verification_graph_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_sandbox_executor_info", args_schema=SandboxInput)
@standardize_tool_output
def get_sandbox_executor_info() -> Dict[str, Any]:
    """Get sandbox executor information for PoC execution.

    Returns available backends (Qiling/gVisor/Local), configuration,
    and execution history for safe PoC validation.
    """
    if not _HAS_SANDBOX:
        return {
            "backend_status": "unavailable",
            "error": "sandbox_executor not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.sandbox_executor import (
            SandboxBackendType,
            SandboxExecutor,
        )

        executor = SandboxExecutor()

        return {
            "backend_status": "real",
            "backends": [str(b) for b in SandboxBackendType],
            "preferred_backend": (
                str(executor.preferred_backend)
                if hasattr(executor, "preferred_backend")
                else "auto"
            ),
            "execution_history": (
                len(executor._execution_history) if hasattr(executor, "_execution_history") else 0
            ),
            "description": "Unified sandbox execution (Qiling/gVisor/Local)",
        }
    except Exception as e:
        logger.warning("get_sandbox_executor_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_threat_model", args_schema=ThreatModelInput)
@standardize_tool_output
def analyze_threat_model(code: str, target: str = "") -> Dict[str, Any]:
    """Analyze source code for threats using STRIDE threat modeling.

    Performs end-to-end threat modeling: data flow extraction, trust boundary
    detection, STRIDE classification, and DREAD scoring.
    """
    if not _HAS_THREAT:
        return {
            "backend_status": "unavailable",
            "error": "threat_model_engine not importable",
        }

    if not code:
        return {
            "backend_status": "unavailable",
            "error": "code is required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.threat_model_engine import ThreatModelEngine

        engine = ThreatModelEngine()
        model = engine.analyze(code, target=target)

        return {
            "backend_status": "real",
            "target": target,
            "threats_count": len(model.threats) if hasattr(model, "threats") else 0,
            "model": model.to_dict() if hasattr(model, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_threat_model failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_ide_lsp_info", args_schema=IDELSPInput)
@standardize_tool_output
def get_ide_lsp_info() -> Dict[str, Any]:
    """Get IDE-Sentinel LSP server information.

    Returns LSP capabilities, diagnostic methods, and code action
    configuration for IDE security integration.
    """
    if not _HAS_IDE:
        return {
            "backend_status": "unavailable",
            "error": "ide_sentinel_lsp not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.ide_sentinel_lsp import LSPMethod, LSPServer

        server = LSPServer()

        return {
            "backend_status": "real",
            "lsp_methods": [attr for attr in dir(LSPMethod) if not attr.startswith("_")],
            "initialized": server.initialized if hasattr(server, "initialized") else False,
            "documents_tracked": len(server.documents) if hasattr(server, "documents") else 0,
            "description": "IDE-Sentinel LSP server for security analysis",
        }
    except Exception as e:
        logger.warning("get_ide_lsp_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
