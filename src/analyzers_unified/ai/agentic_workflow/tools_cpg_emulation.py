"""Code Property Graph (CPG) analysis and binary emulation tools.

Top1 rationale (2026-07-26):
- Joern CPG is the industry standard for interprocedural code analysis
  (used by CodeQL, Semgrep, ShiftLeft). Previously a capability island.
- Qiling emulation enables sandboxed binary execution with syscall capture —
  a core dynamic analysis capability for firmware/IoT. Previously a capability island.

Honesty contract:
- backend_status=real when the engine actually executed.
- backend_status=unavailable when the binary/dependency is missing.
- Never invents CPG results or emulation traces.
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


try:
    from src.analyzers_unified.binary.cpg.joern_cpg import JoernCPGAnalyzer

    _HAS_JOERN = True
except ImportError as e:
    _HAS_JOERN = False
    logger.debug("joern_cpg engine unavailable: %s", e)

try:
    from src.analyzers_unified.binary.emulation.qiling_emulator import QilingEmulator

    _HAS_QILING = True
except ImportError as e:
    _HAS_QILING = False
    logger.debug("qiling_emulator engine unavailable: %s", e)


class CpgGenerateInput(BaseModel):
    source_path: str = Field(description="C/C++ source file or directory to analyze")
    output_path: Optional[str] = Field(default=None, description="Optional output cpg.bin path")


class CpgQueryInput(BaseModel):
    cpg_path: str = Field(description="Path to generated cpg.bin")
    query_body: str = Field(description="Joern query string (Scala-based DSL)")


class CpgTaintFlowInput(BaseModel):
    cpg_path: str = Field(description="Path to generated cpg.bin")
    source_pattern: str = Field(description="Source pattern (regex)")
    sink_pattern: str = Field(description="Sink pattern (regex)")


class EmulateInput(BaseModel):
    binary_path: str = Field(description="Path to ELF/firmware binary to emulate")
    rootfs: Optional[str] = Field(default=None, description="Root filesystem path for emulation")
    timeout: int = Field(default=0, description="Timeout in seconds (0=no limit)")
    argv: Optional[List[str]] = Field(default=None, description="Optional argv for the binary")


@tool("generate_cpg", args_schema=CpgGenerateInput)
@standardize_tool_output
def generate_cpg(source_path: str, output_path: Optional[str] = None) -> Dict[str, Any]:
    """Generate a Code Property Graph (CPG) from source code using Joern.

    The CPG enables interprocedural taint analysis, call graph queries, and
    vulnerability pattern matching. Requires joern-cli to be installed.
    """
    if not _HAS_JOERN:
        return {
            "backend_status": "unavailable",
            "error": "joern_cpg engine not importable",
        }

    try:
        analyzer = JoernCPGAnalyzer()
        if not analyzer.is_available():
            return {
                "backend_status": "unavailable",
                "error": "Joern not installed (joern-cli not found)",
            }

        result = analyzer.generate_cpg(source_path, output_path)
        return {
            "backend_status": result.backend_status,
            "success": result.success,
            "cpg_path": result.cpg_path if hasattr(result, "cpg_path") else None,
            "error": result.error if hasattr(result, "error") else None,
        }
    except Exception as e:
        logger.warning("generate_cpg failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("query_cpg", args_schema=CpgQueryInput)
@standardize_tool_output
def query_cpg(cpg_path: str, query_body: str) -> Dict[str, Any]:
    """Query a generated CPG with a Joern DSL query.

    Supports interprocedural call graph, data flow, and pattern queries.
    """
    if not _HAS_JOERN:
        return {
            "backend_status": "unavailable",
            "error": "joern_cpg engine not importable",
        }

    if not os.path.isfile(cpg_path):
        return {
            "backend_status": "unavailable",
            "error": f"CPG not found: {cpg_path}",
        }

    try:
        analyzer = JoernCPGAnalyzer()
        if not analyzer.is_available():
            return {
                "backend_status": "unavailable",
                "error": "Joern not installed",
            }

        result = analyzer.query(cpg_path, query_body)
        return {
            "backend_status": "real",
            "success": result.success if hasattr(result, "success") else True,
            "results": result.results if hasattr(result, "results") else [],
            "error": result.error if hasattr(result, "error") else None,
        }
    except Exception as e:
        logger.warning("query_cpg failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("find_taint_flows", args_schema=CpgTaintFlowInput)
@standardize_tool_output
def find_taint_flows(cpg_path: str, source_pattern: str, sink_pattern: str) -> Dict[str, Any]:
    """Find taint flows from source to sink patterns in a CPG.

    Interprocedural data flow analysis: traces how tainted data reaches
    dangerous sinks (e.g. SQL query, command execution).
    """
    if not _HAS_JOERN:
        return {
            "backend_status": "unavailable",
            "error": "joern_cpg engine not importable",
        }

    if not os.path.isfile(cpg_path):
        return {
            "backend_status": "unavailable",
            "error": f"CPG not found: {cpg_path}",
        }

    try:
        analyzer = JoernCPGAnalyzer()
        if not analyzer.is_available():
            return {
                "backend_status": "unavailable",
                "error": "Joern not installed",
            }

        flows = analyzer.find_taint_flows(cpg_path, source_pattern, sink_pattern)
        return {
            "backend_status": "real",
            "flows_found": len(flows) if flows else 0,
            "flows": [f.to_dict() if hasattr(f, "to_dict") else str(f) for f in (flows or [])],
        }
    except Exception as e:
        logger.warning("find_taint_flows failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("emulate_binary", args_schema=EmulateInput)
@standardize_tool_output
def emulate_binary(
    binary_path: str,
    rootfs: Optional[str] = None,
    timeout: int = 0,
    argv: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Emulate an ELF/firmware binary under Qiling with syscall capture.

    Captures file, network, and process syscalls for dynamic analysis.
    Requires qiling + keystone to be installed.
    """
    if not _HAS_QILING:
        return {
            "backend_status": "unavailable",
            "error": "qiling_emulator engine not importable",
        }

    if not os.path.isfile(binary_path):
        return {
            "backend_status": "unavailable",
            "error": f"binary not found: {binary_path}",
        }

    try:
        emulator = QilingEmulator(rootfs=rootfs)
        if not emulator.is_available():
            return {
                "backend_status": "unavailable",
                "error": "Qiling not installed (qiling + keystone required)",
            }

        result = emulator.run(binary_path, rootfs=rootfs, timeout=timeout, argv=argv)
        return {
            "backend_status": "real",
            "success": result.success if hasattr(result, "success") else True,
            "syscalls": result.to_dict().get("syscalls", []) if hasattr(result, "to_dict") else [],
            "stdout": result.to_dict().get("stdout", "") if hasattr(result, "to_dict") else "",
            "stderr": result.to_dict().get("stderr", "") if hasattr(result, "to_dict") else "",
            "error": result.error if hasattr(result, "error") else None,
        }
    except Exception as e:
        logger.warning("emulate_binary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
