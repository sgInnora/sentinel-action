"""Swift generics resolver, Capstone engine, activity monitor, and debug strategies tools.

Top1 rationale (2026-07-26):
- SwiftGenericsResolver resolves Swift generic types from binary metadata —
  core for Swift reverse engineering. Previously a capability island.
- CapstoneEngine provides multi-architecture disassembly —
  essential for binary analysis. Previously a capability island.
- ActivityMonitorAnalyzer detects macOS activity monitoring behavior —
  core for privacy analysis. Previously a capability island.
- DebuggingStrategies creates debug plans for vulnerability investigation —
  essential for dynamic analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents generic types, disassembly results, or monitoring findings.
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
_HAS_SWIFT_GENERICS = True
_HAS_CAPSTONE_ENGINE = True
_HAS_ACTIVITY = True
_HAS_DEBUG_STRAT = True


class SwiftGenericsInput(BaseModel):
    strings: List[str] = Field(description="List of strings extracted from binary")
    sections: List[str] = Field(default_factory=list, description="List of section names")


class CapstoneDisasmInput(BaseModel):
    file_path: str = Field(description="Path to the binary file to disassemble")
    architecture: str = Field(default="arm64", description="Architecture: arm64 or x86_64")
    max_instructions: int = Field(default=1000, description="Maximum instructions to disassemble")


class ActivityMonitorInput(BaseModel):
    imports: List[str] = Field(description="List of imported function names")
    strings: List[str] = Field(default_factory=list, description="List of extracted strings")


class DebugStrategyInput(BaseModel):
    target_binary: str = Field(description="Path to the target binary to debug")
    strategy: str = Field(
        default="basic", description="Debug strategy: basic, vulnerability, crash, memory"
    )


@tool("resolve_swift_generics", args_schema=SwiftGenericsInput)
@standardize_tool_output
def resolve_swift_generics(
    strings: List[str],
    sections: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Resolve Swift generic types from binary metadata.

    Extracts generic type parameters, protocol conformances, witness tables,
    and type erasure patterns for Swift reverse engineering.
    """
    if not _HAS_SWIFT_GENERICS:
        return {
            "backend_status": "unavailable",
            "error": "swift_generics_resolver not importable",
        }

    if not strings:
        return {
            "backend_status": "unavailable",
            "error": "strings list is required",
        }

    try:
        from src.analyzers_unified.formats.macho.swift_generics_resolver import (
            SwiftGenericsResolver,
        )

        resolver = SwiftGenericsResolver()
        result = resolver.analyze(strings=strings, sections=sections or [])
        summary = resolver.get_summary(result) if hasattr(resolver, "get_summary") else {}

        return {
            "backend_status": "real",
            "total_strings": len(strings),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("resolve_swift_generics failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("disassemble_binary", args_schema=CapstoneDisasmInput)
@standardize_tool_output
def disassemble_binary(
    file_path: str,
    architecture: str = "arm64",
    max_instructions: int = 1000,
) -> Dict[str, Any]:
    """Disassemble binary code using Capstone engine.

    Supports arm64 and x86_64 architectures. Returns disassembled instructions
    with addresses, mnemonics, and operands.
    """
    if not _HAS_CAPSTONE_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "capstone_engine not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.capstone_engine import CapstoneEngine

        engine = CapstoneEngine(architecture=architecture)

        if not engine.is_available:
            return {
                "backend_status": "unavailable",
                "error": "Capstone engine not available (install capstone)",
            }

        with open(file_path, "rb") as f:
            code = f.read()

        result = engine.disassemble(code, max_instructions=max_instructions)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "architecture": architecture,
            "instruction_count": len(result.instructions) if hasattr(result, "instructions") else 0,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("disassemble_binary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_activity_monitoring", args_schema=ActivityMonitorInput)
@standardize_tool_output
def analyze_activity_monitoring(
    imports: List[str],
    strings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Analyze macOS activity monitoring behavior in a binary.

    Detects screen recording, input monitoring, process observation,
    and other surveillance behaviors from imports and strings.
    """
    if not _HAS_ACTIVITY:
        return {
            "backend_status": "unavailable",
            "error": "activity_monitor not importable",
        }

    if not imports:
        return {
            "backend_status": "unavailable",
            "error": "imports list is required",
        }

    try:
        from src.analyzers_unified.formats.macho.activity_monitor import ActivityMonitorAnalyzer

        analyzer = ActivityMonitorAnalyzer()
        result = analyzer.analyze(imports=imports, strings=strings or [])
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "total_imports": len(imports),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_activity_monitoring failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_debug_strategy_stats", args_schema=DebugStrategyInput)
@standardize_tool_output
def get_debug_strategy_stats(
    target_binary: str,
    strategy: str = "basic",
) -> Dict[str, Any]:
    """Get debug strategy statistics for a target binary.

    Returns available debug strategies, plan statistics, and execution status
    for vulnerability investigation planning.
    """
    if not _HAS_DEBUG_STRAT:
        return {
            "backend_status": "unavailable",
            "error": "debugging_strategies not importable",
        }

    if not target_binary or not os.path.isfile(target_binary):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {target_binary}",
        }

    try:
        from src.analyzers_unified.core.gdb_enhanced.debugging_strategies import (
            DebuggingStrategies,
            DebugStrategy,
        )

        # Just get strategy stats without requiring a GDB session
        strategies = DebuggingStrategies(gdb_manager=None)
        stats = strategies.get_strategy_stats()

        return {
            "backend_status": "real",
            "target_binary": target_binary,
            "strategy": strategy,
            "stats": stats,
        }
    except Exception as e:
        logger.warning("get_debug_strategy_stats failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
