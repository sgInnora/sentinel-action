#!/usr/bin/env python3
"""
LLM-Enhanced Decompilation Tools (toolchain acceleration v2.0)
==============================================================

2 tools: llm_decompile_function, llm_batch_decompile

Design rationale (CIC R1-R6 consensus):
- decai v1.3.0: r2 native LLM decompiler plugin (Ollama/OpenAI API)
- Enhances r2ghidra output with LLM semantic understanding
- Variable naming, type inference, code cleanup via LLM
- Batch mode for analyzing top-N hot functions
- Uses AI Gateway (8767) → Ollama Cloud (qwen3-coder:480b)
"""

import json
import logging
import os
import time
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    import r2pipe

    _HAS_R2PIPE = True
except ImportError:
    _HAS_R2PIPE = False

try:
    from src.analyzers_unified.adapters.radare2.pool import R2Pool

    _HAS_R2POOL = True
except ImportError:
    _HAS_R2POOL = False


def _get_r2_connection(binary_path: str, flags: Optional[Any] = None, analyze: bool = True) -> Any:
    """Get r2pipe connection, preferring pool when available."""
    if flags is None:
        flags = ["-2"]
    if _HAS_R2POOL:
        pool = R2Pool.get_instance()
        conn = pool.acquire(binary_path, flags=flags, analyze=analyze)
        return conn, True
    if _HAS_R2PIPE:
        r2 = r2pipe.open(binary_path, flags=flags)
        if analyze:
            r2.cmd("aaa")
        return r2, False
    raise RuntimeError("r2pipe not available")


def _release_r2(conn: Any, is_pooled: bool) -> None:
    """Release r2pipe connection."""
    if is_pooled and _HAS_R2POOL:
        R2Pool.get_instance().release(conn)
    else:
        try:
            if hasattr(conn, "quit"):
                conn.quit()
        except Exception:
            pass


# Decai configuration for AI Gateway
_DECAI_API = os.environ.get("SENTINEL_DECAI_API", "ollama")
_DECAI_BASEURL = os.environ.get("SENTINEL_DECAI_BASEURL", "http://127.0.0.1:8767/v1")
_DECAI_MODEL = os.environ.get("SENTINEL_DECAI_MODEL", "qwen3-coder:480b")


def _configure_decai(r2: Any) -> bool:
    """Configure decai plugin for LLM-enhanced decompilation.

    Returns True if decai is available, False otherwise.
    """
    try:
        # Check if decai is loaded
        help_output = r2.cmd("decai -h")
        if "decai" not in help_output.lower():
            return False

        # Configure decai
        r2.cmd(f"decai -e api={_DECAI_API}")
        r2.cmd(f"decai -e baseurl={_DECAI_BASEURL}")
        r2.cmd(f"decai -e model={_DECAI_MODEL}")
        r2.cmd("decai -e cache=true")
        r2.cmd("decai -e lang=C")
        return True
    except Exception as e:
        logger.warning(f"decai configuration failed: {e}")
        return False


# ============================================================
# Tool 1: llm_decompile_function
# ============================================================


class LLMDecompileInput(BaseModel):
    binary_path: str = Field(description="Path to binary file (ELF/PE/Mach-O)")
    function_name: Optional[str] = Field(
        None, description="Function name to decompile (e.g. 'main')"
    )
    function_address: Optional[str] = Field(
        None, description="Function address in hex (e.g. '0x100003f00')"
    )
    enhance_mode: str = Field(
        default="decompile",
        description="Mode: 'decompile' (LLM-enhanced C output), "
        "'explain' (function purpose analysis), "
        "'vulnerabilities' (security audit)",
    )


@tool(args_schema=LLMDecompileInput)
@standardize_tool_output
def llm_decompile_function(
    binary_path: str,
    function_name: Optional[str] = None,
    function_address: Optional[str] = None,
    enhance_mode: str = "decompile",
) -> Dict[str, Any]:
    """LLM-enhanced function decompilation using r2 decai plugin.

    Combines r2ghidra structural decompilation with LLM semantic enhancement:
    - Variable naming and type inference via LLM
    - Code cleanup and simplification
    - Vulnerability pattern detection
    - Function purpose explanation

    Uses AI Gateway → Ollama Cloud (qwen3-coder:480b) for inference.
    Falls back to r2ghidra (pdg) if decai is unavailable.
    """
    if not _HAS_R2PIPE:
        return {"error": "r2pipe not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    conn, is_pooled = None, False

    try:
        conn, is_pooled = _get_r2_connection(binary_path)

        # Seek to target function
        if function_name:
            conn.cmd(f"s {function_name}")
        elif function_address:
            conn.cmd(f"s {function_address}")
        else:
            # Default: analyze current function
            pass

        # Get function info
        func_info = conn.cmdj("afij") or [{}]
        func_data = func_info[0] if func_info else {}
        func_name = func_data.get("name", "unknown")
        func_size = func_data.get("size", 0)

        result = {
            "function_name": func_name,
            "address": func_data.get("offset", 0),
            "size": func_size,
            "mode": enhance_mode,
        }

        # Try decai first (LLM-enhanced)
        decai_available = _configure_decai(conn)

        if decai_available:
            if enhance_mode == "decompile":
                # LLM-enhanced decompilation
                llm_code = conn.cmd("decai -d")
                result["decompiled_code"] = llm_code.strip()
                result["method"] = "decai_llm"
                result["model"] = _DECAI_MODEL
            elif enhance_mode == "explain":
                llm_explanation = conn.cmd(
                    'decai -dD "Explain the purpose of this function, '
                    'its parameters, return value, and any security implications"'
                )
                result["explanation"] = llm_explanation.strip()
                result["method"] = "decai_explain"
            elif enhance_mode == "vulnerabilities":
                llm_vulns = conn.cmd(
                    'decai -dD "Identify all security vulnerabilities in this function: '
                    "buffer overflows, format strings, integer overflows, use-after-free, "
                    'race conditions, injection points. Output as JSON array."'
                )
                result["vulnerability_analysis"] = llm_vulns.strip()
                result["method"] = "decai_vuln_scan"
        else:
            # Fallback: r2ghidra without LLM
            ghidra_code = conn.cmd("pdg")
            result["decompiled_code"] = ghidra_code.strip() if ghidra_code else ""
            result["method"] = "r2ghidra_fallback"

        # Get xrefs for context
        xrefs_to = conn.cmdj("axtj") or []
        xrefs_from = conn.cmdj("axfj") or []
        result["xrefs_to"] = len(xrefs_to)
        result["xrefs_from"] = len(xrefs_from)

        elapsed = time.time() - start_time
        result["elapsed_seconds"] = round(elapsed, 3)

        # Register to ArtifactRegistry
        ArtifactRegistry.register(f"llm_decompile_{func_name}", result)

        return result

    except Exception as e:
        logger.error(f"LLM decompile failed: {e}")
        return {
            "error": str(e),
            "status": "decompile_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
    finally:
        if conn:
            _release_r2(conn, is_pooled)


# ============================================================
# Tool 2: llm_batch_decompile
# ============================================================


class LLMBatchDecompileInput(BaseModel):
    binary_path: str = Field(description="Path to binary file")
    max_functions: int = Field(default=20, description="Maximum number of functions to decompile")
    sort_by: str = Field(
        default="size",
        description="Sort functions by: 'size' (largest first), "
        "'xrefs' (most referenced), 'name' (alphabetical)",
    )
    min_size: int = Field(default=32, description="Minimum function size in bytes to include")


@tool(args_schema=LLMBatchDecompileInput)
@standardize_tool_output
def llm_batch_decompile(
    binary_path: str,
    max_functions: int = 20,
    sort_by: str = "size",
    min_size: int = 32,
) -> Dict[str, Any]:
    """Batch LLM-enhanced decompilation of top-N functions in a binary.

    Selects the most interesting functions (by size, xrefs, or name),
    then decompiles each using decai with LLM enhancement.

    Useful for quick binary overview and automated security triage.
    Results are registered to ArtifactRegistry for downstream tools.
    """
    if not _HAS_R2PIPE:
        return {"error": "r2pipe not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    conn, is_pooled = None, False

    try:
        conn, is_pooled = _get_r2_connection(binary_path)

        # Get all functions
        functions = conn.cmdj("aflj") or []
        if not functions:
            return {
                "error": "No functions found in binary",
                "status": "no_functions",
            }

        # Filter by minimum size
        functions = [f for f in functions if f.get("size", 0) >= min_size]

        # Enrich with SMDA CFG data if available (prioritize complex functions)
        smda_data = ArtifactRegistry.find("smda_analysis")
        if smda_data and isinstance(smda_data, dict):
            smda_funcs = smda_data.get("data", {}).get("functions", [])
            if isinstance(smda_funcs, list):
                smda_complexity = {}
                for sf in smda_funcs:
                    if isinstance(sf, dict):
                        addr = sf.get("offset", sf.get("address", 0))
                        smda_complexity[addr] = sf.get("num_blocks", 1)
                for f in functions:
                    f["_cfg_blocks"] = smda_complexity.get(f.get("offset", 0), 1)

        # Sort functions
        if sort_by == "size":
            functions.sort(key=lambda f: f.get("size", 0), reverse=True)
        elif sort_by == "xrefs":
            functions.sort(key=lambda f: f.get("nargs", 0), reverse=True)
        elif sort_by == "name":
            functions.sort(key=lambda f: f.get("name", ""))

        # Limit to max_functions
        target_functions = functions[:max_functions]

        # Configure decai
        decai_available = _configure_decai(conn)

        decompiled = []
        errors = []

        for func in target_functions:
            func_name = func.get("name", "unknown")
            func_offset = func.get("offset", 0)

            try:
                conn.cmd(f"s {func_offset}")

                if decai_available:
                    code = conn.cmd("decai -d")
                    method = "decai_llm"
                else:
                    code = conn.cmd("pdg")
                    method = "r2ghidra_fallback"

                decompiled.append(
                    {
                        "name": func_name,
                        "address": hex(func_offset),
                        "size": func.get("size", 0),
                        "code": (code.strip()[:2000] if code else ""),
                        "method": method,
                    }
                )
            except Exception as e:
                errors.append(
                    {
                        "name": func_name,
                        "error": str(e),
                    }
                )

        elapsed = time.time() - start_time

        result = {
            "binary": os.path.basename(binary_path),
            "total_functions": len(functions),
            "decompiled_count": len(decompiled),
            "error_count": len(errors),
            "sort_by": sort_by,
            "min_size": min_size,
            "functions": decompiled,
            "errors": errors[:5],  # Limit error reporting
            "elapsed_seconds": round(elapsed, 3),
        }

        # Register batch results
        ArtifactRegistry.register("llm_batch_decompile", result)

        return result

    except Exception as e:
        logger.error(f"Batch decompile failed: {e}")
        return {
            "error": str(e),
            "status": "batch_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
    finally:
        if conn:
            _release_r2(conn, is_pooled)
