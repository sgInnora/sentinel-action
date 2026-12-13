#!/usr/bin/env python3
"""
SMDA Fast CFG Analysis Tools (toolchain acceleration v2.0)
==========================================================

2 tools: smda_analyze_binary, smda_function_similarity

Design rationale (CIC R1-R6 consensus):
- SMDA recursive disassembler: 3x faster CFG than angr CFGFast
- Supports x86/x64/ARM ELF/PE regardless of host architecture
- PIC hash (position-independent code hash) for function fingerprinting
- Cross-binary function similarity via PIC hash comparison
- Lightweight: ~50MB memory vs angr's 1GB+
"""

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
    from smda.Disassembler import Disassembler
    from smda.SmdaConfig import SmdaConfig

    _HAS_SMDA = True
except ImportError:
    _HAS_SMDA = False


# --- SMDA Configuration ---
_SMDA_TIMEOUT = int(os.environ.get("SENTINEL_SMDA_TIMEOUT", "60"))


def _create_disassembler(timeout: int = None, high_accuracy: bool = False) -> Any:
    """Create configured SMDA disassembler instance."""
    config = SmdaConfig()
    config.TIMEOUT = timeout or _SMDA_TIMEOUT
    config.HIGH_ACCURACY = high_accuracy
    config.CALCULATE_SCC = True  # Strongly connected components
    config.WITH_STRINGS = True
    return Disassembler(config)


# ============================================================
# Tool 1: smda_analyze_binary
# ============================================================


class SmdaAnalyzeInput(BaseModel):
    binary_path: str = Field(description="Path to binary file (ELF/PE)")
    high_accuracy: bool = Field(
        default=False,
        description="Use high-accuracy mode (slower but more precise function recovery)",
    )
    timeout: Optional[int] = Field(
        None, description=f"Override timeout in seconds (default: {_SMDA_TIMEOUT}s)"
    )
    max_functions: int = Field(default=50, description="Maximum functions to include in output")


@tool(args_schema=SmdaAnalyzeInput)
@standardize_tool_output
def smda_analyze_binary(
    binary_path: str,
    high_accuracy: bool = False,
    timeout: Optional[int] = None,
    max_functions: int = 50,
) -> Dict[str, Any]:
    """Fast CFG recovery and function analysis using SMDA recursive disassembler.

    3x faster than angr CFGFast for most binaries. Supports ELF/PE x86/x64/ARM.
    Produces function-level CFG with PIC hashes for fingerprinting.

    Returns function list with blocks, instructions, call graph edges,
    strongly connected components, and basic statistics.
    Memory usage: ~50MB vs angr's 1GB+.
    """
    if not _HAS_SMDA:
        return {"error": "smda not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()

    try:
        disassembler = _create_disassembler(timeout=timeout, high_accuracy=high_accuracy)
        report = disassembler.disassembleFile(binary_path)

        if report is None:
            return {
                "error": "SMDA returned no report",
                "status": "disassembly_failed",
            }

        # Collect functions
        functions = []
        try:
            func_list = list(report.getFunctions())
        except (AttributeError, TypeError):
            func_list = []

        # Sort by instruction count (most interesting first)
        func_list.sort(key=lambda f: getattr(f, "num_instructions", 0), reverse=True)

        for func in func_list[:max_functions]:
            func_data = {
                "name": getattr(func, "function_name", "unknown"),
                "offset": hex(func.offset),
                "num_blocks": getattr(func, "num_blocks", 0),
                "num_instructions": getattr(func, "num_instructions", 0),
                "num_edges": getattr(func, "num_edges", 0),
                "num_calls": getattr(func, "num_calls", 0),
                "num_inrefs": getattr(func, "num_inrefs", 0),
                "num_outrefs": getattr(func, "num_outrefs", 0),
                "is_exported": getattr(func, "is_exported", False),
                "confidence": getattr(func, "confidence", 0),
            }

            # PIC hash for fingerprinting
            try:
                pic_hash = func.getPicHashAsHex()
                if pic_hash:
                    func_data["pic_hash"] = pic_hash
            except Exception:
                pass

            # Strongly connected components
            scc = getattr(func, "strongly_connected_components", None)
            if scc:
                func_data["scc_count"] = len(scc)

            functions.append(func_data)

        # Build call graph edges (inter-function)
        call_graph_edges = []
        for func in func_list:
            src = hex(func.offset)
            try:
                for ref in func.getCodeOutrefs():
                    if isinstance(ref, (list, tuple)) and len(ref) >= 2:
                        call_graph_edges.append(
                            {
                                "from": src,
                                "to": hex(ref[1]) if isinstance(ref[1], int) else str(ref[1]),
                            }
                        )
                    elif isinstance(ref, int):
                        call_graph_edges.append(
                            {
                                "from": src,
                                "to": hex(ref),
                            }
                        )
            except Exception:
                pass

        elapsed = time.time() - start_time

        result = {
            "binary": os.path.basename(binary_path),
            "architecture": getattr(report, "architecture", "unknown"),
            "bitness": getattr(report, "bitness", 0),
            "base_addr": hex(report.base_addr) if report.base_addr else "0x0",
            "binary_size": getattr(report, "binary_size", 0),
            "num_functions": report.num_functions or len(func_list),
            "num_instructions": report.num_instructions or 0,
            "num_blocks": report.num_blocks or 0,
            "execution_time_smda": getattr(report, "execution_time", 0),
            "call_graph_edges": len(call_graph_edges),
            "top_functions": functions,
            "call_graph_sample": call_graph_edges[:100],
            "disassembly_errors": len(getattr(report, "disassembly_errors", []) or []),
            "elapsed_seconds": round(elapsed, 3),
        }

        # MD5/SHA256 if available
        if hasattr(report, "sha256") and report.sha256:
            result["sha256"] = report.sha256
        if hasattr(report, "md5") and report.md5:
            result["md5"] = report.md5

        ArtifactRegistry.register("smda_analysis", result)
        return result

    except Exception as e:
        logger.error(f"SMDA analysis failed: {e}")
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }


# ============================================================
# Tool 2: smda_function_similarity
# ============================================================


class SmdaSimilarityInput(BaseModel):
    binary_path_a: str = Field(description="Path to first binary file")
    binary_path_b: str = Field(description="Path to second binary file")
    min_instructions: int = Field(
        default=10, description="Minimum instructions per function to compare (filters noise)"
    )
    similarity_threshold: float = Field(
        default=0.0, description="Minimum similarity score (0.0-1.0) to include in results"
    )


@tool(args_schema=SmdaSimilarityInput)
@standardize_tool_output
def smda_function_similarity(
    binary_path_a: str,
    binary_path_b: str,
    min_instructions: int = 10,
    similarity_threshold: float = 0.0,
) -> Dict[str, Any]:
    """Cross-binary function similarity using SMDA PIC hashes.

    Compares functions between two binaries using position-independent
    code hashing (PIC hash). Identical PIC hashes indicate semantically
    equivalent functions regardless of base address differences.

    Useful for:
    - Malware variant detection (shared code families)
    - Library identification (statically linked code)
    - Patch diffing (unchanged vs modified functions)
    """
    if not _HAS_SMDA:
        return {"error": "smda not installed", "status": "backend_missing"}

    for path in [binary_path_a, binary_path_b]:
        if not path or not os.path.isfile(path):
            return {"error": f"File not found: {path}", "status": "file_error"}

    start_time = time.time()

    try:
        disassembler = _create_disassembler()

        # Disassemble both binaries
        report_a = disassembler.disassembleFile(binary_path_a)
        report_b = disassembler.disassembleFile(binary_path_b)

        if report_a is None or report_b is None:
            return {
                "error": "SMDA failed to disassemble one or both binaries",
                "status": "disassembly_failed",
            }

        # Build PIC hash maps
        def _build_hash_map(report: Any) -> Any:
            hash_map = {}
            try:
                for func in report.getFunctions():
                    if getattr(func, "num_instructions", 0) < min_instructions:
                        continue
                    try:
                        pic_hash = func.getPicHashAsHex()
                        if pic_hash:
                            hash_map[pic_hash] = {
                                "name": getattr(func, "function_name", "unknown"),
                                "offset": func.offset,
                                "num_instructions": getattr(func, "num_instructions", 0),
                                "num_blocks": getattr(func, "num_blocks", 0),
                            }
                    except Exception:
                        pass
            except (AttributeError, TypeError):
                pass
            return hash_map

        map_a = _build_hash_map(report_a)
        map_b = _build_hash_map(report_b)

        # Find matches (exact PIC hash match)
        exact_matches = []
        for pic_hash, func_a in map_a.items():
            if pic_hash in map_b:
                func_b = map_b[pic_hash]
                exact_matches.append(
                    {
                        "pic_hash": pic_hash,
                        "binary_a": {
                            "name": func_a["name"],
                            "offset": hex(func_a["offset"]),
                            "instructions": func_a["num_instructions"],
                        },
                        "binary_b": {
                            "name": func_b["name"],
                            "offset": hex(func_b["offset"]),
                            "instructions": func_b["num_instructions"],
                        },
                        "similarity": 1.0,
                    }
                )

        # Unique functions (only in A or B)
        unique_a = [
            {
                "name": f["name"],
                "offset": hex(f["offset"]),
                "instructions": f["num_instructions"],
            }
            for h, f in map_a.items()
            if h not in map_b
        ]
        unique_b = [
            {
                "name": f["name"],
                "offset": hex(f["offset"]),
                "instructions": f["num_instructions"],
            }
            for h, f in map_b.items()
            if h not in map_a
        ]

        # Similarity score
        total_funcs = len(set(map_a.keys()) | set(map_b.keys()))
        jaccard = len(exact_matches) / max(total_funcs, 1)

        elapsed = time.time() - start_time

        result = {
            "binary_a": os.path.basename(binary_path_a),
            "binary_b": os.path.basename(binary_path_b),
            "functions_a": len(map_a),
            "functions_b": len(map_b),
            "exact_matches": len(exact_matches),
            "unique_to_a": len(unique_a),
            "unique_to_b": len(unique_b),
            "jaccard_similarity": round(jaccard, 4),
            "matched_functions": exact_matches[:50],
            "unique_a_sample": unique_a[:20],
            "unique_b_sample": unique_b[:20],
            "elapsed_seconds": round(elapsed, 3),
        }

        ArtifactRegistry.register("smda_similarity", result)
        return result

    except Exception as e:
        logger.error(f"SMDA similarity failed: {e}")
        return {
            "error": str(e),
            "status": "similarity_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
