#!/usr/bin/env python3
"""
Symbolic Vulnerability Detection Tools (Phase 14)
===================================================

4 tools wrapping angr-based symbolic execution vulnerability detectors:
  - symbolic_detect_buffer_overflow: Buffer overflow via dangerous function analysis
  - symbolic_detect_null_pointer: Null pointer dereference detection
  - symbolic_detect_use_after_free: Use-after-free heap corruption detection
  - symbolic_detect_format_string: Format string vulnerability detection

Backend: core/symbolic_execution/vulnerability_finder.py
Fallback: r2 + pattern-based heuristic detection when angr unavailable
"""

import asyncio
import json
import logging
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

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


# Backend imports
try:
    from src.analyzers_unified.core.symbolic_execution.vulnerability_finder import (
        BufferOverflowDetector,
        FormatStringDetector,
        NullPointerDetector,
        UseAfterFreeDetector,
    )

    _HAS_SYMBOLIC_DETECTORS = True
except Exception:
    _HAS_SYMBOLIC_DETECTORS = False

# 真符号检测套件 (M-fix #4): AngrCombinedDetector 单次探索检出 5 类 (FP-free, execution-proof)
try:
    from src.analyzers_unified.core.symbolic_execution.vulnerability_finder import (
        AngrCombinedDetector,
    )

    _HAS_COMBINED = True
except Exception:
    _HAS_COMBINED = False

try:
    import angr

    from src.analyzers_unified.ai.agentic_workflow.angr_pool import AngrPool

    _HAS_ANGR = True
except Exception:
    _HAS_ANGR = False

try:
    import lief

    _HAS_LIEF = True
except Exception:
    _HAS_LIEF = False


# Dangerous function sets for fallback detection
_BOF_FUNCTIONS = {
    "strcpy",
    "strcat",
    "sprintf",
    "gets",
    "scanf",
    "memcpy",
    "memmove",
    "strncpy",
    "strncat",
    "vsprintf",
    "sscanf",
}
_FMT_FUNCTIONS = {
    "printf",
    "fprintf",
    "sprintf",
    "snprintf",
    "syslog",
    "vprintf",
    "vfprintf",
    "vsprintf",
    "vsnprintf",
}
_HEAP_FUNCTIONS = {"malloc", "calloc", "realloc", "free", "new", "delete"}


# 真符号检测共享层 (M-fix #4 接入): AngrCombinedDetector 单次探索结果按 binary+mtime 缓存,
# 4 个工具共享一次探索 (避免重复 parse/explore)。meta 缓存并行存 symbolic_mode/导出覆盖率。
_combined_cache: Dict[Tuple[str, float], List[Any]] = {}
_combined_meta_cache: Dict[Tuple[str, float], Dict[str, Any]] = {}


def _real_symbolic_scan(binary_path: str, timeout_seconds: int) -> Optional[List[Any]]:
    """运行 AngrCombinedDetector (按 binary+mtime 缓存, 4 工具共享单次探索)。不可用/失败 → None。

    二进制类型自适应 (executable entry_state / 无入口共享库导出探索); 扫描元数据
    (symbolic_mode/导出覆盖率) 存 _combined_meta_cache 供 _append_real_symbolic 诚实呈现。"""
    if not _HAS_COMBINED:
        return None
    try:
        mtime = os.path.getmtime(binary_path)
    except OSError:
        return None
    key = (binary_path, mtime)
    if key in _combined_cache:
        return _combined_cache[key]
    try:
        det = AngrCombinedDetector(timeout_seconds=min(max(timeout_seconds, 30), 150))
        # 子进程硬隔离: 保证终止 (防 untrusted 二进制单慢 step 无限 hang 卡死 scan worker 线程)
        vulns = det.detect_in_binary_isolated(binary_path)
    except Exception as e:
        logger.warning("AngrCombinedDetector failed on %s: %s", binary_path, e)
        return None
    _combined_cache[key] = vulns
    _combined_meta_cache[key] = dict(getattr(det, "last_scan_meta", {}) or {})
    return vulns


def _append_real_symbolic(
    results: Dict[str, Any],
    binary_path: str,
    timeout_seconds: int,
    want_types: set,
    want_cwes: Optional[set] = None,
) -> None:
    """真符号层 (augment 双层): 追加 AngrCombinedDetector 确认发现 + 诚实标注层级/method。

    真符号 = FP-free + execution-proof (路径约束), confidence 0.85-0.9, method=symbolic_real,
    detection_layer=confirmed。原 CFG/r2 启发式发现降级标注 cfg_heuristic/candidate (反欺骗:
    原 method 冒充 "symbolic" 实为 CFG 危险函数调用点启发式)。无真符号确认时 method 不冒充 symbolic。

    want_cwes: 非 None 时额外按 cwe_id 过滤 (区分同 vuln_type 不同 CWE, 如 buffer_overflow
    含 CWE-121 控制劫持 vs CWE-787 堆溢出 — integer-overflow 工具仅要后者)。
    """
    real = _real_symbolic_scan(binary_path, timeout_seconds)
    # 启发式层诚实标注 (原 method="symbolic" 实为 CFG 启发式 → 标 candidate)
    for f in results.get("findings", []):
        if isinstance(f, dict) and "error" not in f:
            f.setdefault("method", "cfg_heuristic")
            f.setdefault("detection_layer", "candidate")
    confirmed = 0
    if real is not None:
        for v in real:
            if v.vulnerability_type.value in want_types and (
                want_cwes is None or v.cwe_id in want_cwes
            ):
                results["findings"].append(
                    {
                        "address": hex(v.address),
                        "type": v.vulnerability_type.value,
                        "cwe_id": v.cwe_id,
                        "confidence": v.confidence,
                        "method": "symbolic_real",
                        "detection_layer": "confirmed",
                        "evidence": list(v.constraints[:3]),
                    }
                )
                confirmed += 1
    if confirmed:
        results["method"] = "symbolic_real+cfg_heuristic"
    elif results.get("method") == "symbolic":
        results["method"] = "cfg_heuristic"  # 诚实: 无真符号确认 → 不冒充 symbolic
    results["confirmed_count"] = confirmed
    # 诚实信号: symbolic_mode + 共享库导出覆盖率 (无入口 .so 仅部分覆盖, 不伪装全量分析)
    try:
        meta = _combined_meta_cache.get((binary_path, os.path.getmtime(binary_path)))
    except OSError:
        meta = None
    if meta:
        results["symbolic_mode"] = meta.get("symbolic_mode")
        if meta.get("symbolic_mode") == "shared_library_exports":
            results["symbolic_coverage"] = {
                "exports_explored": meta.get("exports_explored"),
                "exports_total": meta.get("exports_total"),
                "detectors_enabled": meta.get("detectors_enabled"),
                "note": meta.get("coverage_note"),
            }


class SymbolicVulnInput(BaseModel):
    """Input for symbolic vulnerability detection tools."""

    binary_path: str = Field(description="Path to the binary (ELF/PE/Mach-O)")
    max_paths: int = Field(default=5000, description="Maximum symbolic execution paths (100-50000)")
    timeout_seconds: int = Field(default=120, description="Analysis timeout in seconds (30-300)")


def _r2_fallback_scan(binary_path: str, target_functions: set, vuln_type: str) -> Dict[str, Any]:
    """Fallback: use radare2 to find calls to dangerous functions."""
    findings = []
    try:
        # Get imports and function calls
        r2_cmd = ["r2", "-q", "-c", "aaa; afl; ii", binary_path]
        result = subprocess.run(r2_cmd, capture_output=True, text=True, timeout=60)
        output = result.stdout

        # Find dangerous function imports
        for func in target_functions:
            if func in output:
                # Get xrefs to this function
                r2_xref = ["r2", "-q", "-c", f"aaa; axt @@ sym.imp.{func}", binary_path]
                xref_result = subprocess.run(r2_xref, capture_output=True, text=True, timeout=30)
                xref_lines = [l for l in xref_result.stdout.splitlines() if l.strip()]

                for xref in xref_lines[:10]:
                    addr_match = re.search(r"0x([0-9a-fA-F]+)", xref)
                    addr = int(addr_match.group(1), 16) if addr_match else 0
                    findings.append(
                        {
                            "address": hex(addr),
                            "function": func,
                            "type": vuln_type,
                            "confidence": 0.5,
                            "source": "r2_xref",
                            "context": xref.strip()[:200],
                        }
                    )

        # Also check with LIEF for import analysis
        if _HAS_LIEF:
            try:
                binary = lief.parse(binary_path)
                if binary:
                    imports = set()
                    if hasattr(binary, "imported_functions"):
                        imports = {f.name for f in binary.imported_functions if f.name}
                    elif hasattr(binary, "imported_symbols"):
                        imports = {s.name for s in binary.imported_symbols if s.name}
                    dangerous_imports = imports & target_functions
                    for func in dangerous_imports:
                        if not any(f["function"] == func for f in findings):
                            findings.append(
                                {
                                    "address": "import",
                                    "function": func,
                                    "type": vuln_type,
                                    "confidence": 0.4,
                                    "source": "lief_import",
                                }
                            )
            except Exception:
                pass

    except Exception as e:
        findings.append({"error": str(e), "type": vuln_type})

    return {
        "findings": findings,
        "count": len([f for f in findings if "error" not in f]),
        "method": "r2_fallback",
    }


# ===================================================================
# Tool 1: Buffer Overflow Detection
# ===================================================================
@tool(args_schema=SymbolicVulnInput)
@standardize_tool_output
def symbolic_detect_buffer_overflow(
    binary_path: str,
    max_paths: int = 5000,
    timeout_seconds: int = 120,
) -> Dict[str, Any]:
    """Detect buffer overflow vulnerabilities using symbolic execution analysis.

    Identifies calls to dangerous functions (strcpy, strcat, sprintf, gets,
    memcpy, etc.) and analyzes memory write bounds through symbolic constraints.
    CWE-120/CWE-122 coverage.

    Symbolic analysis checks:
    - Unbounded buffer copies (strcpy/strcat without size limit)
    - Stack buffer overflows via local array writes
    - Heap buffer overflows via malloc+memcpy patterns
    - Off-by-one errors in loop-based copies

    Fallback: r2 import/xref analysis when angr unavailable.
    FULL_PENTEST M30 / VULN_PIPELINE / BINARY_STATIC integration.
    """
    start = time.time()
    max_paths = max(100, min(max_paths, 50000))
    timeout_seconds = max(30, min(timeout_seconds, 300))

    if not binary_path or not os.path.isfile(binary_path):
        return json.dumps({"error": f"Binary not found: {binary_path}"}, indent=2)

    results = {
        "binary_path": binary_path,
        "vuln_type": "buffer_overflow",
        "cwe_ids": [120, 122, 787],
        "findings": [],
        "method": "symbolic" if _HAS_ANGR else "heuristic",
    }

    if _HAS_ANGR:
        try:
            project = AngrPool.get_project(binary_path)
            cfg = project.analyses.CFGFast()

            # Find calls to dangerous functions
            for func_name in _BOF_FUNCTIONS:
                func_sym = project.loader.find_symbol(func_name)
                if func_sym:
                    # Find callers
                    func_node = cfg.model.get_any_node(func_sym.rebased_addr)
                    if func_node:
                        predecessors = list(cfg.model.get_predecessors(func_node))
                        for pred in predecessors[:20]:
                            results["findings"].append(
                                {
                                    "address": hex(pred.addr),
                                    "function": func_name,
                                    "caller": pred.name or hex(pred.addr),
                                    "type": "dangerous_function_call",
                                    "confidence": 0.7,
                                    "cwe_id": 120,
                                }
                            )
        except Exception as e:
            logger.warning(f"angr analysis failed, falling back: {e}")
            fallback = _r2_fallback_scan(binary_path, _BOF_FUNCTIONS, "buffer_overflow")
            results["findings"] = fallback["findings"]
            results["method"] = "r2_fallback"
    else:
        fallback = _r2_fallback_scan(binary_path, _BOF_FUNCTIONS, "buffer_overflow")
        results["findings"] = fallback["findings"]
        results["method"] = "r2_fallback"

    _append_real_symbolic(results, binary_path, timeout_seconds, {"buffer_overflow"})
    results["count"] = len([f for f in results["findings"] if "error" not in f])
    results["elapsed_seconds"] = round(time.time() - start, 2)

    ArtifactRegistry.register("symbolic_detect_buffer_overflow", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 2: Null Pointer Dereference Detection
# ===================================================================
@tool(args_schema=SymbolicVulnInput)
@standardize_tool_output
def symbolic_detect_null_pointer(
    binary_path: str,
    max_paths: int = 5000,
    timeout_seconds: int = 120,
) -> Dict[str, Any]:
    """Detect null pointer dereference vulnerabilities via symbolic analysis.

    Identifies paths where pointer values can be NULL at dereference points.
    CWE-476 coverage. Checks:
    - Unchecked malloc/calloc return values used as pointers
    - Function return values not validated before dereference
    - Conditional paths where NULL assignment reaches dereference

    Fallback: r2 pattern analysis for unchecked alloc return.
    FULL_PENTEST M30 integration.
    """
    start = time.time()

    if not binary_path or not os.path.isfile(binary_path):
        return json.dumps({"error": f"Binary not found: {binary_path}"}, indent=2)

    results = {
        "binary_path": binary_path,
        "vuln_type": "null_pointer_deref",
        "cwe_ids": [476],
        "findings": [],
        "method": "symbolic" if _HAS_ANGR else "heuristic",
    }

    if _HAS_ANGR:
        try:
            project = AngrPool.get_project(binary_path)
            cfg = project.analyses.CFGFast()

            # Find malloc/calloc calls and check if return is validated
            for alloc_func in ["malloc", "calloc", "realloc"]:
                sym = project.loader.find_symbol(alloc_func)
                if sym:
                    func_node = cfg.model.get_any_node(sym.rebased_addr)
                    if func_node:
                        preds = list(cfg.model.get_predecessors(func_node))
                        for pred in preds[:15]:
                            # Check if there's a null check after the call
                            succs = list(cfg.model.get_successors(pred))
                            has_null_check = len(succs) > 1  # Branch = likely check
                            if not has_null_check:
                                results["findings"].append(
                                    {
                                        "address": hex(pred.addr),
                                        "function": alloc_func,
                                        "caller": pred.name or hex(pred.addr),
                                        "type": "unchecked_alloc_return",
                                        "confidence": 0.6,
                                        "cwe_id": 476,
                                        "description": f"{alloc_func}() return not checked for NULL",
                                    }
                                )
        except Exception as e:
            logger.warning(f"angr null pointer analysis failed: {e}")
            results["method"] = "r2_fallback"
            fallback = _r2_fallback_scan(binary_path, {"malloc", "calloc", "realloc"}, "null_deref")
            results["findings"] = fallback["findings"]
    else:
        fallback = _r2_fallback_scan(binary_path, {"malloc", "calloc", "realloc"}, "null_deref")
        results["findings"] = fallback["findings"]
        results["method"] = "r2_fallback"

    _append_real_symbolic(results, binary_path, timeout_seconds, {"null_pointer_dereference"})
    results["count"] = len([f for f in results["findings"] if "error" not in f])
    results["elapsed_seconds"] = round(time.time() - start, 2)

    ArtifactRegistry.register("symbolic_detect_null_pointer", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 3: Use-After-Free Detection
# ===================================================================
@tool(args_schema=SymbolicVulnInput)
@standardize_tool_output
def symbolic_detect_use_after_free(
    binary_path: str,
    max_paths: int = 5000,
    timeout_seconds: int = 120,
) -> Dict[str, Any]:
    """Detect use-after-free vulnerabilities through heap lifecycle analysis.

    Tracks malloc/free pairs and identifies paths where freed memory
    is subsequently accessed. CWE-416 coverage. Checks:
    - free() followed by dereference of same pointer
    - Double-free (CWE-415) patterns
    - Dangling pointer propagation across function boundaries

    Fallback: r2 heap function xref analysis.
    FULL_PENTEST M30 integration.
    """
    start = time.time()

    if not binary_path or not os.path.isfile(binary_path):
        return json.dumps({"error": f"Binary not found: {binary_path}"}, indent=2)

    results = {
        "binary_path": binary_path,
        "vuln_type": "use_after_free",
        "cwe_ids": [416, 415],
        "findings": [],
        "method": "symbolic" if _HAS_ANGR else "heuristic",
    }

    if _HAS_ANGR:
        try:
            project = AngrPool.get_project(binary_path)
            cfg = project.analyses.CFGFast()

            # Find free() calls and track pointer usage after
            free_sym = project.loader.find_symbol("free")
            if free_sym:
                free_node = cfg.model.get_any_node(free_sym.rebased_addr)
                if free_node:
                    callers = list(cfg.model.get_predecessors(free_node))
                    for caller in callers[:20]:
                        # Check if caller function also calls malloc (potential reuse)
                        caller_func = cfg.model.get_any_node(caller.addr)
                        if caller_func:
                            func_succs = list(cfg.model.get_successors(caller_func))
                            # If same function has both malloc and free, potential UAF
                            malloc_sym = project.loader.find_symbol("malloc")
                            if malloc_sym:
                                malloc_node = cfg.model.get_any_node(malloc_sym.rebased_addr)
                                if malloc_node and malloc_node in func_succs:
                                    results["findings"].append(
                                        {
                                            "address": hex(caller.addr),
                                            "caller": caller.name or hex(caller.addr),
                                            "type": "potential_uaf",
                                            "confidence": 0.5,
                                            "cwe_id": 416,
                                            "description": "Function has both malloc+free - potential UAF pattern",
                                        }
                                    )

            # Check for double-free: multiple free() calls in same function
            for func in cfg.model.functions.values():
                free_calls = 0
                for block in func.blocks:
                    try:
                        block_insns = project.factory.block(block.addr).capstone.insns
                        for insn in block_insns:
                            if (
                                insn.mnemonic == "call"
                                and free_sym
                                and abs(insn.operands[0].imm - free_sym.rebased_addr) < 8
                            ):
                                free_calls += 1
                    except Exception:
                        pass
                if free_calls >= 2:
                    results["findings"].append(
                        {
                            "address": hex(func.addr),
                            "function": func.name or hex(func.addr),
                            "type": "potential_double_free",
                            "free_call_count": free_calls,
                            "confidence": 0.6,
                            "cwe_id": 415,
                        }
                    )

        except Exception as e:
            logger.warning(f"angr UAF analysis failed: {e}")
            fallback = _r2_fallback_scan(binary_path, _HEAP_FUNCTIONS, "use_after_free")
            results["findings"] = fallback["findings"]
            results["method"] = "r2_fallback"
    else:
        fallback = _r2_fallback_scan(binary_path, _HEAP_FUNCTIONS, "use_after_free")
        results["findings"] = fallback["findings"]
        results["method"] = "r2_fallback"

    _append_real_symbolic(results, binary_path, timeout_seconds, {"use_after_free", "double_free"})
    results["count"] = len([f for f in results["findings"] if "error" not in f])
    results["elapsed_seconds"] = round(time.time() - start, 2)

    ArtifactRegistry.register("symbolic_detect_use_after_free", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 4: Format String Vulnerability Detection
# ===================================================================
@tool(args_schema=SymbolicVulnInput)
@standardize_tool_output
def symbolic_detect_format_string(
    binary_path: str,
    max_paths: int = 5000,
    timeout_seconds: int = 120,
) -> Dict[str, Any]:
    """Detect format string vulnerabilities through printf-family analysis.

    Identifies cases where user-controlled data reaches format string
    parameters without proper sanitization. CWE-134 coverage. Checks:
    - printf(user_input) without format specifier
    - syslog/fprintf with tainted format parameter
    - Custom logging functions using va_list with unchecked format

    Fallback: r2 xref analysis on printf-family functions.
    FULL_PENTEST M30 integration.
    """
    start = time.time()

    if not binary_path or not os.path.isfile(binary_path):
        return json.dumps({"error": f"Binary not found: {binary_path}"}, indent=2)

    results = {
        "binary_path": binary_path,
        "vuln_type": "format_string",
        "cwe_ids": [134],
        "findings": [],
        "method": "symbolic" if _HAS_ANGR else "heuristic",
    }

    if _HAS_ANGR:
        try:
            project = AngrPool.get_project(binary_path)
            cfg = project.analyses.CFGFast()

            for func_name in _FMT_FUNCTIONS:
                sym = project.loader.find_symbol(func_name)
                if sym:
                    func_node = cfg.model.get_any_node(sym.rebased_addr)
                    if func_node:
                        callers = list(cfg.model.get_predecessors(func_node))
                        for caller in callers[:15]:
                            # Check if format string is a constant or variable
                            try:
                                block = project.factory.block(caller.addr)
                                insns = block.capstone.insns
                                # Look for the format argument setup
                                has_string_ref = False
                                for insn in insns:
                                    if insn.mnemonic in ("lea", "mov") and ".rodata" in str(insn):
                                        has_string_ref = True
                                        break

                                if not has_string_ref:
                                    results["findings"].append(
                                        {
                                            "address": hex(caller.addr),
                                            "function": func_name,
                                            "caller": caller.name or hex(caller.addr),
                                            "type": "variable_format_string",
                                            "confidence": 0.65,
                                            "cwe_id": 134,
                                            "description": f"{func_name}() called with non-constant format string",
                                        }
                                    )
                            except Exception:
                                results["findings"].append(
                                    {
                                        "address": hex(caller.addr),
                                        "function": func_name,
                                        "type": "potential_format_string",
                                        "confidence": 0.4,
                                        "cwe_id": 134,
                                    }
                                )

        except Exception as e:
            logger.warning(f"angr format string analysis failed: {e}")
            fallback = _r2_fallback_scan(binary_path, _FMT_FUNCTIONS, "format_string")
            results["findings"] = fallback["findings"]
            results["method"] = "r2_fallback"
    else:
        fallback = _r2_fallback_scan(binary_path, _FMT_FUNCTIONS, "format_string")
        results["findings"] = fallback["findings"]
        results["method"] = "r2_fallback"

    _append_real_symbolic(results, binary_path, timeout_seconds, {"format_string"})
    results["count"] = len([f for f in results["findings"] if "error" not in f])
    results["elapsed_seconds"] = round(time.time() - start, 2)

    ArtifactRegistry.register("symbolic_detect_format_string", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 5: Integer Overflow → Allocation Sink Detection (CWE-190 → CWE-787)
# ===================================================================
_ALLOC_FUNCTIONS = {"malloc", "calloc", "realloc", "valloc", "aligned_alloc"}


@tool(args_schema=SymbolicVulnInput)
@standardize_tool_output
def symbolic_detect_integer_overflow(
    binary_path: str,
    max_paths: int = 5000,
    timeout_seconds: int = 120,
) -> Dict[str, Any]:
    """Detect integer-overflow-into-allocation and resulting heap overflow.

    Classic CWE-190 → CWE-122/CWE-787: malloc(count * size) where count*size
    integer-overflows → undersized allocation → subsequent write of the full
    (non-overflowed) length overflows the heap buffer. Symbolic checks:
    - malloc/realloc size argument contains an unsigned multiplication that can
      overflow under path constraints (constraint-aware → bounded muls not flagged)
    - memset/memcpy/memmove write length can exceed the destination's allocated
      size (the full integer-overflow → heap-overflow chain)

    Real symbolic findings are FP-free + execution-proof (path constraints).
    Fallback: r2 xref on allocation functions (candidate, cfg_heuristic).
    """
    start = time.time()

    if not binary_path or not os.path.isfile(binary_path):
        return json.dumps({"error": f"Binary not found: {binary_path}"}, indent=2)

    results = {
        "binary_path": binary_path,
        "vuln_type": "integer_overflow",
        "cwe_ids": [190, 122, 787],
        "findings": [],
        "method": "symbolic" if _HAS_ANGR else "heuristic",
    }

    if _HAS_ANGR:
        try:
            project = AngrPool.get_project(binary_path)
            cfg = project.analyses.CFGFast()
            # 启发式候选: 分配函数调用点 (真符号层确认溢出/写超分配)
            for func_name in _ALLOC_FUNCTIONS:
                sym = project.loader.find_symbol(func_name)
                if not sym:
                    continue
                node = cfg.model.get_any_node(sym.rebased_addr)
                if not node:
                    continue
                for caller in list(cfg.model.get_predecessors(node))[:15]:
                    results["findings"].append(
                        {
                            "address": hex(caller.addr),
                            "function": func_name,
                            "caller": caller.name or hex(caller.addr),
                            "type": "allocation_site",
                            "confidence": 0.5,
                            "cwe_id": 190,
                            "description": f"{func_name}() 调用点 — 候选整数溢出分配 (待符号确认)",
                        }
                    )
        except Exception as e:
            logger.warning(f"angr integer-overflow analysis failed: {e}")
            fallback = _r2_fallback_scan(binary_path, _ALLOC_FUNCTIONS, "integer_overflow")
            results["findings"] = fallback["findings"]
            results["method"] = "r2_fallback"
    else:
        fallback = _r2_fallback_scan(binary_path, _ALLOC_FUNCTIONS, "integer_overflow")
        results["findings"] = fallback["findings"]
        results["method"] = "r2_fallback"

    # 真符号确认: CWE-190 (integer_overflow) + CWE-787/122 堆溢出 (buffer_overflow);
    # want_cwes 排除 CWE-121 控制劫持 (同 buffer_overflow 类型但不同漏洞)
    _append_real_symbolic(
        results,
        binary_path,
        timeout_seconds,
        {"integer_overflow", "buffer_overflow"},
        want_cwes={190, 122, 787},
    )
    results["count"] = len([f for f in results["findings"] if "error" not in f])
    results["elapsed_seconds"] = round(time.time() - start, 2)

    ArtifactRegistry.register("symbolic_detect_integer_overflow", results)
    return json.dumps(results, indent=2)
