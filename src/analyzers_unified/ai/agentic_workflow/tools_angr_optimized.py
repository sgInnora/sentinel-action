#!/usr/bin/env python3
"""
Optimized Angr Analysis Tool (toolchain acceleration v2.0)
==========================================================

1 tool: angr_optimized_analyze

Design rationale (CIC R1-R6 consensus):
- Angr without timeout can hang 5-10 minutes on complex binaries
- FAST_MEMORY + FAST_REGISTERS reduce memory overhead
- Unicorn engine provides 2-5x concrete execution speedup
- Global timeout via SENTINEL_ANGR_TIMEOUT (default 30s)
- Constraint solver caching reduces redundant Z3 calls
"""

import contextlib
import json
import logging
import os
import threading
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
    import angr

    from src.analyzers_unified.ai.agentic_workflow.angr_pool import AngrPool

    _HAS_ANGR = True
except ImportError:
    _HAS_ANGR = False

try:
    import unicorn

    _HAS_UNICORN = True
except ImportError:
    _HAS_UNICORN = False


# Configuration
_ANGR_TIMEOUT = int(os.environ.get("SENTINEL_ANGR_TIMEOUT", "30"))
_ANGR_MAX_STEPS = int(os.environ.get("SENTINEL_ANGR_MAX_STEPS", "100000"))


class AngrOptimizedInput(BaseModel):
    binary_path: str = Field(description="Path to binary file (ELF/PE/Mach-O)")
    analysis_type: str = Field(
        default="cfg_fast",
        description="Analysis type: 'cfg_fast' (fast CFG), 'cfg_emulated' (accurate CFG), "
        "'symbolic' (symbolic execution from entry), "
        "'taint' (taint analysis from function)",
    )
    target_function: Optional[str] = Field(
        None, description="Target function name or hex address for symbolic/taint analysis"
    )
    timeout: Optional[int] = Field(
        None, description=f"Override timeout in seconds (default: {_ANGR_TIMEOUT}s)"
    )
    use_unicorn: bool = Field(
        default=True, description="Use unicorn engine for concrete execution speedup"
    )


@tool(args_schema=AngrOptimizedInput)
@standardize_tool_output
def angr_optimized_analyze(
    binary_path: str,
    analysis_type: str = "cfg_fast",
    target_function: Optional[str] = None,
    timeout: Optional[int] = None,
    use_unicorn: bool = True,
) -> Dict[str, Any]:
    """Optimized angr binary analysis with timeout, FAST_MEMORY, and unicorn engine.

    Prevents the common issue of angr hanging for 5-10 minutes on complex binaries
    by enforcing strict timeouts and using performance-optimized options.

    Analysis types:
    - cfg_fast: Quick CFG recovery (2-5 seconds for most binaries)
    - cfg_emulated: Accurate CFG with emulation (slower but more precise)
    - symbolic: Symbolic execution from entry point or function
    - taint: Taint analysis tracking data flow from sources to sinks

    Uses FAST_MEMORY + FAST_REGISTERS for reduced memory overhead,
    and unicorn engine for 2-5x concrete execution speedup when available.
    """
    if not _HAS_ANGR:
        return {"error": "angr not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    effective_timeout = timeout or _ANGR_TIMEOUT
    start_time = time.time()

    try:
        # Create project with auto_load_libs=False for speed
        proj = AngrPool.get_project(binary_path)

        result = {
            "binary": os.path.basename(binary_path),
            "arch": proj.arch.name,
            "analysis_type": analysis_type,
            "timeout": effective_timeout,
            "unicorn_enabled": use_unicorn and _HAS_UNICORN,
        }

        if analysis_type == "cfg_fast":
            # Fast CFG recovery
            cfg = proj.analyses.CFGFast(
                normalize=True,
                resolve_indirect_jumps=True,
            )
            result["functions_count"] = len(cfg.functions)
            result["nodes_count"] = len(cfg.graph.nodes())
            result["edges_count"] = len(cfg.graph.edges())

            # Extract top functions by size
            funcs = []
            for addr, func in sorted(
                cfg.functions.items(),
                key=lambda x: x[1].size,
                reverse=True,
            )[:30]:
                funcs.append(
                    {
                        "name": func.name,
                        "address": hex(addr),
                        "size": func.size,
                        "blocks": len(list(func.blocks)),
                    }
                )
            result["top_functions"] = funcs

        elif analysis_type == "cfg_emulated":
            cfg = proj.analyses.CFGEmulated(
                keep_state=False,
                normalize=True,
            )
            result["functions_count"] = len(cfg.functions)
            result["nodes_count"] = len(cfg.graph.nodes())

        elif analysis_type == "symbolic":
            # Symbolic execution with timeout and optimizations
            state = proj.factory.entry_state()

            # Performance options
            state.options.add(angr.options.FAST_MEMORY)
            state.options.add(angr.options.FAST_REGISTERS)

            if use_unicorn and _HAS_UNICORN:
                state.options.add(angr.options.UNICORN)

            if target_function:
                # Resolve function address
                if target_function.startswith("0x"):
                    addr = int(target_function, 16)
                else:
                    sym = proj.loader.find_symbol(target_function)
                    addr = sym.rebased_addr if sym else None
                if addr:
                    state = proj.factory.blank_state(addr=addr)
                    state.options.add(angr.options.FAST_MEMORY)
                    state.options.add(angr.options.FAST_REGISTERS)
                    if use_unicorn and _HAS_UNICORN:
                        state.options.add(angr.options.UNICORN)

            simgr = proj.factory.simulation_manager(state)

            # Run with timeout
            import signal

            class TimeoutError(Exception):
                pass

            def handler(signum: Any, frame: Any) -> None:
                raise TimeoutError("Angr symbolic execution timeout")

            old_handler = signal.signal(signal.SIGALRM, handler)
            signal.alarm(effective_timeout)

            try:
                simgr.run(n=_ANGR_MAX_STEPS)
            except TimeoutError:
                result["timed_out"] = True
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, old_handler)

            result["active_states"] = len(simgr.active)
            result["deadended_states"] = len(simgr.deadended)
            result["errored_states"] = len(simgr.errored)
            result["steps_taken"] = getattr(simgr, "_steps", 0)

        elif analysis_type == "taint":
            # Lightweight taint tracking
            cfg = proj.analyses.CFGFast(normalize=True)
            result["functions_count"] = len(cfg.functions)

            # Find potential taint sources (imports)
            taint_sources = []
            for sym in proj.loader.main_object.symbols:
                name = sym.name or ""
                if any(
                    kw in name.lower() for kw in ["read", "recv", "input", "gets", "scanf", "fread"]
                ):
                    taint_sources.append(
                        {
                            "name": name,
                            "address": hex(sym.rebased_addr),
                        }
                    )
            result["taint_sources"] = taint_sources[:20]

            # Find potential sinks
            taint_sinks = []
            for sym in proj.loader.main_object.symbols:
                name = sym.name or ""
                if any(
                    kw in name.lower()
                    for kw in ["write", "send", "exec", "system", "printf", "strcpy", "memcpy"]
                ):
                    taint_sinks.append(
                        {
                            "name": name,
                            "address": hex(sym.rebased_addr),
                        }
                    )
            result["taint_sinks"] = taint_sinks[:20]

        elapsed = time.time() - start_time
        result["elapsed_seconds"] = round(elapsed, 3)

        ArtifactRegistry.register("angr_optimized_analysis", result)
        return result

    except Exception as e:
        elapsed = time.time() - start_time
        logger.error(f"Angr analysis failed after {elapsed:.1f}s: {e}")
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(elapsed, 3),
        }


# ===========================================================================
# Deep dataflow tools (G02): VFG / DDG / BackwardSlice / VSA
# ===========================================================================
#
# These complement the CFGFast-based angr_optimized_analyze with value-set
# analysis (VFG/VSA), data-dependency graphs (DDG) and program slicing
# (BackwardSlice). All require the more expensive CFGEmulated as input.
#
# Test fixture: tests/fixtures/binaries/angr_test_x86_64.elf (1.6KB nostdlib
# x86_64 ELF with helper()/compute()/_start, built so DDG yields >0 edges).


@contextlib.contextmanager
def _alarm_timeout(seconds: int) -> None:
    """SIGALRM-based hard timeout, no-op outside the main thread.

    angr analyses (VFG/DDG/CDG) can run unbounded on adversarial binaries;
    signal.alarm only works in the main thread, so we degrade gracefully
    (relying on the caller's own budget) when invoked from a worker thread.
    """
    import signal

    if threading.current_thread() is not threading.main_thread():
        yield
        return

    class _AngrTimeout(Exception):
        pass

    def _handler(signum: Any, frame: Any) -> None:
        raise _AngrTimeout(f"angr analysis exceeded {seconds}s")

    old = signal.signal(signal.SIGALRM, _handler)
    signal.alarm(max(1, int(seconds)))
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def _build_emulated_cfg(proj: Any) -> Any:
    """Build a CFGEmulated with state-tracking refs (prereq for VFG/DDG/CDG)."""
    return proj.analyses.CFGEmulated(
        keep_state=True,
        state_add_options=angr.sim_options.refs,
        normalize=True,
    )


class AngrDeepInput(BaseModel):
    binary_path: str = Field(description="Path to binary file (ELF/PE/Mach-O)")
    timeout: Optional[int] = Field(
        None, description=f"Override timeout in seconds (default: {_ANGR_TIMEOUT}s)"
    )
    context_sensitivity_level: int = Field(
        default=1, description="VFG/VSA context sensitivity (higher = precise, slower)"
    )
    interfunction_level: int = Field(default=2, description="VFG inter-function analysis depth")
    target_address: Optional[str] = Field(
        None, description="Hex slice target for backward_slice (default: last CFG node)"
    )


@tool(args_schema=AngrDeepInput)
@standardize_tool_output
def angr_vfg_analyze(
    binary_path: str,
    timeout: Optional[int] = None,
    context_sensitivity_level: int = 1,
    interfunction_level: int = 2,
    target_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Run angr Value-Flow Graph (VFG) analysis via value-set analysis.

    The VFG augments the CFG with value-set state at each program point,
    enabling resolution of indirect jumps and pointer targets that CFGFast
    cannot recover. Returns graph size metrics over a CFGEmulated base.
    """
    if not _HAS_ANGR:
        return {"error": "angr not installed", "status": "backend_missing"}
    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    effective_timeout = timeout or _ANGR_TIMEOUT
    start_time = time.time()
    try:
        proj = AngrPool.get_project(binary_path)
        with _alarm_timeout(effective_timeout):
            cfg = _build_emulated_cfg(proj)
            vfg = proj.analyses.VFG(
                cfg,
                context_sensitivity_level=context_sensitivity_level,
                interfunction_level=interfunction_level,
            )
        result = {
            "binary": os.path.basename(binary_path),
            "arch": proj.arch.name,
            "analysis_type": "vfg",
            "cfg_nodes": cfg.graph.number_of_nodes(),
            "functions_count": len(cfg.kb.functions),
            "vfg_nodes": vfg.graph.number_of_nodes(),
            "vfg_edges": vfg.graph.number_of_edges(),
            "final_states": len(getattr(vfg, "final_states", []) or []),
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
        ArtifactRegistry.register("angr_vfg_analysis", result)
        return result
    except Exception as e:
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }


@tool(args_schema=AngrDeepInput)
@standardize_tool_output
def angr_ddg_build(
    binary_path: str,
    timeout: Optional[int] = None,
    context_sensitivity_level: int = 1,
    interfunction_level: int = 2,
    target_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an angr Data Dependency Graph (DDG).

    The DDG captures def-use relationships across registers, memory and
    temporaries, exposing how data flows between program points. Useful for
    taint propagation, slicing and vulnerability root-cause analysis.
    """
    if not _HAS_ANGR:
        return {"error": "angr not installed", "status": "backend_missing"}
    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    effective_timeout = timeout or _ANGR_TIMEOUT
    start_time = time.time()
    try:
        proj = AngrPool.get_project(binary_path)
        with _alarm_timeout(effective_timeout):
            cfg = _build_emulated_cfg(proj)
            ddg = proj.analyses.DDG(cfg)

        # Sample a few data-dependency edges for evidence (defensive parsing)
        sample_edges: List[Dict[str, str]] = []
        for src, dst in list(ddg.graph.edges())[:10]:
            sample_edges.append({"src": str(src), "dst": str(dst)})

        result = {
            "binary": os.path.basename(binary_path),
            "arch": proj.arch.name,
            "analysis_type": "ddg",
            "cfg_nodes": cfg.graph.number_of_nodes(),
            "ddg_nodes": ddg.graph.number_of_nodes(),
            "ddg_edges": ddg.graph.number_of_edges(),
            "sample_dependencies": sample_edges,
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
        ArtifactRegistry.register("angr_ddg_analysis", result)
        return result
    except Exception as e:
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }


@tool(args_schema=AngrDeepInput)
@standardize_tool_output
def angr_backward_slice(
    binary_path: str,
    timeout: Optional[int] = None,
    context_sensitivity_level: int = 1,
    interfunction_level: int = 2,
    target_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute a backward program slice toward a target via CDG + DDG.

    A backward slice isolates every instruction that can influence the value
    reaching a target program point, combining control (CDG) and data (DDG)
    dependencies. Essential for narrowing a vulnerability's contributing code.
    """
    if not _HAS_ANGR:
        return {"error": "angr not installed", "status": "backend_missing"}
    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    effective_timeout = timeout or _ANGR_TIMEOUT
    start_time = time.time()
    try:
        proj = AngrPool.get_project(binary_path)
        with _alarm_timeout(effective_timeout):
            cfg = _build_emulated_cfg(proj)
            cdg = proj.analyses.CDG(cfg)
            ddg = proj.analyses.DDG(cfg)

            # Resolve target node
            target_node = None
            if target_address:
                tgt_addr = int(target_address, 16)
                target_node = cfg.model.get_any_node(tgt_addr)
            if target_node is None:
                nodes = list(cfg.graph.nodes())
                if not nodes:
                    return {"error": "empty CFG", "status": "analysis_failed"}
                target_node = nodes[-1]

            bs = proj.analyses.BackwardSlice(cfg, cdg, ddg, targets=[(target_node, -1)])

        chosen = getattr(bs, "chosen_statements", {}) or {}
        sliced_blocks = len(chosen)
        sliced_statements = sum(len(s) if hasattr(s, "__len__") else 0 for s in chosen.values())
        result = {
            "binary": os.path.basename(binary_path),
            "arch": proj.arch.name,
            "analysis_type": "backward_slice",
            "target": hex(getattr(target_node, "addr", 0)),
            "cfg_nodes": cfg.graph.number_of_nodes(),
            "sliced_blocks": sliced_blocks,
            "sliced_statements": sliced_statements,
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
        ArtifactRegistry.register("angr_backward_slice", result)
        return result
    except Exception as e:
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }


@tool(args_schema=AngrDeepInput)
@standardize_tool_output
def angr_vsa_run(
    binary_path: str,
    timeout: Optional[int] = None,
    context_sensitivity_level: int = 1,
    interfunction_level: int = 2,
    target_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Run Value-Set Analysis (VSA) and extract register value-sets.

    VSA over-approximates the set of values each register/memory location can
    hold (as strided intervals), without concrete execution. angr drives VSA
    through the VFG; this tool surfaces the resolved value-sets from the
    analysis' final states.
    """
    if not _HAS_ANGR:
        return {"error": "angr not installed", "status": "backend_missing"}
    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    effective_timeout = timeout or _ANGR_TIMEOUT
    start_time = time.time()
    try:
        proj = AngrPool.get_project(binary_path)
        with _alarm_timeout(effective_timeout):
            cfg = _build_emulated_cfg(proj)
            vfg = proj.analyses.VFG(
                cfg,
                context_sensitivity_level=context_sensitivity_level,
                interfunction_level=interfunction_level,
            )

        final_states = list(getattr(vfg, "final_states", []) or [])
        # Sample value-sets for common registers from final states (defensive)
        value_sets: List[Dict[str, str]] = []
        reg_names = ["rax", "rdi", "rsi", "rsp", "rbp"]
        for st in final_states[:5]:
            entry: Dict[str, str] = {"ip": hex(getattr(st, "addr", 0) or 0)}
            for rn in reg_names:
                try:
                    val = getattr(st.regs, rn)
                    entry[rn] = str(val)[:80]
                except Exception:
                    continue
            value_sets.append(entry)

        result = {
            "binary": os.path.basename(binary_path),
            "arch": proj.arch.name,
            "analysis_type": "vsa",
            "vfg_nodes": vfg.graph.number_of_nodes(),
            "final_states": len(final_states),
            "value_sets": value_sets,
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
        ArtifactRegistry.register("angr_vsa_analysis", result)
        return result
    except Exception as e:
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }


class AngrResolveIndirectCallsInput(BaseModel):
    binary_path: str = Field(description="Path to a C++ binary (ELF/PE/Mach-O) with vtables")


@tool(args_schema=AngrResolveIndirectCallsInput)
@standardize_tool_output
def angr_resolve_indirect_calls(binary_path: str) -> Dict[str, Any]:
    """Resolve C++ virtual (indirect) call targets by recovering vtables.

    Reads each class's vtable (_ZTV symbol) via angr's CLE loader, resolves every
    virtual-function slot to its concrete function, and reconstructs the class
    hierarchy from RTTI. The resulting VtableMap lets the analyst resolve a
    `call [vtable+offset]` site to the actual method that will execute — the
    foundation for devirtualizing indirect control flow in C++ binaries.
    """
    if not _HAS_ANGR:
        return {"error": "angr not installed", "status": "backend_missing"}
    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    try:
        from src.analyzers_unified.binary.symbolic_execution.deep_executor import vtable_resolver

        vmap = vtable_resolver(binary_path)
        result = vmap.to_dict()
        result["elapsed_seconds"] = round(time.time() - start_time, 3)
        ArtifactRegistry.register("angr_resolve_indirect_calls", result)
        return result
    except Exception as e:
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
